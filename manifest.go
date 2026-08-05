package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Steam depot manifests are a sequence of length-prefixed protobuf sections:
//
//	[u32 magic 0x71F617D0][u32 len][ContentManifestPayload  protobuf]
//	[u32 magic 0x1F4812BE][u32 len][ContentManifestMetadata  protobuf]
//	[u32 magic 0x1B81B817][u32 len][ContentManifestSignature protobuf]
//	[u32 magic 0x32C415AB]
//
// Some manifests are distributed as a ZIP containing the raw file; those are
// transparently unwrapped before parsing.

const (
	manifestPayloadMagic   = 0x71F617D0
	manifestMetadataMagic  = 0x1F4812BE
	manifestSignatureMagic = 0x1B81B817
	manifestEndMagic       = 0x32C415AB
)

// File flags in ContentManifestPayload.FileMapping.flags. These are the real
// Steam EDepotFileFlag values (SteamKit2 DepotManifest.cs). Getting these
// wrong made directory markers (0x40) fall through to the empty-file path,
// which wrote 0-byte files named after directories.
const (
	flagUserConfig          = 0x0001
	flagVersionedUserConfig = 0x0002
	flagEncrypted           = 0x0004
	flagReadOnly            = 0x0008
	flagHidden              = 0x0010
	flagExecutable          = 0x0020
	flagDirectory           = 0x0040 // directory marker entry
	flagCustomExecutable    = 0x0080
	flagInstallScript       = 0x0100
	flagSymlink             = 0x0200
)

// Chunk is one chunk of a file, addressed by the SHA-1 of its (encrypted)
// bytes on the CDN.
type Chunk struct {
	SHA            [20]byte
	CRC            uint32
	Offset         uint64 // offset of the chunk inside its file
	OriginalSize   uint32 // uncompressed, decrypted size
	CompressedSize uint32 // encrypted size as stored on the CDN
}

// File is one file mapping inside a manifest.
type File struct {
	Filename   string
	Size       uint64
	Flags      uint32
	LinkTarget string
	Chunks     []Chunk
}

// Manifest is a fully decoded depot manifest.
type Manifest struct {
	DepotID            uint32
	GIDManifest        uint64
	FilenamesEncrypted bool
	Files              []File
	// Chunks is the manifest-wide deduplicated chunk list (payload.chunks).
	Chunks []Chunk
	// TotalSize is the sum of file sizes (used for progress and preflight).
	TotalSize uint64
}

// ParseManifest decodes a manifest from raw bytes. It transparently unwraps a
// single-entry ZIP container if present. depotKey (32 bytes, hex-decoded) is
// required when filenames are encrypted.
func ParseManifest(raw []byte, depotKey []byte) (*Manifest, error) {
	body := raw
	if len(raw) >= 4 && bytes.Equal(raw[:4], []byte("PK\x03\x04")) {
		unwrapped, err := unzipFirstEntry(raw)
		if err != nil {
			return nil, err
		}
		body = unwrapped
	}

	r := &reader{buf: body}
	m := &Manifest{}
	var metadataSeen bool

	for r.remaining() >= 4 {
		magic, err := r.le32()
		if err != nil {
			return nil, fmt.Errorf("manifest section header: %w", err)
		}
		if magic == manifestEndMagic {
			break
		}
		switch magic {
		case manifestPayloadMagic, manifestMetadataMagic, manifestSignatureMagic:
		default:
			return nil, fmt.Errorf("unknown manifest section magic 0x%08X (legacy VDF manifests are not supported)", magic)
		}
		length, err := r.le32()
		if err != nil {
			return nil, fmt.Errorf("manifest section length: %w", err)
		}
		if length > uint32(r.remaining()) {
			return nil, fmt.Errorf("manifest section extends past end of file (len %d, %d bytes left)", length, r.remaining())
		}
		section := r.buf[r.pos : r.pos+int(length)]
		r.skip(int(length))

		switch magic {
		case manifestPayloadMagic:
			payload, err := parsePayload(section)
			if err != nil {
				return nil, fmt.Errorf("payload section: %w", err)
			}
			m.Files = pbFilesToFiles(payload.files)
			m.Chunks = pbChunksToChunks(payload.chunks)
		case manifestMetadataMagic:
			meta, err := parseMetadata(section)
			if err != nil {
				return nil, fmt.Errorf("metadata section: %w", err)
			}
			m.DepotID = meta.depotID
			m.GIDManifest = meta.gidManifest
			m.FilenamesEncrypted = meta.filenamesEncrypted
			metadataSeen = true
		case manifestSignatureMagic:
			// Signature is not verified for download purposes; skip.
		}
	}

	if !metadataSeen {
		return nil, errors.New("manifest is missing the metadata section")
	}
	if len(m.Files) == 0 {
		return nil, errors.New("manifest contains no file mappings")
	}

	if m.FilenamesEncrypted {
		if len(depotKey) != 32 {
			return nil, fmt.Errorf("manifest filenames are encrypted but no 32-byte depot key was provided")
		}
		for i := range m.Files {
			name, err := decryptFilename(m.Files[i].Filename, depotKey)
			if err != nil {
				return nil, fmt.Errorf("decrypt filename %q: %w", m.Files[i].Filename, err)
			}
			m.Files[i].Filename = name
		}
	}

	for _, f := range m.Files {
		m.TotalSize += f.Size
	}
	return m, nil
}

func unzipFirstEntry(zipBytes []byte) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, fmt.Errorf("manifest zip open failed: %w", err)
	}
	if len(zr.File) == 0 {
		return nil, errors.New("manifest zip is empty")
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		return nil, fmt.Errorf("manifest zip entry open failed: %w", err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("manifest zip entry decompress failed: %w", err)
	}
	return data, nil
}

// ---- protobuf wire parsing ------------------------------------------------

// reader is a minimal protobuf wire-format reader over a byte slice.
type reader struct {
	buf []byte
	pos int
}

func (r *reader) remaining() int { return len(r.buf) - r.pos }

// le32 reads a fixed-width little-endian u32 (manifest section headers use
// fixed-width fields; protobuf fields inside sections use varints).
func (r *reader) le32() (uint32, error) {
	if r.remaining() < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.LittleEndian.Uint32(r.buf[r.pos:])
	r.pos += 4
	return v, nil
}

func (r *reader) uvarint() (uint64, error) {
	if r.pos >= len(r.buf) {
		return 0, io.ErrUnexpectedEOF
	}
	var v uint64
	var shift uint
	for {
		b := r.buf[r.pos]
		r.pos++
		v |= uint64(b&0x7F) << shift
		if b&0x80 == 0 {
			return v, nil
		}
		shift += 7
		if shift >= 64 {
			return 0, errors.New("varint overflow")
		}
		if r.pos >= len(r.buf) {
			return 0, io.ErrUnexpectedEOF
		}
	}
}

func (r *reader) fixed32() (uint32, error) {
	if r.remaining() < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.LittleEndian.Uint32(r.buf[r.pos:])
	r.pos += 4
	return v, nil
}

func (r *reader) bytesField() ([]byte, error) {
	n, err := r.uvarint()
	if err != nil {
		return nil, err
	}
	if n > uint64(r.remaining()) {
		return nil, io.ErrUnexpectedEOF
	}
	b := r.buf[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return b, nil
}

func (r *reader) skip(n int) { r.pos += n }

// parseField reads one (fieldNumber, wireType) tag and returns the raw value.
func (r *reader) field() (int, int, error) {
	tag, err := r.uvarint()
	if err != nil {
		return 0, 0, err
	}
	field := int(tag >> 3)
	wire := int(tag & 7)
	if field == 0 {
		return 0, 0, errors.New("invalid field number 0")
	}
	return field, wire, nil
}

const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

// ---- manifest protobuf schemas --------------------------------------------

type chunkPB struct {
	sha          []byte
	crc          uint32
	offset       uint64
	cbOriginal   uint32
	cbCompressed uint32
}

type filePB struct {
	filename   string
	size       uint64
	flags      uint32
	linktarget string
	chunks     []chunkPB
}

type payloadPB struct {
	files  []filePB
	chunks []chunkPB
}

type metadataPB struct {
	depotID            uint32
	gidManifest        uint64
	filenamesEncrypted bool
}

func parseChunkData(data []byte) (chunkPB, error) {
	r := &reader{buf: data}
	var c chunkPB
	for r.remaining() > 0 {
		field, wire, err := r.field()
		if err != nil {
			return c, err
		}
		switch {
		case field == 1 && wire == wireBytes:
			c.sha, err = r.bytesField()
		case field == 2 && wire == wireFixed32:
			c.crc, err = r.fixed32()
		case field == 3 && wire == wireVarint:
			c.offset, err = r.uvarint()
		case field == 4 && wire == wireVarint:
			v, e := r.uvarint()
			c.cbOriginal, err = uint32(v), e
		case field == 5 && wire == wireVarint:
			v, e := r.uvarint()
			c.cbCompressed, err = uint32(v), e
		default:
			err = skipField(r, wire)
		}
		if err != nil {
			return c, err
		}
	}
	return c, nil
}

func parseFileMapping(data []byte) (filePB, error) {
	r := &reader{buf: data}
	var f filePB
	for r.remaining() > 0 {
		field, wire, err := r.field()
		if err != nil {
			return f, err
		}
		switch {
		case field == 1 && wire == wireBytes:
			b, e := r.bytesField()
			f.filename = string(b)
			err = e
		case field == 2 && wire == wireVarint:
			f.size, err = r.uvarint()
		case field == 3 && wire == wireVarint:
			v, e := r.uvarint()
			f.flags, err = uint32(v), e
		case field == 6 && wire == wireBytes:
			b, e := r.bytesField()
			if e == nil {
				var c chunkPB
				c, e = parseChunkData(b)
				if e == nil {
					f.chunks = append(f.chunks, c)
				}
			}
			err = e
		case field == 7 && wire == wireBytes:
			b, e := r.bytesField()
			f.linktarget = string(b)
			err = e
		default:
			err = skipField(r, wire)
		}
		if err != nil {
			return f, err
		}
	}
	return f, nil
}

func parsePayload(data []byte) (payloadPB, error) {
	r := &reader{buf: data}
	var p payloadPB
	for r.remaining() > 0 {
		field, wire, err := r.field()
		if err != nil {
			return p, err
		}
		switch {
		case field == 1 && wire == wireBytes:
			b, e := r.bytesField()
			if e == nil {
				var f filePB
				f, e = parseFileMapping(b)
				if e == nil {
					p.files = append(p.files, f)
				}
			}
			err = e
		case field == 2 && wire == wireBytes:
			b, e := r.bytesField()
			if e == nil {
				var c chunkPB
				c, e = parseChunkData(b)
				if e == nil {
					p.chunks = append(p.chunks, c)
				}
			}
			err = e
		default:
			err = skipField(r, wire)
		}
		if err != nil {
			return p, err
		}
	}
	return p, nil
}

func parseMetadata(data []byte) (metadataPB, error) {
	r := &reader{buf: data}
	var m metadataPB
	for r.remaining() > 0 {
		field, wire, err := r.field()
		if err != nil {
			return m, err
		}
		switch {
		case field == 1 && wire == wireVarint:
			v, e := r.uvarint()
			m.depotID, err = uint32(v), e
		case field == 2 && wire == wireVarint:
			m.gidManifest, err = r.uvarint()
		case field == 4 && wire == wireVarint:
			v, e := r.uvarint()
			m.filenamesEncrypted, err = v != 0, e
		default:
			err = skipField(r, wire)
		}
		if err != nil {
			return m, err
		}
	}
	return m, nil
}

func skipField(r *reader, wire int) error {
	switch wire {
	case wireVarint:
		_, err := r.uvarint()
		return err
	case wireFixed64:
		if r.remaining() < 8 {
			return io.ErrUnexpectedEOF
		}
		r.skip(8)
		return nil
	case wireBytes:
		_, err := r.bytesField()
		return err
	case wireFixed32:
		if r.remaining() < 4 {
			return io.ErrUnexpectedEOF
		}
		r.skip(4)
		return nil
	default:
		return fmt.Errorf("unsupported protobuf wire type %d", wire)
	}
}

// ---- helper conversions -----------------------------------------------------

func pbChunksToChunks(in []chunkPB) []Chunk {
	out := make([]Chunk, 0, len(in))
	for _, c := range in {
		if len(c.sha) != 20 {
			continue
		}
		ch := Chunk{
			CRC:            c.crc,
			Offset:         c.offset,
			OriginalSize:   c.cbOriginal,
			CompressedSize: c.cbCompressed,
		}
		copy(ch.SHA[:], c.sha)
		out = append(out, ch)
	}
	return out
}

func pbFilesToFiles(in []filePB) []File {
	out := make([]File, 0, len(in))
	for _, f := range in {
		out = append(out, File{
			Filename:   f.filename,
			Size:       f.size,
			Flags:      f.flags,
			LinkTarget: f.linktarget,
			Chunks:     pbChunksToChunks(f.chunks),
		})
	}
	return out
}

// ---- encrypted filenames ----------------------------------------------------

func decryptFilename(b64 string, depotKey []byte) (string, error) {
	stripped := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\t' || r == '\r' {
			return -1
		}
		return r
	}, b64)
	enc, err := base64.StdEncoding.DecodeString(stripped)
	if err != nil {
		return "", fmt.Errorf("filename base64 decode failed: %w", err)
	}
	plain, err := symmetricDecrypt(enc, depotKey)
	if err != nil {
		return "", err
	}
	if i := bytes.IndexByte(plain, 0); i >= 0 {
		plain = plain[:i]
	}
	if !utf8Valid(plain) {
		return "", errors.New("filename is not valid UTF-8")
	}
	return string(plain), nil
}

func utf8Valid(b []byte) bool {
	return bytes.Equal(b, bytes.ToValidUTF8(b, nil))
}

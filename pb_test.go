package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"hash/crc32"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz/lzma"
)

// ---- minimal protobuf wire encoder ---------------------------------------

func pbVarint(v uint64) []byte {
	var out []byte
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}

func pbKey(field, wire int) []byte {
	return pbVarint(uint64(field)<<3 | uint64(wire))
}

func pbBytes(field int, b []byte) []byte {
	out := pbKey(field, wireBytes)
	out = append(out, pbVarint(uint64(len(b)))...)
	return append(out, b...)
}

func pbUvarint(field int, v uint64) []byte {
	return append(pbKey(field, wireVarint), pbVarint(v)...)
}

func pbFixed32(field int, v uint32) []byte {
	out := pbKey(field, wireFixed32)
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return append(out, b[:]...)
}

func pbString(field int, s string) []byte {
	return pbBytes(field, []byte(s))
}

// ---- manifest builders ------------------------------------------------------

type pbChunk struct {
	sha          [20]byte
	crc          uint32
	offset       uint64
	cbOriginal   uint32
	cbCompressed uint32
}

type pbFile struct {
	name       string
	size       uint64
	flags      uint32
	linktarget string
	chunks     []pbChunk
}

func encodeChunkData(c pbChunk) []byte {
	var out []byte
	out = append(out, pbBytes(1, c.sha[:])...)
	out = append(out, pbFixed32(2, c.crc)...)
	out = append(out, pbUvarint(3, c.offset)...)
	out = append(out, pbUvarint(4, uint64(c.cbOriginal))...)
	out = append(out, pbUvarint(5, uint64(c.cbCompressed))...)
	return out
}

func encodeFileMapping(f pbFile) []byte {
	var out []byte
	out = append(out, pbString(1, f.name)...)
	out = append(out, pbUvarint(2, f.size)...)
	out = append(out, pbUvarint(3, uint64(f.flags))...)
	for _, c := range f.chunks {
		out = append(out, pbBytes(6, encodeChunkData(c))...)
	}
	if f.linktarget != "" {
		out = append(out, pbString(7, f.linktarget)...)
	}
	return out
}

func encodePayload(files []pbFile, chunks []pbChunk) []byte {
	var out []byte
	for _, f := range files {
		out = append(out, pbBytes(1, encodeFileMapping(f))...)
	}
	for _, c := range chunks {
		out = append(out, pbBytes(2, encodeChunkData(c))...)
	}
	return out
}

func encodeMetadata(depotID uint32, gid uint64, filenamesEncrypted bool) []byte {
	var out []byte
	out = append(out, pbUvarint(1, uint64(depotID))...)
	out = append(out, pbUvarint(2, gid)...)
	if filenamesEncrypted {
		out = append(out, pbUvarint(4, 1)...)
	}
	return out
}

func section(magic uint32, body []byte) []byte {
	var out [8]byte
	binary.LittleEndian.PutUint32(out[0:4], magic)
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(body)))
	return append(out[:], body...)
}

func buildManifestBytes(depotID uint32, gid uint64, files []pbFile, chunks []pbChunk, encryptNames bool) []byte {
	var out []byte
	out = append(out, section(manifestPayloadMagic, encodePayload(files, chunks))...)
	out = append(out, section(manifestMetadataMagic, encodeMetadata(depotID, gid, encryptNames))...)
	out = append(out, section(manifestSignatureMagic, nil)...)
	var end [4]byte
	binary.LittleEndian.PutUint32(end[:], manifestEndMagic)
	return append(out, end[:]...)
}

// encryptSymmetric mirrors the Steam AES scheme (for tests only).
func encryptSymmetric(plain []byte, key []byte) []byte {
	iv := make([]byte, 16)
	rand.Read(iv)
	block, _ := aes.NewCipher(key)

	ivStored := make([]byte, 16)
	block.Encrypt(ivStored, iv) // store ECB-encrypted IV

	padded := pkcs7Pad(plain, aes.BlockSize)
	enc := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(enc, padded)
	return append(ivStored, enc...)
}

func pkcs7Pad(b []byte, blockSize int) []byte {
	pad := blockSize - len(b)%blockSize
	out := make([]byte, len(b)+pad)
	copy(out, b)
	for i := len(b); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

// ---- VZ container builders -------------------------------------------------

// makeVZ wraps data in a VZa (LZMA) container.
func makeVZ(data []byte) []byte {
	var buf bytes.Buffer
	w, err := lzma.NewWriter(&buf)
	if err != nil {
		panic(err)
	}
	if _, err := w.Write(data); err != nil {
		panic(err)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	lz := buf.Bytes() // 13-byte LZMA-alone header + compressed body

	out := []byte{'V', 'Z', 'a', 0, 0, 0, 0}
	out = append(out, lz[0:5]...)
	out = append(out, lz[13:]...)

	var footer [10]byte
	binary.LittleEndian.PutUint32(footer[0:4], crc32.ChecksumIEEE(data))
	binary.LittleEndian.PutUint32(footer[4:8], uint32(len(data)))
	footer[8], footer[9] = 'a', 'Z'
	return append(out, footer[:]...)
}

// makeVSZ wraps data in a VSZa (zstd) container.
func makeVSZ(data []byte) []byte {
	var buf bytes.Buffer
	enc, err := zstd.NewWriter(&buf)
	if err != nil {
		panic(err)
	}
	if _, err := enc.Write(data); err != nil {
		panic(err)
	}
	if err := enc.Close(); err != nil {
		panic(err)
	}
	crc := crc32.ChecksumIEEE(data)

	var header [8]byte
	copy(header[0:4], "VSZa")
	binary.LittleEndian.PutUint32(header[4:8], crc)

	var trailer [15]byte
	binary.LittleEndian.PutUint32(trailer[0:4], crc)
	binary.LittleEndian.PutUint64(trailer[4:12], uint64(len(data)))
	copy(trailer[12:], "zsv")

	out := append([]byte{}, header[:]...)
	out = append(out, buf.Bytes()...)
	return append(out, trailer[:]...)
}

// chunkInfo builds the protobuf chunk metadata for one content block.
func chunkInfo(offset uint64, content []byte, wrapped []byte) pbChunk {
	return pbChunk{
		sha:          sha1.Sum(wrapped),
		crc:          crc32.ChecksumIEEE(content),
		offset:       offset,
		cbOriginal:   uint32(len(content)),
		cbCompressed: uint32(len(wrapped)),
	}
}

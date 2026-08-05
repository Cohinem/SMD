package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"sync"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz/lzma"
)

// Chunk data on Steam's CDN is AES-256-CBC encrypted (only for depots that
// ship a decryption key) and then wrapped in a "VZ" container. This mirrors
// src-tauri/src/services/steam_manifest.rs (symmetric_decrypt) and
// src-tauri/src/services/steam_chunks.rs (decode_chunk):
//
//   - The stored blob starts with a 16-byte IV that is itself AES-256-ECB
//     encrypted; the real CBC IV is recovered by ECB-decrypting it.
//   - The body is AES-256-CBC (PKCS#7) decrypted with the depot key.
//   - The plaintext is a VZ container: either VZa (LZMA) or VSZa (zstd).

var zstdOnce sync.Once
var zstdDecoder *zstd.Decoder
var zstdErr error

func getZstdDecoder() (*zstd.Decoder, error) {
	zstdOnce.Do(func() {
		zstdDecoder, zstdErr = zstd.NewReader(nil)
	})
	return zstdDecoder, zstdErr
}

// symmetricDecrypt implements the Steam filename/chunk AES scheme.
func symmetricDecrypt(ciphertext, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("AES-256 key must be 32 bytes")
	}
	if len(ciphertext) < 16 {
		return nil, errors.New("ciphertext too short (missing IV)")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// Recover the real CBC IV by ECB-decrypting the stored IV block.
	ivPlain := make([]byte, 16)
	block.Decrypt(ivPlain, ciphertext[:16])

	body := ciphertext[16:]
	if len(body)%aes.BlockSize != 0 {
		return nil, errors.New("ciphertext body is not a multiple of the AES block size")
	}
	mode := cipher.NewCBCDecrypter(block, ivPlain)
	plain := make([]byte, len(body))
	mode.CryptBlocks(plain, body)
	return pkcs7Unpad(plain)
}

func pkcs7Unpad(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("empty plaintext cannot be PKCS7 unpadded")
	}
	pad := int(b[len(b)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(b) {
		return nil, errors.New("invalid PKCS7 padding")
	}
	for i := len(b) - pad; i < len(b); i++ {
		if b[i] != byte(pad) {
			return nil, errors.New("invalid PKCS7 padding")
		}
	}
	return b[:len(b)-pad], nil
}

// decodeChunk turns raw CDN bytes into the final file bytes for one chunk.
// If depotKey is non-nil the blob is decrypted first; otherwise it is assumed
// to be a plain VZ container. As a robustness fallback, when decryption
// produces an unparseable container we retry on the raw bytes.
func decodeChunk(raw []byte, depotKey []byte, expectedSize uint32) ([]byte, error) {
	var candidates [][]byte
	if len(depotKey) == 32 {
		if dec, err := symmetricDecrypt(raw, depotKey); err == nil {
			candidates = append(candidates, dec)
		}
	}
	candidates = append(candidates, raw)

	var lastErr error
	for _, c := range candidates {
		out, err := decompressVZ(c)
		if err == nil {
			if uint32(len(out)) != expectedSize {
				return nil, fmt.Errorf("chunk size mismatch: got %d, expected %d", len(out), expectedSize)
			}
			return out, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// sha1Hex returns the hex SHA-1 of a blob (chunk identity on the CDN).
func sha1Hex(b []byte) string {
	sum := sha1.Sum(b)
	return fmt.Sprintf("%x", sum[:])
}

// decompressVZ unpacks a VZ (LZMA) or VSZ (zstd) container.
func decompressVZ(input []byte) ([]byte, error) {
	if len(input) < 16 {
		return nil, errors.New("chunk too short to be a VZ container")
	}
	switch {
	case len(input) >= 3 && input[0] == 'V' && input[1] == 'Z':
		return decompressVZ1(input)
	case len(input) >= 4 && input[0] == 'V' && input[1] == 'S' && input[2] == 'Z':
		return decompressVSZ(input)
	default:
		return nil, fmt.Errorf("unrecognised chunk container magic: %02X %02X", input[0], input[1])
	}
}

// VZa container:
//
//	"VZa"                 3 bytes
//	4 bytes               (reserved / compressor version)
//	5 bytes               LZMA-alone properties header
//	... compressed data
//	u32 LE crc32          of uncompressed data
//	u32 LE uncompressed size
//	"aZ"                  terminator
func decompressVZ1(input []byte) ([]byte, error) {
	if len(input) < 22 {
		return nil, errors.New("VZ container too short")
	}
	if input[2] != 'a' {
		return nil, fmt.Errorf("unsupported VZ version %q (only 'a' is known)", input[2])
	}
	header := input[7:12] // 5-byte LZMA properties header
	bodyEnd := len(input) - 10
	body := input[12:bodyEnd]

	expectedCRC := binary.LittleEndian.Uint32(input[bodyEnd : bodyEnd+4])
	expectedSize := binary.LittleEndian.Uint32(input[bodyEnd+4 : bodyEnd+8])

	// Reconstruct a standalone LZMA stream: props header + LE64 size + body.
	stream := make([]byte, 0, 13+len(body))
	stream = append(stream, header...)
	var sizeBytes [8]byte
	binary.LittleEndian.PutUint64(sizeBytes[:], uint64(expectedSize))
	stream = append(stream, sizeBytes[:]...)
	stream = append(stream, body...)

	zr, err := lzma.NewReader(bytes.NewReader(stream))
	if err != nil {
		return nil, fmt.Errorf("lzma init: %w", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		return nil, fmt.Errorf("lzma decode: %w", err)
	}
	if uint32(len(out)) != expectedSize {
		return nil, fmt.Errorf("VZ size mismatch: got %d, expected %d", len(out), expectedSize)
	}
	if crc := crc32.ChecksumIEEE(out); crc != expectedCRC {
		return nil, fmt.Errorf("VZ crc mismatch: got 0x%08X, expected 0x%08X", crc, expectedCRC)
	}
	return out, nil
}

// VSZa ("VSZTD") container:
//
//	"VSZa"                4 bytes
//	u32 LE crc32           of uncompressed data (header copy)
//	... zstd frame
//	u32 LE crc32           of uncompressed data
//	u64 LE uncompressed size
//	"zsv"                 terminator
func decompressVSZ(input []byte) ([]byte, error) {
	const headerLen = 8
	const trailerLen = 15
	if len(input) < headerLen+trailerLen {
		return nil, errors.New("VSZ container too short")
	}
	if input[3] != 'a' {
		return nil, fmt.Errorf("unsupported VSZ version 0x%02X (only 'a' is known)", input[3])
	}
	trailer := len(input) - trailerLen
	footerCRC := binary.LittleEndian.Uint32(input[trailer : trailer+4])
	expectedSize := binary.LittleEndian.Uint64(input[trailer+4 : trailer+12])
	if !bytes.Equal(input[trailer+12:], []byte("zsv")) {
		return nil, errors.New("VSZ terminator 'zsv' not found")
	}
	headerCRC := binary.LittleEndian.Uint32(input[4:8])
	if headerCRC != footerCRC {
		return nil, fmt.Errorf("VSZ header crc 0x%08X != footer crc 0x%08X", headerCRC, footerCRC)
	}

	dec, err := getZstdDecoder()
	if err != nil {
		return nil, fmt.Errorf("zstd init: %w", err)
	}
	compressed := input[headerLen:trailer]
	out, err := dec.DecodeAll(compressed, make([]byte, 0, expectedSize))
	if err != nil {
		return nil, fmt.Errorf("zstd decode: %w", err)
	}
	if uint64(len(out)) != expectedSize {
		return nil, fmt.Errorf("VSZ size mismatch: got %d, expected %d", len(out), expectedSize)
	}
	if crc := crc32.ChecksumIEEE(out); crc != headerCRC {
		return nil, fmt.Errorf("VSZ crc mismatch: got 0x%08X, expected 0x%08X", crc, headerCRC)
	}
	return out, nil
}

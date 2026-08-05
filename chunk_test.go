package main

import (
	"bytes"
	"testing"
)

func TestSymmetricDecryptRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x5A}, 32)
	plain := []byte("hello steam depot chunk data, padding makes this longer than 16 bytes")
	enc := encryptSymmetric(plain, key)

	dec, err := symmetricDecrypt(enc, key)
	if err != nil {
		t.Fatalf("symmetricDecrypt: %v", err)
	}
	if !bytes.Equal(dec, plain) {
		t.Errorf("round-trip mismatch:\n got  %q\n want %q", dec, plain)
	}
}

func TestSymmetricDecryptWrongKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	plain := []byte("a short message")
	enc := encryptSymmetric(plain, key)
	dec, err := symmetricDecrypt(enc, bytes.Repeat([]byte{0x22}, 32))
	// A wrong key must either fail (invalid padding) or produce garbage —
	// never the original plaintext.
	if err == nil && bytes.Equal(dec, plain) {
		t.Fatal("wrong key produced the original plaintext")
	}
}

func TestDecodeChunkVZ(t *testing.T) {
	content := bytes.Repeat([]byte("vz-lzma-payload-"), 4096) // ~65 KiB
	wrapped := makeVZ(content)

	out, err := decodeChunk(wrapped, nil, uint32(len(content)))
	if err != nil {
		t.Fatalf("decodeChunk(VZ): %v", err)
	}
	if !bytes.Equal(out, content) {
		t.Error("VZ round-trip mismatch")
	}
}

func TestDecodeChunkVSZ(t *testing.T) {
	content := bytes.Repeat([]byte("vsz-zstd-payload-"), 8192) // ~130 KiB
	wrapped := makeVSZ(content)

	out, err := decodeChunk(wrapped, nil, uint32(len(content)))
	if err != nil {
		t.Fatalf("decodeChunk(VSZ): %v", err)
	}
	if !bytes.Equal(out, content) {
		t.Error("VSZ round-trip mismatch")
	}
}

func TestDecodeChunkEncryptedVZ(t *testing.T) {
	key := bytes.Repeat([]byte{0x77}, 32)
	content := []byte("encrypted chunk payload")
	wrapped := makeVZ(content)
	encrypted := encryptSymmetric(wrapped, key)

	out, err := decodeChunk(encrypted, key, uint32(len(content)))
	if err != nil {
		t.Fatalf("decodeChunk(encrypted): %v", err)
	}
	if !bytes.Equal(out, content) {
		t.Error("encrypted VZ round-trip mismatch")
	}
}

func TestDecodeChunkWrongSize(t *testing.T) {
	content := []byte("some data")
	wrapped := makeVZ(content)
	if _, err := decodeChunk(wrapped, nil, uint32(len(content)+5)); err == nil {
		t.Fatal("expected size mismatch error")
	}
}

func TestDecodeChunkGarbage(t *testing.T) {
	if _, err := decodeChunk([]byte("not a container at all"), nil, 10); err == nil {
		t.Fatal("expected error for garbage chunk")
	}
}

package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseManifestRoundTrip(t *testing.T) {
	sha := [20]byte{1, 2, 3}
	files := []pbFile{
		{name: "win64/game.exe", size: 100, flags: flagExecutable, chunks: []pbChunk{
			{sha: sha, crc: 0xDEADBEEF, offset: 0, cbOriginal: 100, cbCompressed: 50},
		}},
		{name: "dir/sub/file.dat", size: 2048, flags: 0, chunks: []pbChunk{
			{sha: [20]byte{9}, crc: 1, offset: 0, cbOriginal: 2048, cbCompressed: 512},
		}},
	}
	chunks := []pbChunk{
		{sha: sha, crc: 0xDEADBEEF, offset: 0, cbOriginal: 100, cbCompressed: 50},
		{sha: [20]byte{9}, crc: 1, offset: 0, cbOriginal: 2048, cbCompressed: 512},
	}
	raw := buildManifestBytes(570, 85568392920039469, files, chunks, false)

	m, err := ParseManifest(raw, nil)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if m.DepotID != 570 || m.GIDManifest != 85568392920039469 {
		t.Errorf("metadata = depot %d gid %d", m.DepotID, m.GIDManifest)
	}
	if len(m.Files) != 2 {
		t.Fatalf("got %d files, want 2", len(m.Files))
	}
	if m.Files[0].Filename != "win64/game.exe" || m.Files[0].Flags != flagExecutable {
		t.Errorf("file0 = %+v", m.Files[0])
	}
	if len(m.Files[0].Chunks) != 1 || m.Files[0].Chunks[0].CRC != 0xDEADBEEF {
		t.Errorf("file0 chunks = %+v", m.Files[0].Chunks)
	}
	if m.TotalSize != 2148 {
		t.Errorf("TotalSize = %d, want 2148", m.TotalSize)
	}
}

func TestParseManifestEncryptedFilenames(t *testing.T) {
	key := bytes.Repeat([]byte{0xAB}, 32)
	files := []pbFile{
		{name: base64.StdEncoding.EncodeToString(encryptSymmetric([]byte("win64/game.exe"), key)), size: 100, flags: 0},
	}
	raw := buildManifestBytes(1, 2, files, nil, true)

	m, err := ParseManifest(raw, key)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if m.Files[0].Filename != "win64/game.exe" {
		t.Errorf("decrypted filename = %q", m.Files[0].Filename)
	}
}

func TestParseManifestEncryptedWithoutKey(t *testing.T) {
	files := []pbFile{{name: "whatever", size: 1, flags: 0}}
	raw := buildManifestBytes(1, 2, files, nil, true)
	if _, err := ParseManifest(raw, nil); err == nil {
		t.Fatal("expected error when filenames are encrypted but no key is given")
	}
}

func TestParseManifestZipWrapped(t *testing.T) {
	raw := buildManifestBytes(7, 8, []pbFile{{name: "a.bin", size: 5, flags: 0}}, nil, false)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("manifest")
	w.Write(raw)
	zw.Close()

	m, err := ParseManifest(buf.Bytes(), nil)
	if err != nil {
		t.Fatalf("ParseManifest(zip): %v", err)
	}
	if m.DepotID != 7 || len(m.Files) != 1 {
		t.Errorf("zip-wrapped manifest parsed wrong: %+v", m)
	}
}

func TestParseManifestErrors(t *testing.T) {
	if _, err := ParseManifest([]byte("PK\x03\x04 not a zip"), nil); err == nil {
		t.Fatal("expected error for broken zip")
	}
	if _, err := ParseManifest([]byte("garbage bytes that are not a manifest"), nil); err == nil {
		t.Fatal("expected error for garbage manifest")
	}
	// Old-style VDF manifest magic "TFNM" must produce a clear error.
	vdf := []byte("TFNM\x20\x00\x00\x00")
	if _, err := ParseManifest(vdf, nil); err == nil || !strings.Contains(err.Error(), "0x") {
		t.Fatalf("expected magic-mismatch error, got %v", err)
	}
	// Truncated manifest.
	raw := buildManifestBytes(1, 2, []pbFile{{name: "a", size: 1, flags: 0}}, nil, false)
	if _, err := ParseManifest(raw[:len(raw)-6], nil); err == nil {
		t.Fatal("expected error for truncated manifest")
	}
}

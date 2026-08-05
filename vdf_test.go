package main

import "testing"

func TestParseKeyVDF(t *testing.T) {
	doc := `"depots"
{
    "123456"
    {
        "DecryptionKey" "0123456789abcdef0123456789abcdef"
    }
    "654321"
    {
        "DecryptionKey" "fedcba9876543210fedcba9876543210"
    }
}`
	keys := ParseKeyVDF(doc, false)
	if len(keys) != 2 {
		t.Fatalf("got %d keys, want 2", len(keys))
	}
	if keys[123456] != "0123456789abcdef0123456789abcdef" {
		t.Errorf("key 123456 = %q", keys[123456])
	}
	if keys[654321] != "fedcba9876543210fedcba9876543210" {
		t.Errorf("key 654321 = %q", keys[654321])
	}
}

func TestParseKeyVDFSeanWho(t *testing.T) {
	// Round-trip: obfuscate a known key with the XOR pass, then deobfuscate.
	clear := "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	obfuscated := xorDecryptHex(clear, seanWhoXORKey)
	doc := "\"42\" { \"DecryptionKey\" \"" + obfuscated + "\" }"
	keys := ParseKeyVDF(doc, true)
	if keys[42] != clear {
		t.Errorf("sean-who decode = %q, want %q", keys[42], clear)
	}
}

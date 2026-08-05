package main

import (
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
)

// key.vdf (as produced by Steam's depot tools) contains blocks of the form:
//
//	"123456"
//	{
//	    "DecryptionKey" "0123456789abcdef..."
//	}
//
// The "sean-who" source obfuscates keys with a fixed XOR pass; we mirror that
// so archives pulled from every configured source keep working.

var (
	depotBlockPattern = regexp.MustCompile(`(?is)"(\d+)"\s*\{[^}]*"DecryptionKey"\s+"([^"]+)"[^}]*\}`)

	// seanWhoXORKey is the key used by the sean-who source to obfuscate depot keys.
	seanWhoXORKey = []byte("Scalping dogs, I'll fuck you")
)

// ParseKeyVDF extracts `depotID -> hex key` pairs from a key.vdf document.
// When fromSeanWho is true, keys are de-obfuscated with the source's XOR key.
func ParseKeyVDF(content string, fromSeanWho bool) map[uint32]string {
	keys := make(map[uint32]string)
	for _, m := range depotBlockPattern.FindAllStringSubmatch(content, -1) {
		depotID, err := strconv.ParseUint(m[1], 10, 32)
		if err != nil {
			continue
		}
		key := strings.ToLower(m[2])
		if fromSeanWho {
			key = xorDecryptHex(key, seanWhoXORKey)
		}
		keys[uint32(depotID)] = key
	}
	return keys
}

func xorDecryptHex(hexStr string, xorKey []byte) string {
	raw, err := hex.DecodeString(hexStr)
	if err != nil {
		return hexStr
	}
	out := make([]byte, len(raw))
	for i, b := range raw {
		out[i] = b ^ xorKey[i%len(xorKey)]
	}
	return hex.EncodeToString(out)
}

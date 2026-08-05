package main

import (
	"regexp"
	"strconv"
	"strings"
)

// This mirrors the .lua format used in depot archives:
// scripts published for depot archives use `addappid(...)` for the main app
// and depot decryption keys, and `setManifestid(depotId, "manifestId"[, sizeBytes])`
// to pin a depot to a specific manifest.

var (
	addAppIDPattern    = regexp.MustCompile(`(?i)addappid\(\s*(\d+)(?:\s*,\s*\d+\s*,\s*"([a-f0-9]+)")?\s*\)`)
	setManifestPattern = regexp.MustCompile(`(?i)setManifestid\(\s*(\d+)\s*,\s*"(\d+)"(?:\s*,\s*(\d+))?[^)]*\)`)
)

// Depot describes one depot entry found in a .lua file.
type Depot struct {
	DepotID    uint32
	ManifestID uint64
	// DepotKey is the hex AES-256 key from `addappid(id, 0, "hex")`, if any.
	DepotKey string
	// SizeBytes comes from the optional third argument of setManifestid.
	SizeBytes uint64
}

// LuaResult is the parsed content of one .lua file.
type LuaResult struct {
	MainAppID uint32
	Depots    []Depot
}

// ParseLua extracts appid + depot entries from a .lua file.
// It returns an error only when the file yields no app id and no depots.
func ParseLua(content string) (LuaResult, error) {
	var res LuaResult

	// addappid(id)             -> main app id
	// addappid(id, 0, "key")   -> depot with decryption key
	// Hubcap-style manifests also key the main application
	// (addappid(id, 1, "key")); the FIRST addappid call is always the
	// "-- MAIN APPLICATION" line, so it is used when no keyless addappid
	// exists — never the smallest depot id.
	var firstAddAppID uint32
	for _, m := range addAppIDPattern.FindAllStringSubmatch(content, -1) {
		id, err := strconv.ParseUint(m[1], 10, 32)
		if err != nil {
			continue
		}
		if firstAddAppID == 0 {
			firstAddAppID = uint32(id)
		}
		if m[2] != "" {
			depotByID(&res, uint32(id)).DepotKey = strings.ToLower(m[2])
			continue
		}
		if res.MainAppID == 0 {
			res.MainAppID = uint32(id)
		}
	}
	if res.MainAppID == 0 && firstAddAppID != 0 {
		res.MainAppID = firstAddAppID
	}

	for _, m := range setManifestPattern.FindAllStringSubmatch(content, -1) {
		depotID, err := strconv.ParseUint(m[1], 10, 32)
		if err != nil {
			continue
		}
		manifestID, err := strconv.ParseUint(m[2], 10, 64)
		if err != nil {
			continue
		}
		dep := depotByID(&res, uint32(depotID))
		dep.ManifestID = manifestID
		if m[3] != "" {
			if sz, err := strconv.ParseUint(m[3], 10, 64); err == nil {
				dep.SizeBytes = sz
			}
		}
	}

	if res.MainAppID == 0 && len(res.Depots) == 0 {
		return res, errNoRecognizedEntries
	}
	if res.MainAppID == 0 && len(res.Depots) > 0 {
		min := res.Depots[0].DepotID
		for _, d := range res.Depots[1:] {
			if d.DepotID < min {
				min = d.DepotID
			}
		}
		res.MainAppID = min
	}
	return res, nil
}

func depotByID(res *LuaResult, id uint32) *Depot {
	for i := range res.Depots {
		if res.Depots[i].DepotID == id {
			return &res.Depots[i]
		}
	}
	res.Depots = append(res.Depots, Depot{DepotID: id})
	return &res.Depots[len(res.Depots)-1]
}

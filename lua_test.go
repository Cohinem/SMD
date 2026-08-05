package main

import "testing"

func TestParseLuaBasic(t *testing.T) {
	lua := `appid = 570
depots = {
    [570] = {
        manifest = "85568392920039469",
    },
    [571] = {
        manifest = "1234567890123456789",
        depotfromapp = 570,
    },
}
addappid(570)
setManifestid(570, "85568392920039469")
setManifestid(571, "1234567890123456789")
`
	res, err := ParseLua(lua)
	if err != nil {
		t.Fatalf("ParseLua: %v", err)
	}
	if res.MainAppID != 570 {
		t.Errorf("MainAppID = %d, want 570", res.MainAppID)
	}
	if len(res.Depots) != 2 {
		t.Fatalf("got %d depots, want 2", len(res.Depots))
	}
	if res.Depots[0].DepotID != 570 || res.Depots[0].ManifestID != 85568392920039469 {
		t.Errorf("depot 0 = %+v", res.Depots[0])
	}
	if res.Depots[1].DepotID != 571 || res.Depots[1].ManifestID != 1234567890123456789 {
		t.Errorf("depot 1 = %+v", res.Depots[1])
	}
}

func TestParseLuaWithKeyAndSize(t *testing.T) {
	lua := `addappid(346110, 0, "0123456789abcdef0123456789abcdef")
setManifestid(346110, "54321", 999887766)
addappid(346110)
`
	res, err := ParseLua(lua)
	if err != nil {
		t.Fatalf("ParseLua: %v", err)
	}
	if res.MainAppID != 346110 {
		t.Errorf("MainAppID = %d, want 346110", res.MainAppID)
	}
	if len(res.Depots) != 1 {
		t.Fatalf("got %d depots, want 1", len(res.Depots))
	}
	d := res.Depots[0]
	if d.DepotID != 346110 {
		t.Errorf("DepotID = %d", d.DepotID)
	}
	if d.DepotKey != "0123456789abcdef0123456789abcdef" {
		t.Errorf("DepotKey = %q", d.DepotKey)
	}
	if d.ManifestID != 54321 {
		t.Errorf("ManifestID = %d", d.ManifestID)
	}
	if d.SizeBytes != 999887766 {
		t.Errorf("SizeBytes = %d", d.SizeBytes)
	}
}

func TestParseLuaHubcapVariant(t *testing.T) {
	lua := `addappid(1234)
setManifestid(1234, "987654321", 1048576)
addappid(5678, 0, "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899")
setManifestid(5678, "1122334455")
`
	res, err := ParseLua(lua)
	if err != nil {
		t.Fatalf("ParseLua: %v", err)
	}
	if len(res.Depots) != 2 {
		t.Fatalf("got %d depots, want 2", len(res.Depots))
	}
	var dlc *Depot
	for i := range res.Depots {
		if res.Depots[i].DepotID == 5678 {
			dlc = &res.Depots[i]
		}
	}
	if dlc == nil {
		t.Fatalf("DLC depot 5678 not found: %+v", res.Depots)
	}
	if dlc.DepotKey != "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899" {
		t.Errorf("DLC key missing: %+v", dlc)
	}
	if dlc.ManifestID != 1122334455 {
		t.Errorf("DLC manifest id = %d, want 1122334455", dlc.ManifestID)
	}
}

// TestParseLuaKeyedMainApp is a regression test for archives where the main
// application's addappid carries a key (so it used to be read as a plain depot
// and the main app fell back to the smallest depot id — e.g. shared VC redist
// 50000 winning over the real app 100000).
// The first addappid is always the "-- MAIN APPLICATION" line.
func TestParseLuaKeyedMainApp(t *testing.T) {
	lua := `-- MAIN APPLICATION
addappid(100000, 1, "ad9b88bbea506f1fdeada87713d73123f34a9757ec404f69125253369540b6f2") -- Test Game
-- MAIN APP DEPOTS
addappid(100001, 1, "73d09cfe5a697e2e5bf2a2591259e00c715e9dc3376d4a71ff7e915483be399d")
setManifestid(100001, "3816559102876907245", 328394076)
addappid(100002, 1, "6accd00ac7da1a455e3e689eed217adcdcb14198e5dd23b1e553abbed6d5c38e")
setManifestid(100002, "8780295549609362522", 334510594)
-- SHARED DEPOTS (from other apps)
addappid(50000, 1, "ad69276eb476cf06c40312df7376d63deac0c838b9a2767005be8bb306ffb853")
setManifestid(50000, "3514306556860204959", 39590283)
`
	res, err := ParseLua(lua)
	if err != nil {
		t.Fatalf("ParseLua: %v", err)
	}
	if res.MainAppID != 100000 {
		t.Errorf("MainAppID = %d, want 100000 (the main application, not the smallest depot 50000)", res.MainAppID)
	}
	if len(res.Depots) != 4 {
		t.Fatalf("got %d depots, want 4", len(res.Depots))
	}
	byID := map[uint32]*Depot{}
	for i := range res.Depots {
		byID[res.Depots[i].DepotID] = &res.Depots[i]
	}
	for _, id := range []uint32{100000, 100001, 100002, 50000} {
		if byID[id] == nil {
			t.Errorf("depot %d missing: %+v", id, res.Depots)
		}
	}
	if byID[100001].ManifestID != 3816559102876907245 {
		t.Errorf("100001 manifest = %d, want 3816559102876907245", byID[100001].ManifestID)
	}
	if byID[100000].ManifestID != 0 {
		t.Errorf("100000 manifest = %d, want 0 (main app has no setManifestid)", byID[100000].ManifestID)
	}
	if byID[50000].ManifestID != 3514306556860204959 {
		t.Errorf("50000 manifest = %d, want 3514306556860204959", byID[50000].ManifestID)
	}
	if byID[100002].SizeBytes != 334510594 {
		t.Errorf("100002 size = %d, want 334510594", byID[100002].SizeBytes)
	}
}

func TestParseLuaGarbage(t *testing.T) {
	if _, err := ParseLua("this is not a lua file"); err == nil {
		t.Fatal("expected error for unrecognized content")
	}
	if _, err := ParseLua(""); err == nil {
		t.Fatal("expected error for empty content")
	}
}

func TestParseLuaCaseInsensitive(t *testing.T) {
	res, err := ParseLua("ADDAPPID(999) SETMANIFESTID(999, \"42\")")
	if err != nil {
		t.Fatalf("ParseLua: %v", err)
	}
	if res.MainAppID != 999 || res.Depots[0].ManifestID != 42 {
		t.Errorf("case-insensitive parse failed: %+v", res)
	}
}

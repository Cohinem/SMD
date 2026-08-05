package main

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain stubs the Steam Store API name lookup so unit tests never make
// real network requests (folder resolution then falls back to the appid).
func TestMain(m *testing.M) {
	lookupGameName = func(uint32) string { return "" }
	os.Exit(m.Run())
}

func TestParseArgs(t *testing.T) {
	cases := []struct {
		args []string
		want options
		err  bool
	}{
		{args: []string{"game.zip"}, want: options{archive: "game.zip"}},
		{args: []string{"game.zip", "-o", "./MyGame"}, want: options{archive: "game.zip", output: "./MyGame"}},
		{args: []string{"game.zip", "--output", "./MyGame"}, want: options{archive: "game.zip", output: "./MyGame"}},
		{args: []string{"-o", "./MyGame", "game.zip"}, want: options{archive: "game.zip", output: "./MyGame"}},
		{args: []string{"game.zip", "--output=./MyGame"}, want: options{archive: "game.zip", output: "./MyGame"}},
		{args: []string{"game.zip", "-j", "16"}, want: options{archive: "game.zip", jobs: 16}},
		{args: []string{"game.zip", "-f", "My Game"}, want: options{archive: "game.zip", folder: "My Game"}},
		{args: []string{"game.zip", "--folder", "My Game"}, want: options{archive: "game.zip", folder: "My Game"}},
		{args: []string{"game.zip", "--folder=My Game"}, want: options{archive: "game.zip", folder: "My Game"}},
		{args: []string{"game.zip", "--cdn-host", "https://cdn.example.com", "-c", "cdn2.example.com"},
			want: options{archive: "game.zip", hosts: []string{"https://cdn.example.com", "cdn2.example.com"}}},
		{args: []string{"-h"}, want: options{help: true}},
		{args: []string{"--version"}, want: options{version: true}},
		{args: []string{"game.zip", "-l"}, want: options{archive: "game.zip", list: true}},
		{args: []string{"--list", "game.zip"}, want: options{archive: "game.zip", list: true}},
		{args: []string{"a.zip", "b.zip"}, err: true},
		{args: []string{"--bogus"}, err: true},
		{args: []string{"-o"}, err: true},
		{args: []string{"-j", "0"}, err: true},
	}
	for _, c := range cases {
		got, err := parseArgs(c.args)
		if c.err {
			if err == nil {
				t.Errorf("parseArgs(%v): expected error, got %+v", c.args, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseArgs(%v): %v", c.args, err)
			continue
		}
		if got.archive != c.want.archive || got.output != c.want.output ||
			got.folder != c.want.folder ||
			got.jobs != c.want.jobs || got.help != c.want.help || got.version != c.want.version ||
			got.list != c.want.list {
			t.Errorf("parseArgs(%v) = %+v, want %+v", c.args, got, c.want)
		}
		if len(got.hosts) != len(c.want.hosts) {
			t.Errorf("parseArgs(%v) hosts = %v, want %v", c.args, got.hosts, c.want.hosts)
		}
	}
}

func TestRunExitCodes(t *testing.T) {
	if code := run([]string{"--help"}); code != exitOK {
		t.Errorf("--help exit = %d, want 0", code)
	}
	if code := run([]string{"-v"}); code != exitOK {
		t.Errorf("-v exit = %d, want 0", code)
	}
	if code := run([]string{}); code != exitUsage {
		t.Errorf("no args exit = %d, want %d", code, exitUsage)
	}
	if code := run([]string{"--nope"}); code != exitUsage {
		t.Errorf("bad flag exit = %d, want %d", code, exitUsage)
	}
	if code := run([]string{"/nonexistent/archive.zip"}); code != exitError {
		t.Errorf("missing archive exit = %d, want %d", code, exitError)
	}
	// --folder that sanitizes to nothing (Windows-reserved name) must be
	// rejected up front, before any archive is opened.
	if code := run([]string{"/nonexistent/archive.zip", "--folder", "CON"}); code != exitUsage {
		t.Errorf("invalid --folder exit = %d, want %d", code, exitUsage)
	}
	badZip := filepath.Join(t.TempDir(), "bad.zip")
	if err := os.WriteFile(badZip, []byte("definitely not a zip file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{badZip}); code != exitError {
		t.Errorf("invalid zip exit = %d, want %d", code, exitError)
	}
}

// captureStdout runs fn with os.Stdout redirected to a pipe and returns what
// was written.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()

	fn()
	w.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatal(err)
	}
	r.Close()
	return buf.String()
}

// TestListArchive verifies --list prints every manifest path and the exact
// on-disk destination (the core of "preserving the files path").
func TestListArchive(t *testing.T) {
	content := bytes.Repeat([]byte("list-payload-"), 2000)
	manifest, _ := makeDepotManifest(4242, 77,
		map[string][]byte{"Engine/Binaries/x.dll": content, "Game/Content/pak.pak": content},
		makeVZ, nil, false)

	zipPath := filepath.Join(t.TempDir(), "game.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("4242/4242.lua")
	w.Write([]byte("addappid(4242)\nsetManifestid(4242, \"77\")\n"))
	w, _ = zw.Create("4242/4242_77.manifest")
	w.Write(manifest)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zf.Close()

	out := captureStdout(t, func() {
		if err := listArchive(options{archive: zipPath, output: "Downloads"}); err != nil {
			t.Errorf("listArchive: %v", err)
		}
	})

	for _, want := range []string{
		"Depot 4242 (manifest 77): 2 files",
		"Engine/Binaries/x.dll  →  " + filepath.FromSlash("Downloads/4242/Engine/Binaries/x.dll"),
		"Game/Content/pak.pak  →  " + filepath.FromSlash("Downloads/4242/Game/Content/pak.pak"),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("list output missing %q; got:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "2 file(s)") {
		t.Errorf("list output missing total; got:\n%s", out)
	}
}

// TestListArchiveKeyedMainApp mirrors archives where every addappid carries a key.
// The game must be detected as 100000 (first addappid = main application), not the
// smallest depot id 50000, and files must land under Downloads/100000.
func TestListArchiveKeyedMainApp(t *testing.T) {
	// Resolve the real game name so the "<AppID> - <Name>" folder
	// is exercised end to end.
	old := lookupGameName
	defer func() { lookupGameName = old }()
	lookupGameName = func(id uint32) string {
		if id == 100000 {
			return "Test Game"
		}
		return ""
	}

	manifest, _ := makeDepotManifest(100001, 3816559102876907245,
		map[string][]byte{"TestGame.exe": bytes.Repeat([]byte{0xAB}, 64)}, makeVZ, nil, false)

	zipPath := filepath.Join(t.TempDir(), "100000.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("100000.lua")
	w.Write([]byte(`-- MAIN APPLICATION
addappid(100000, 1, "ad9b88bbea506f1fdeada87713d73123f34a9757ec404f69125253369540b6f2") -- Test Game
addappid(100001, 1, "73d09cfe5a697e2e5bf2a2591259e00c715e9dc3376d4a71ff7e915483be399d")
setManifestid(100001, "3816559102876907245", 328394076)
addappid(100002, 1, "6accd00ac7da1a455e3e689eed217adcdcb14198e5dd23b1e553abbed6d5c38e")
setManifestid(100002, "8780295549609362522", 334510594)
addappid(50000, 1, "ad69276eb476cf06c40312df7376d63deac0c838b9a2767005be8bb306ffb853")
setManifestid(50000, "3514306556860204959", 39590283)
`))
	w, _ = zw.Create("100001_3816559102876907245.manifest")
	w.Write(manifest)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zf.Close()

	out := captureStdout(t, func() {
		if err := listArchive(options{archive: zipPath, output: "Downloads"}); err != nil {
			t.Errorf("listArchive: %v", err)
		}
	})

	if !strings.Contains(out, "AppID 100000") {
		t.Errorf("game not detected as AppID 100000; got:\n%s", out)
	}
	wantPath := filepath.FromSlash("Downloads/100000 - Test Game/TestGame.exe")
	if !strings.Contains(out, wantPath) {
		t.Errorf("files not planned under folder %s; got:\n%s", wantPath, out)
	}
	if strings.Contains(out, "Downloads/50000") {
		t.Errorf("folder must not fall back to the smallest depot id 50000; got:\n%s", out)
	}
	// The keyed "-- MAIN APPLICATION" line is an anchor, not a depot: it must
	// not appear as a "manifest 0" entry or produce a skip warning.
	for _, banned := range []string{"Depot 100000", "skipped depot 100000", "manifest 0"} {
		if strings.Contains(out, banned) {
			t.Errorf("output must not contain %q (main-app placeholder leaked into the plan); got:\n%s", banned, out)
		}
	}
}

// TestDropMainAppPlaceholder verifies keyed "-- MAIN APPLICATION"
// line is not treated as a downloadable depot when nothing could serve it.
func TestDropMainAppPlaceholder(t *testing.T) {
	depots := []Depot{
		{DepotID: 100000, ManifestID: 0, DepotKey: "ad9b88bbea506f1fdeada87713d73123"},
		{DepotID: 100001, ManifestID: 3816559102876907245},
	}

	// 1. No manifest for the main app -> placeholder dropped.
	got := dropMainAppPlaceholder(&gameEntry{appID: 100000, depots: depots})
	if len(got) != 1 || got[0].DepotID != 100001 {
		t.Fatalf("placeholder not dropped: %+v", got)
	}

	// 2. A matching manifest file in the archive keeps the depot.
	withFile := gameEntry{
		appID:     100000,
		depots:    depots,
		manifests: []manifestEntry{{name: "100000_999.manifest"}},
	}
	got = dropMainAppPlaceholder(&withFile)
	if len(got) != 2 {
		t.Fatalf("depot with shipped manifest must be kept: %+v", got)
	}

	// 3. A pinned manifest id also keeps the depot.
	pinned := gameEntry{appID: 100000, depots: []Depot{{DepotID: 100000, ManifestID: 999}}}
	got = dropMainAppPlaceholder(&pinned)
	if len(got) != 1 {
		t.Fatalf("depot with pinned manifest id must be kept: %+v", got)
	}

	// 4. A non-main depot without a manifest is not this filter's job: it must
	// survive so the downloader can still warn about it later.
	other := gameEntry{appID: 100000, depots: []Depot{{DepotID: 100001, ManifestID: 0}}}
	got = dropMainAppPlaceholder(&other)
	if len(got) != 1 {
		t.Fatalf("non-main depot without manifest must survive for later warnings: %+v", got)
	}
}

func TestSanitizeFolderName(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"Mahou Arms", "Mahou Arms"},
		{"Game: Two", "Game Two"},
		{"A/B\\C?*\"<>|D", "ABCD"},
		{"  Trimmed  ", "Trimmed"},
		{"Trailing. ", "Trailing"},
		{"CON", ""},
		{"com3", ""},
		{"nul", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := sanitizeFolderName(c.in); got != c.want {
			t.Errorf("sanitizeFolderName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestDefaultLookupGameName verifies the resolution cascade: the Steam Store
// API first, then the SteamCMD API for games the store no longer serves.
// Both endpoints are pointed at a local server so the test never hits the
// network.
func TestDefaultLookupGameName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/api/appdetails"):
			switch r.URL.Query().Get("appids") {
			case "1165870":
				w.Write([]byte(`{"1165870":{"success":true,"data":{"name":"Mahou Arms"}}}`))
			case "4242":
				w.Write([]byte(`{"4242":{"success":false}}`))
			case "99999":
				w.Write([]byte(`{"99999":{"success":true,"data":{"name":"Bad/Name: DLC"}}}`))
			default:
				http.NotFound(w, r)
			}
		case strings.Contains(r.URL.Path, "/v1/info/"):
			switch strings.TrimPrefix(r.URL.Path, "/v1/info/") {
			case "105450":
				w.Write([]byte(`{"data":{"105450":{"common":{"name":"Age of Empires\u00ae III (2007)"}}}}`))
			case "1165871":
				w.Write([]byte(`{"data":{"1165871":{}}}`))
			default:
				http.NotFound(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	oldStore, oldCmd := storeAPIBase, steamCmdAPIBase
	storeAPIBase, steamCmdAPIBase = srv.URL, srv.URL
	defer func() { storeAPIBase, steamCmdAPIBase = oldStore, oldCmd }()

	if got := defaultLookupGameName(1165870); got != "Mahou Arms" {
		t.Errorf("1165870 name = %q, want %q", got, "Mahou Arms")
	}
	if got := defaultLookupGameName(4242); got != "" {
		t.Errorf("4242 (success:false, no steamcmd entry) = %q, want empty", got)
	}
	if got := defaultLookupGameName(99999); got != "BadName DLC" {
		t.Errorf("99999 sanitized = %q, want %q", got, "BadName DLC")
	}
	if got := defaultLookupGameName(1); got != "" {
		t.Errorf("unknown appid = %q, want empty", got)
	}
	// Store lookup fails (404), SteamCMD resolves it -> steamcmd name wins.
	if got := defaultLookupGameName(105450); got != "Age of Empires\u00ae III (2007)" {
		t.Errorf("105450 steamcmd fallback = %q, want %q", got, "Age of Empires\u00ae III (2007)")
	}
	// Depot ids come back from steamcmd with an empty data entry -> no name.
	if got := defaultLookupGameName(1165871); got != "" {
		t.Errorf("1165871 (depot id) = %q, want empty", got)
	}
}

// TestResolveGameDir covers folder selection: forced --folder, resolved main
// appid name, depot-id fallback, and the numeric fallback.
func TestResolveGameDir(t *testing.T) {
	old := lookupGameName
	defer func() { lookupGameName = old }()
	lookupGameName = func(id uint32) string {
		switch id {
		case 4242:
			return "Base Game"
		case 4243:
			return "Depot Name"
		default:
			return ""
		}
	}
	base := options{output: "Downloads"}

	g := &gameEntry{appID: 4242, depots: []Depot{{DepotID: 4243}}}
	// Standard naming: "<AppID> - <Name>".
	if dir, named := resolveGameDir(base, g); !named || dir != filepath.Join("Downloads", "4242 - Base Game") {
		t.Errorf("main appid name: dir=%q named=%v, want Downloads/4242 - Base Game", dir, named)
	}

	// Main appid unresolvable -> depot id fallback name, still prefixed with
	// the main AppID.
	g2 := &gameEntry{appID: 9999, depots: []Depot{{DepotID: 4243}}}
	if dir, named := resolveGameDir(base, g2); !named || dir != filepath.Join("Downloads", "9999 - Depot Name") {
		t.Errorf("depot fallback: dir=%q named=%v, want Downloads/9999 - Depot Name", dir, named)
	}

	// Nothing resolves -> numeric folder.
	g3 := &gameEntry{appID: 9999, depots: []Depot{{DepotID: 8888}}}
	if dir, named := resolveGameDir(base, g3); named || dir != filepath.Join("Downloads", "9999") {
		t.Errorf("numeric fallback: dir=%q named=%v, want Downloads/9999", dir, named)
	}

	// --folder override wins over everything and is sanitized.
	over := options{output: "Downloads", folder: "My/Game: Name"}
	if dir, named := resolveGameDir(over, g3); !named || dir != filepath.Join("Downloads", "MyGame Name") {
		t.Errorf("folder override: dir=%q named=%v, want Downloads/MyGame Name", dir, named)
	}
}

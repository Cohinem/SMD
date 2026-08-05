package main

import (
	"archive/zip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "0.1.0"

// nameLookupTimeout bounds each single name-resolution request. Resolution
// cascades across two sources, so worst case is 2x this per appid.
const nameLookupTimeout = 4 * time.Second

// storeAPIBase and steamCmdAPIBase are the two independent sources used to
// resolve an appid to a display name. Steam retired store entries for many
// older/delisted games, so the SteamCMD API is tried as a second source.
// Tests override both to point at a local server.
var (
	storeAPIBase    = "https://store.steampowered.com"
	steamCmdAPIBase = "https://api.steamcmd.net"
)

// lookupGameName resolves an appid to a sanitized display-name folder. It is a
// variable so tests can stub it and avoid network access.
var lookupGameName = defaultLookupGameName

// defaultLookupGameName tries the Steam Store API first, then falls back to
// the SteamCMD API (api.steamcmd.net), which still returns names for many
// games the store endpoint no longer serves (delisted, region-restricted).
func defaultLookupGameName(appID uint32) string {
	if name := storeLookupGameName(appID); name != "" {
		return name
	}
	return steamCmdLookupGameName(appID)
}

func storeLookupGameName(appID uint32) string {
	client := &http.Client{Timeout: nameLookupTimeout}
	url := fmt.Sprintf("%s/api/appdetails?appids=%d&filters=basic", storeAPIBase, appID)
	resp, err := client.Get(url)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var parsed map[string]struct {
		Success bool `json:"success"`
		Data    struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil {
		return ""
	}
	entry, ok := parsed[strconv.FormatUint(uint64(appID), 10)]
	if !ok || !entry.Success || entry.Data.Name == "" {
		return ""
	}
	return sanitizeFolderName(entry.Data.Name)
}

// steamCmdLookupGameName queries api.steamcmd.net, whose data comes from
// Steam's own appinfo. It serves many games the Store API no longer returns;
// ids that are not store products (e.g. depot ids) come back with an empty
// data entry and resolve to "".
func steamCmdLookupGameName(appID uint32) string {
	client := &http.Client{Timeout: nameLookupTimeout}
	url := fmt.Sprintf("%s/v1/info/%d", steamCmdAPIBase, appID)
	resp, err := client.Get(url)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var parsed struct {
		Data map[string]struct {
			Common struct {
				Name string `json:"name"`
			} `json:"common"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil {
		return ""
	}
	entry, ok := parsed.Data[strconv.FormatUint(uint64(appID), 10)]
	if !ok || entry.Common.Name == "" {
		return ""
	}
	return sanitizeFolderName(entry.Common.Name)
}

// sanitizeFolderName makes a display name safe to use as a folder on every
// platform (no separators, drive-letter colons, or Windows-reserved names).
// Returns "" when nothing usable remains; the caller then falls back to the
// numeric appid.
func sanitizeFolderName(name string) string {
	name = strings.TrimSpace(name)
	var b strings.Builder
	for _, r := range name {
		switch r {
		case '/', '\\', ':', '*', '?', '"', '<', '>', '|', 0:
			continue
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimRight(strings.TrimSpace(b.String()), ". ")
	if out == "" {
		return ""
	}
	lower := strings.ToLower(out)
	switch lower {
	case "con", "prn", "aux", "nul":
		return ""
	}
	if len(lower) == 4 && (lower[:3] == "com" || lower[:3] == "lpt") &&
		lower[3] >= '1' && lower[3] <= '9' {
		return ""
	}
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

// resolveGameName tries to find a display-name folder for a game: first the
// main appid, then (for archives whose .lua pins a non-store id) each distinct
// depot id. Returns "" when nothing resolves; the caller falls back to the
// numeric appid.
func resolveGameName(g *gameEntry) string {
	if name := lookupGameName(g.appID); name != "" {
		return name
	}
	seen := map[uint32]bool{g.appID: true}
	for _, d := range g.depots {
		if seen[d.DepotID] {
			continue
		}
		seen[d.DepotID] = true
		if name := lookupGameName(d.DepotID); name != "" {
			return name
		}
	}
	return ""
}

// resolveGameDir decides where a game's files land, using the format:
// "<AppID> - <Game Name>" when a name resolves, or just the numeric AppID
// otherwise. --folder pins the name verbatim, without the AppID prefix.
func resolveGameDir(opts options, g *gameEntry) (dir string, named bool) {
	if opts.folder != "" {
		if name := sanitizeFolderName(opts.folder); name != "" {
			return filepath.Join(opts.output, name), true
		}
	}
	if name := resolveGameName(g); name != "" {
		folder := fmt.Sprintf("%d - %s", g.appID, name)
		return filepath.Join(opts.output, folder), true
	}
	return filepath.Join(opts.output, strconv.FormatUint(uint64(g.appID), 10)), false
}

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:]))
}

type options struct {
	archive string
	output  string
	folder  string
	hosts   []string
	jobs    int
	list    bool
	help    bool
	version bool
}

func usage(w io.Writer) {
	fmt.Fprintf(w, `smd %s - download Steam game files from a manifest archive

Usage:
    smd <archive.zip> [options]

Options:
    -o, --output <dir>    Output directory (default: ./Downloads)
    -f, --folder <name>   Force the game folder name (skip name auto-detection)
    -c, --cdn-host <url>  Steam CDN host to use; repeatable (default: auto-discovered)
    -j, --jobs <n>        Concurrent chunk downloads (default: auto)
    -l, --list            Show every file path that would be written (no download)
    -h, --help            Show this help
    -v, --version         Show version

Each game is written into a "<AppID> - <Game Name>" folder or just the
AppID when no name can be resolved. --folder pins the name explicitly.

The archive must contain .lua files (appid + depot manifests + keys) and
.manifest files.
`, version)
}

func run(args []string) int {
	opts, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n\n", err)
		usage(os.Stderr)
		return exitUsage
	}
	if opts.help {
		usage(os.Stdout)
		return exitOK
	}
	if opts.version {
		fmt.Printf("smd %s\n", version)
		return exitOK
	}

	if opts.archive == "" {
		fmt.Fprintln(os.Stderr, "error: no archive specified")
		usage(os.Stderr)
		return exitUsage
	}
	if opts.output == "" {
		opts.output = "Downloads"
	}
	if opts.folder != "" && sanitizeFolderName(opts.folder) == "" {
		fmt.Fprintf(os.Stderr, "error: --folder %q is not a valid folder name\n", opts.folder)
		return exitUsage
	}

	if opts.list {
		if err := listArchive(opts); err != nil {
			fmt.Fprintf(os.Stderr, "\nerror: %v\n", err)
			return exitError
		}
		return exitOK
	}

	if err := downloadArchive(opts); err != nil {
		fmt.Fprintf(os.Stderr, "\nerror: %v\n", err)
		return exitError
	}
	return exitOK
}

// parseArgs supports flags before and after the positional archive argument,
// both -o and --output spellings, and --flag=value forms.
func parseArgs(args []string) (options, error) {
	var opts options
	var positionals []string

	takeValue := func(i *int, flag, inline string, hasInline bool) (string, error) {
		if hasInline {
			return inline, nil
		}
		if *i+1 >= len(args) {
			return "", fmt.Errorf("flag %s requires a value", flag)
		}
		*i++
		return args[*i], nil
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}

		name := strings.TrimLeft(arg, "-")
		var inline string
		var hasInline bool
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			inline = name[eq+1:]
			name = name[:eq]
			hasInline = true
		}

		switch name {
		case "h", "help":
			opts.help = true
		case "v", "version":
			opts.version = true
		case "l", "list":
			opts.list = true
		case "o", "output":
			v, err := takeValue(&i, name, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.output = v
		case "f", "folder":
			v, err := takeValue(&i, name, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.folder = v
		case "c", "cdn-host":
			v, err := takeValue(&i, name, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.hosts = append(opts.hosts, v)
		case "j", "jobs":
			v, err := takeValue(&i, name, inline, hasInline)
			if err != nil {
				return opts, err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return opts, fmt.Errorf("invalid --jobs value %q", v)
			}
			opts.jobs = n
		default:
			return opts, fmt.Errorf("unknown option %q", arg)
		}
	}

	if len(positionals) > 1 {
		return opts, fmt.Errorf("too many arguments: %s", strings.Join(positionals[1:], " "))
	}
	if len(positionals) == 1 {
		opts.archive = positionals[0]
	}
	return opts, nil
}

// ---- archive scanning -------------------------------------------------------

type manifestEntry struct {
	name string
	data []byte
}

type gameEntry struct {
	dir       string
	appID     uint32
	depots    []Depot
	keys      map[uint32]string // from key.vdf
	manifests []manifestEntry
	// sourceDir is the zip dir these files live in.
}

type rawFiles struct {
	luas      [][]byte
	manifests []manifestEntry
	keyVDF    []byte
}

func downloadArchive(opts options) error {
	zr, err := zip.OpenReader(opts.archive)
	if err != nil {
		return fmt.Errorf("cannot open archive %q: %w", opts.archive, err)
	}
	defer zr.Close()

	games, err := scanArchive(zr)
	if err != nil {
		return err
	}
	if len(games) == 0 {
		return fmt.Errorf("archive %q contains no supported files: expected at least one .lua file plus .manifest files", opts.archive)
	}

	// Resolve each game's output folder (display name when available, else
	// the numeric appid) up front so the detection output shows the layout.
	gameDirs := make(map[uint32]string, len(games))
	for _, g := range games {
		dir, named := resolveGameDir(opts, g)
		gameDirs[g.appID] = dir
		if !named {
			fmt.Fprintf(os.Stderr, "note: could not resolve a display name for AppID %d; using folder %s (or set one with --folder)\n",
				g.appID, filepath.Base(dir))
		}
	}

	fmt.Printf("Archive: %s\n", opts.archive)
	fmt.Printf("Detected %d game(s):\n\n", len(games))
	for i, g := range games {
		fmt.Printf("Game %d: AppID %d (%s)\n", i+1, g.appID, describeGame(g))
		depotDisplay(g)
		fmt.Printf("  → %s\n", gameDirs[g.appID])
		fmt.Println()
	}

	if err := os.MkdirAll(opts.output, 0o755); err != nil {
		return fmt.Errorf("cannot create output directory %q: %w", opts.output, err)
	}

	// Resolve the CDN hosts. Explicit --cdn-host values are used as-is;
	// otherwise the current list is fetched from Steam's content server
	// directory (hosts rotate over time, so no snapshot is shipped) and
	// pre-flighted: entries that do not resolve on this network are dropped
	// with a warning instead of being retried per chunk.
	var cdn *cdnClient
	if len(opts.hosts) > 0 {
		cdn, err = newCDNClient(opts.hosts)
		if err != nil {
			return err
		}
	} else {
		hosts, err := discoverCDNServers(context.Background())
		if err != nil {
			return err
		}
		cdn, err = newCDNClient(hosts)
		if err != nil {
			return err
		}
		dropped, err := cdn.preflight(context.Background())
		if err != nil {
			return err
		}
		for _, d := range dropped {
			fmt.Fprintf(os.Stderr, "warning: CDN host %s does not resolve on this network; skipping it\n", d)
		}
		fmt.Fprintf(os.Stderr, "note: using %d CDN server(s) discovered from Steam\n", len(cdn.hosts))
	}

	var totalPlanned uint64
	for _, g := range games {
		for _, d := range g.depots {
			totalPlanned += d.SizeBytes
		}
	}
	if err := preflightDiskSpace(opts.output, int64(totalPlanned)); err != nil {
		return err
	}

	for _, g := range games {
		if err := downloadGame(cdn, opts, g, gameDirs[g.appID]); err != nil {
			return err
		}
	}
	return nil
}

func describeGame(g *gameEntry) string {
	var dlcs []string
	for _, d := range g.depots {
		if d.DepotID != g.appID {
			dlcs = append(dlcs, strconv.FormatUint(uint64(d.DepotID), 10))
		}
	}
	if len(dlcs) == 0 {
		return "base game only"
	}
	sort.Slice(dlcs, func(a, b int) bool { return dlcs[a] < dlcs[b] })
	return "base game + DLC: " + strings.Join(dlcs, ", ")
}

func depotDisplay(g *gameEntry) {
	for _, d := range g.depots {
		size := "--"
		if d.SizeBytes > 0 {
			size = formatBytes(int64(d.SizeBytes))
		}
		enc := ""
		if d.DepotKey != "" {
			enc = "  [encrypted, key present]"
		}
		fmt.Printf("  Depot %-8d manifest %-20d %s%s\n", d.DepotID, d.ManifestID, size, enc)
	}
}

// scanArchive groups .lua / .manifest / key.vdf entries by directory and
// builds one gameEntry per directory that contains a parseable .lua file.
func scanArchive(zr *zip.ReadCloser) ([]*gameEntry, error) {
	byDir := map[string]*rawFiles{}

	for _, f := range zr.File {
		name := f.Name
		dir := path.Dir(strings.TrimSuffix(strings.ReplaceAll(name, "\\", "/"), "/"))
		if dir == "/" || dir == "." {
			dir = ""
		}
		base := strings.ToLower(path.Base(name))

		switch {
		case strings.HasSuffix(base, ".lua"):
			data, err := readZipEntry(f)
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", name, err)
			}
			raw := ensureRaw(byDir, dir)
			raw.luas = append(raw.luas, data)
		case strings.HasSuffix(base, ".manifest"):
			data, err := readZipEntry(f)
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", name, err)
			}
			raw := ensureRaw(byDir, dir)
			raw.manifests = append(raw.manifests, manifestEntry{name: name, data: data})
		case strings.EqualFold(base, "key.vdf"):
			data, err := readZipEntry(f)
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", name, err)
			}
			raw := ensureRaw(byDir, dir)
			raw.keyVDF = data
		}
	}

	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	var games []*gameEntry
	for _, dir := range dirs {
		raw := byDir[dir]
		if len(raw.luas) == 0 {
			continue
		}
		var parsed *LuaResult
		for _, luaData := range raw.luas {
			res, err := ParseLua(string(luaData))
			if err == nil {
				parsed = &res
				break
			}
		}
		if parsed == nil {
			fmt.Fprintf(os.Stderr, "warning: skipping %s: no .lua file in this directory parsed successfully\n", dirLabel(dir))
			continue
		}
		g := &gameEntry{
			dir:    dir,
			appID:  parsed.MainAppID,
			depots: parsed.Depots,
			keys:   map[uint32]string{},
		}
		if len(raw.keyVDF) > 0 {
			g.keys = ParseKeyVDF(string(raw.keyVDF), false)
		}
		for i := range g.depots {
			if k, ok := g.keys[g.depots[i].DepotID]; ok && g.depots[i].DepotKey == "" {
				g.depots[i].DepotKey = k
			}
		}
		g.manifests = raw.manifests
		g.depots = dropMainAppPlaceholder(g)
		games = append(games, g)
	}
	return games, nil
}

// dropMainAppPlaceholder removes the main-application depot entry when it is
// a Hubcap-style anchor rather than a real download depot. Hubcap archives
// key the "-- MAIN APPLICATION" addappid line (addappid(id, 1, "key")) but
// never ship a manifest for it, so without this it would surface as a phantom
// "manifest 0" depot and emit a spurious "skipped" warning for every game.
// The entry is kept when the lua pins a manifest id for it or the archive
// contains a matching {appID}_{manifest}.manifest file.
func dropMainAppPlaceholder(g *gameEntry) []Depot {
	out := make([]Depot, 0, len(g.depots))
	for _, d := range g.depots {
		if d.DepotID == g.appID && d.ManifestID == 0 && !hasManifestFor(g.manifests, g.appID) {
			continue
		}
		out = append(out, d)
	}
	return out
}

// hasManifestFor reports whether the archive contains a manifest file named
// after the depot ({depotID}_{manifest}.manifest), the convention these
// archives use.
func hasManifestFor(entries []manifestEntry, depotID uint32) bool {
	prefix := fmt.Sprintf("%d_", depotID)
	for _, e := range entries {
		stem := strings.TrimSuffix(strings.ToLower(path.Base(e.name)), ".manifest")
		if !strings.HasPrefix(stem, prefix) {
			continue
		}
		if _, err := strconv.ParseUint(strings.TrimPrefix(stem, prefix), 10, 64); err == nil {
			return true
		}
	}
	return false
}

func dirLabel(dir string) string {
	if dir == "" {
		return "(archive root)"
	}
	return dir
}

func readZipEntry(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func ensureRaw(byDir map[string]*rawFiles, dir string) *rawFiles {
	r := byDir[dir]
	if r == nil {
		r = &rawFiles{}
		byDir[dir] = r
	}
	return r
}

// ---- dry-run listing ---------------------------------------------------------

// listArchive parses every manifest in the archive and prints each file path
// exactly as it would be written to disk, without downloading anything.
// This is the definitive check for "where will my files land".
func listArchive(opts options) error {
	zr, err := zip.OpenReader(opts.archive)
	if err != nil {
		return fmt.Errorf("cannot open archive %q: %w", opts.archive, err)
	}
	defer zr.Close()

	games, err := scanArchive(zr)
	if err != nil {
		return err
	}
	if len(games) == 0 {
		return fmt.Errorf("archive %q contains no supported files: expected at least one .lua file plus .manifest files", opts.archive)
	}

	fmt.Printf("Archive: %s\n", opts.archive)
	var totalFiles, totalBytes uint64
	for i, g := range games {
		fmt.Printf("\nGame %d: AppID %d (%s)\n", i+1, g.appID, describeGame(g))
		root, _ := resolveGameDir(opts, g)
		for _, dep := range g.depots {
			m, err := findManifest(dep, g.manifests)
			if err != nil {
				fmt.Printf("  Depot %d (manifest %d): SKIPPED — %v\n", dep.DepotID, dep.ManifestID, err)
				continue
			}
			key, err := decodeDepotKey(dep.DepotKey)
			if err != nil {
				fmt.Printf("  Depot %d (manifest %d): SKIPPED — %v\n", dep.DepotID, dep.ManifestID, err)
				continue
			}
			parsed, err := ParseManifest(m.data, key)
			if err != nil {
				fmt.Printf("  Depot %d (manifest %d): SKIPPED — invalid manifest: %v\n", dep.DepotID, dep.ManifestID, err)
				continue
			}

			var names []string
			var nFiles, nBytes uint64
			for _, f := range parsed.Files {
				if f.Flags&flagDirectory != 0 {
					continue
				}
				names = append(names, f.Filename)
				nFiles++
				nBytes += f.Size
			}
			sort.Strings(names)
			fmt.Printf("  Depot %d (manifest %d): %d files, %s\n", dep.DepotID, dep.ManifestID, nFiles, formatBytes(int64(nBytes)))
			for _, n := range names {
				rel, err := safeRelPath(n)
				if err != nil {
					fmt.Printf("    %q — SKIPPED: %v\n", n, err)
					continue
				}
				fmt.Printf("    %s  →  %s\n", n, filepath.Join(root, rel))
			}
			totalFiles += nFiles
			totalBytes += nBytes
		}
	}
	fmt.Printf("\n%d file(s), %s total — would be written under %s\n",
		totalFiles, formatBytes(int64(totalBytes)), opts.output)
	return nil
}

// ---- per-game download ------------------------------------------------------

func downloadGame(cdn *cdnClient, opts options, g *gameEntry, gameDir string) error {
	d := newDownloader(cdn, opts.jobs)

	// Match manifests to depots and plan files for every depot in one pass so
	// shared chunks across depots are still deduplicated per depot.
	planned := 0
	var missing []string
	for _, dep := range g.depots {
		m, err := findManifest(dep, g.manifests)
		if err != nil {
			missing = append(missing, fmt.Sprintf("depot %d (manifest %d): %v", dep.DepotID, dep.ManifestID, err))
			continue
		}
		key, err := decodeDepotKey(dep.DepotKey)
		if err != nil {
			missing = append(missing, fmt.Sprintf("depot %d: %v", dep.DepotID, err))
			continue
		}
		parsed, err := ParseManifest(m.data, key)
		if err != nil {
			return fmt.Errorf("depot %d: invalid manifest %d: %w", dep.DepotID, dep.ManifestID, err)
		}
		if parsed.DepotID != 0 && parsed.DepotID != dep.DepotID {
			fmt.Fprintf(os.Stderr, "warning: depot %d manifest %d reports depot id %d; continuing anyway\n",
				dep.DepotID, dep.ManifestID, parsed.DepotID)
		}
		job := &depotJob{DepotID: dep.DepotID, Manifest: parsed, Key: key}
		if err := d.planFiles(job, gameDir); err != nil {
			return fmt.Errorf("depot %d: %w", dep.DepotID, err)
		}
		planned++
		dep.SizeBytes = parsed.TotalSize
	}

	if planned == 0 {
		if len(missing) > 0 {
			return fmt.Errorf("no depots could be planned for AppID %d:\n  %s", g.appID, strings.Join(missing, "\n  "))
		}
		return fmt.Errorf("no depots to download for AppID %d", g.appID)
	}
	for _, m := range missing {
		fmt.Fprintf(os.Stderr, "warning: skipped %s\n", m)
	}

	total := d.totalBytes.Load()
	if total == 0 {
		fmt.Printf("AppID %d: everything is already downloaded (0 bytes needed).\n", g.appID)
		return nil
	}

	fmt.Printf("AppID %d: downloading %s into %s\n", g.appID, formatBytes(total), gameDir)

	interactive := isTerminal(os.Stderr)
	stop := make(chan struct{})
	var prog *progress
	if interactive {
		prog = newProgress()
		prog.enable()
		go func() {
			prog.run(total, func() (int64, uint32, int64, int64, int64, int64) {
				return d.downBytes.Load(), uint32(d.depotID.Load()),
					d.filesDone.Load(), d.filesTotal.Load(),
					d.chunksDone.Load(), d.chunksTotal.Load()
			}, stop)
		}()
	}

	err := d.run(nil)

	if interactive {
		close(stop)
		prog.finish()
	}
	if err != nil {
		trimTerminalProgress()
		return fmt.Errorf("AppID %d download failed (partial files may remain; re-run to resume): %w", g.appID, err)
	}

	trimTerminalProgress()
	fmt.Printf("AppID %d: done — %s downloaded (%d files) → %s\n",
		g.appID, formatBytes(d.downBytes.Load()), d.filesDone.Load(), gameDir)
	return nil
}

// findManifest locates the .manifest bytes for a depot: first by the
// `{depot}_{manifest}.manifest` naming convention, then by parsing candidate
// manifests and matching their metadata.
func findManifest(dep Depot, entries []manifestEntry) (*manifestEntry, error) {
	var wanted string
	if dep.ManifestID != 0 {
		wanted = fmt.Sprintf("%d_%d", dep.DepotID, dep.ManifestID)
		for i := range entries {
			base := path.Base(entries[i].name)
			stem := strings.TrimSuffix(strings.ToLower(base), ".manifest")
			if stem == wanted {
				return &entries[i], nil
			}
		}
	}
	// Fallback: inspect manifest metadata (depot id + manifest gid). When the
	// lua pinned no manifest id, any manifest for this depot id is accepted.
	var lastErr error
	for i := range entries {
		parsed, err := ParseManifest(entries[i].data, nil)
		if err != nil {
			lastErr = err
			continue
		}
		if parsed.DepotID == dep.DepotID && (dep.ManifestID == 0 || parsed.GIDManifest == dep.ManifestID) {
			return &entries[i], nil
		}
	}
	if dep.ManifestID == 0 {
		return nil, errors.New("no manifest id in .lua and no matching manifest file")
	}
	if lastErr == nil {
		lastErr = errors.New("no manifest with matching metadata")
	}
	return nil, fmt.Errorf("manifest file missing (%s): %v", wanted, lastErr)
}

func decodeDepotKey(hexKey string) ([]byte, error) {
	if hexKey == "" {
		return nil, nil
	}
	h := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(hexKey), "0x"), "0X")
	raw, err := hex.DecodeString(h)
	if err != nil {
		return nil, fmt.Errorf("invalid depot key: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("depot key must decode to 32 bytes, got %d", len(raw))
	}
	return raw, nil
}

var errNoRecognizedEntries = errors.New("the file does not contain any recognised entries: expected addappid(...) or setManifestid(...) calls")

// preflightDiskSpace warns when the output filesystem clearly lacks room.
func preflightDiskSpace(dir string, needed int64) error {
	if needed <= 0 {
		return nil
	}
	free, ok := freeDiskBytes(dir)
	if !ok {
		return nil
	}
	if free < needed {
		return fmt.Errorf("insufficient disk space on %s: need %s, only %s free",
			dir, formatBytes(needed), formatBytes(free))
	}
	return nil
}

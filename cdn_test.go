package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// hostname that must never resolve (RFC 2606 reserved .invalid TLD).
const nopeHost = "http://smd-must-not-resolve.invalid"

func TestPreflightDropsUnresolvableHosts(t *testing.T) {
	c, err := newCDNClient([]string{
		"http://127.0.0.1:1", // IP literal: resolves
		nopeHost,             // guaranteed NXDOMAIN
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dropped, err := c.preflight(ctx)
	if err != nil {
		t.Fatalf("preflight: %v", err)
	}
	if len(dropped) != 1 || !strings.Contains(dropped[0], ".invalid") {
		t.Fatalf("expected the .invalid host dropped, got %v", dropped)
	}
	if got := len(c.hosts); got != 1 {
		t.Fatalf("expected 1 host kept, got %d", got)
	}
}

func TestPreflightAllDropped(t *testing.T) {
	c, err := newCDNClient([]string{nopeHost})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := c.preflight(ctx); err == nil {
		t.Fatal("expected an error when every host fails DNS")
	} else if !strings.Contains(err.Error(), "--cdn-host") {
		t.Fatalf("error should point at --cdn-host, got: %v", err)
	}
}

// TestFetchChunkSweepsToLiveHost verifies the retry loop reaches a live host
// even when a dead host appears earlier in the list.
func TestFetchChunkSweepsToLiveHost(t *testing.T) {
	blob := []byte("sweep-chunk-data")
	sha := sha1Hex(blob)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/chunk/"+sha) {
			w.Write(blob)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	c, err := newCDNClient([]string{nopeHost, srv.URL}) // dead host first
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	got, err := c.fetchChunk(ctx, 570, sha, uint32(len(blob)))
	if err != nil {
		t.Fatalf("fetchChunk: %v", err)
	}
	if string(got) != string(blob) {
		t.Fatalf("data mismatch: got %q", got)
	}
}

// TestFetchChunkAuthRefusal verifies HTTP 403 is reported as an auth problem
// instead of being retried across hosts.
func TestFetchChunkRoundRobinDistribution(t *testing.T) {
	blob := []byte("round-robin-chunk")
	sha := sha1Hex(blob)
	var counts [3]atomic.Int64
	servers := make([]*httptest.Server, 0, len(counts))
	for i := range counts {
		index := i
		servers = append(servers, httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/chunk/"+sha) {
				counts[index].Add(1)
				w.Write(blob)
				return
			}
			http.NotFound(w, r)
		})))
		defer servers[i].Close()
	}

	bases := make([]string, 0, len(servers))
	for _, server := range servers {
		bases = append(bases, server.URL)
	}
	c, err := newCDNClient(bases)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for i := 0; i < 30; i++ {
		if _, err := c.fetchChunk(ctx, 570, sha, uint32(len(blob))); err != nil {
			t.Fatalf("fetchChunk %d: %v", i, err)
		}
	}
	for i, count := range counts {
		if got := count.Load(); got != 10 {
			t.Errorf("server %d handled %d requests, want 10", i, got)
		}
	}
}

func TestFetchChunkAuthRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "access denied", http.StatusForbidden)
	}))
	defer srv.Close()

	c, err := newCDNClient([]string{srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err = c.fetchChunk(ctx, 570, strings.Repeat("0", 40), 100)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "requires Steam CDN authentication") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// serveDirectory spins up a fake Steam content server directory and points
// the package's endpoint variable at it. The handler must be safe for the
// one request each test makes.
func serveDirectory(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	old := contentServerDirectoryURL
	contentServerDirectoryURL = srv.URL
	t.Cleanup(func() { contentServerDirectoryURL = old })
}

// TestDiscoverCDNServers exercises a realistic GetServersForSteamPipe payload:
// CDN + SteamCache entries are kept, other types are filtered out, HTTPS is
// chosen per https_support, duplicate hosts collapse, and the list is sorted.
func TestDiscoverCDNServers(t *testing.T) {
	var gotQuery string
	serveDirectory(t, func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"response":{"servers":[
			{"type":"SteamCache","host":"cache9-iad1.steamcontent.com","https_support":"mandatory"},
			{"type":"CDN","host":"content2-ord1.steamcontent.com","https_support":"optional"},
			{"type":"CDN","host":"legacy.steamcontent.com","https_support":"none"},
			{"type":"CDN","host":"nohint.steamcontent.com","https_support":""},
			{"type":"SteamCache","host":"cache9-iad1.steamcontent.com","https_support":"mandatory"},
			{"type":"Relay","host":"relay.example.com","https_support":"mandatory"},
			{"type":"CDN","host":"","https_support":"mandatory"}
		]}}`)
	})

	hosts, err := discoverCDNServers(context.Background())
	if err != nil {
		t.Fatalf("discoverCDNServers: %v", err)
	}
	want := []string{
		"http://legacy.steamcontent.com",
		"http://nohint.steamcontent.com",
		"https://cache9-iad1.steamcontent.com",
		"https://content2-ord1.steamcontent.com",
	}
	if !reflect.DeepEqual(hosts, want) {
		t.Fatalf("hosts = %v, want %v", hosts, want)
	}
	if !strings.Contains(gotQuery, "cell_id=0") || !strings.Contains(gotQuery, "max_servers=20") {
		t.Fatalf("request missing expected query params, got %q", gotQuery)
	}
}

func TestDiscoverCDNServersHTTPError(t *testing.T) {
	serveDirectory(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	if _, err := discoverCDNServers(context.Background()); err == nil {
		t.Fatal("expected an error for HTTP 500")
	} else if !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestDiscoverCDNServersBadJSON(t *testing.T) {
	serveDirectory(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "this is not json")
	})
	if _, err := discoverCDNServers(context.Background()); err == nil {
		t.Fatal("expected an error for invalid JSON")
	}
}

func TestDiscoverCDNServersEmpty(t *testing.T) {
	serveDirectory(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"response":{"servers":[]}}`)
	})
	if _, err := discoverCDNServers(context.Background()); err == nil {
		t.Fatal("expected an error when Steam returns no servers")
	} else if !strings.Contains(err.Error(), "--cdn-host") {
		t.Fatalf("error should point at --cdn-host, got: %v", err)
	}
}

func TestDiscoverCDNServersNoUsableTypes(t *testing.T) {
	serveDirectory(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"response":{"servers":[
			{"type":"Relay","host":"relay.example.com","https_support":"mandatory"},
			{"type":"CM","host":"cm.example.com","https_support":"mandatory"}
		]}}`)
	})
	if _, err := discoverCDNServers(context.Background()); err == nil {
		t.Fatal("expected an error when no CDN/SteamCache entries exist")
	}
}

// TestNewCDNClientRequiresHosts ensures the CDN client refuses to run without
// an explicit host list now that there is no built-in default list.
func TestNewCDNClientRequiresHosts(t *testing.T) {
	if _, err := newCDNClient(nil); err == nil {
		t.Fatal("expected an error for an empty host list")
	}
	if _, err := newCDNClient([]string{"", "  "}); err == nil {
		t.Fatal("expected an error when only blank hosts are given")
	}
}

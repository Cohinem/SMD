package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// contentServerDirectoryURL is Steam's public WebAPI endpoint that returns the
// current list of content servers. It is a variable so tests can point it at
// a local server. The CLI queries it over plain HTTPS so it stays a self-contained HTTP client.
var contentServerDirectoryURL = "https://api.steampowered.com/IContentServerDirectoryService/GetServersForSteamPipe/v1/"

// discoverCDNServers asks Steam for the current content server list and
// returns the usable host bases (e.g. https://cache9-iad1.steamcontent.com).
// Steam rotates and retires hosts over time, so the list is always fetched
// fresh instead of shipping a hardcoded snapshot. Only "CDN" and
// "SteamCache" servers are used, and hosts that do not advertise HTTPS
// support are requested over plain http via its https_support check.
func discoverCDNServers(ctx context.Context) ([]string, error) {
	u, err := url.Parse(contentServerDirectoryURL)
	if err != nil {
		return nil, fmt.Errorf("invalid content server directory URL: %w", err)
	}
	q := u.Query()
	q.Set("cell_id", "0")
	q.Set("max_servers", "20")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("content server directory request: %w", err)
	}
	req.Header.Set("User-Agent", "smd/"+version)

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach Steam's content server directory (%s): %w", u.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("Steam content server directory returned HTTP %d: %s",
			resp.StatusCode, strings.TrimSpace(string(msg)))
	}

	var parsed struct {
		Response struct {
			Servers []struct {
				Type        string `json:"type"`
				Host        string `json:"host"`
				HTTPSupport string `json:"https_support"`
			} `json:"servers"`
		} `json:"response"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("cannot parse Steam content server directory response: %w", err)
	}

	seen := map[string]bool{}
	var bases []string
	for _, s := range parsed.Response.Servers {
		if s.Type != "CDN" && s.Type != "SteamCache" {
			continue
		}
		host := strings.TrimSpace(s.Host)
		if host == "" {
			continue
		}
		scheme := "http"
		if s.HTTPSupport != "" && !strings.EqualFold(s.HTTPSupport, "none") {
			scheme = "https"
		}
		base := scheme + "://" + host
		if seen[base] {
			continue
		}
		seen[base] = true
		bases = append(bases, base)
	}
	if len(bases) == 0 {
		return nil, errors.New("Steam returned no usable CDN servers; try again later or specify a host with --cdn-host")
	}
	sort.Strings(bases)
	return bases, nil
}

const (
	chunkRequestTimeout = 60 * time.Second
	hostFailureCooldown = 30 * time.Second
)

// httpStatusError is returned when the CDN answers with a non-200 status.
type httpStatusError struct {
	status int
	body   string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.status, e.body)
}

// cdnClient manages a pool of CDN hosts with per-host failure cooldown and
// connection reuse through a single shared http.Transport.
type cdnClient struct {
	mu     sync.Mutex
	hosts  []*cdnHost
	client *http.Client

	// nextHost spreads independent chunk requests across all healthy CDN
	// servers instead of sending every request to the first configured host.
	// This is atomic because chunks are fetched concurrently by the worker pool.
	nextHost atomic.Uint64
}

type cdnHost struct {
	base      string // e.g. https://cache9-iad1.steamcontent.com
	failUntil time.Time
}

// newCDNClient normalizes the given host bases. An empty list is an error:
// hosts come from --cdn-host or are discovered from Steam at startup.
func newCDNClient(bases []string) (*cdnClient, error) {
	seen := map[string]bool{}
	var hosts []*cdnHost
	for _, b := range bases {
		b = strings.TrimRight(strings.TrimSpace(b), "/")
		if b == "" {
			continue
		}
		if !strings.HasPrefix(b, "http://") && !strings.HasPrefix(b, "https://") {
			b = "https://" + b
		}
		if seen[b] {
			continue
		}
		seen[b] = true
		hosts = append(hosts, &cdnHost{base: b})
	}
	if len(hosts) == 0 {
		return nil, errors.New("no CDN hosts configured")
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   32,
		MaxConnsPerHost:       64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
	}

	return &cdnClient{
		hosts:  hosts,
		client: &http.Client{Transport: transport},
	}, nil
}

// preflight resolves every configured host once at startup and drops the ones
// that do not resolve, so the retry loop never wastes attempts on retired
// hostnames. It returns the dropped hostnames and an error if none remain.
// It is used for hosts discovered from Steam (whose list can contain entries
// blocked on the user's network); hosts supplied via --cdn-host are trusted
// as-is.
func (c *cdnClient) preflight(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	c.mu.Lock()
	defer c.mu.Unlock()

	var dropped []string
	kept := make([]*cdnHost, 0, len(c.hosts))
	for _, h := range c.hosts {
		u, err := url.Parse(h.base)
		if err != nil {
			dropped = append(dropped, h.base)
			continue
		}
		if addrs, err := net.DefaultResolver.LookupHost(ctx, u.Hostname()); err != nil || len(addrs) == 0 {
			dropped = append(dropped, h.base)
			continue
		}
		kept = append(kept, h)
	}
	c.hosts = kept
	if len(c.hosts) == 0 {
		return dropped, fmt.Errorf(
			"no Steam CDN host resolves on this network (checked: %s); check your network/DNS or provide a working host with --cdn-host",
			strings.Join(dropped, ", "))
	}
	return dropped, nil
}

// healthyHosts returns the hosts currently out of cooldown. When every host is
// in cooldown it returns all of them (oldest first) so we keep trying rather
// than giving up.
func (c *cdnClient) healthyHosts() []*cdnHost {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	var out []*cdnHost
	for _, h := range c.hosts {
		if now.Before(h.failUntil) {
			continue
		}
		out = append(out, h)
	}
	if len(out) == 0 {
		out = append(out, c.hosts...)
		sort.SliceStable(out, func(i, j int) bool { return out[i].failUntil.Before(out[j].failUntil) })
	}

	// Rotate the sweep start for every request. With N healthy hosts, request
	// i starts at host i mod N, while still sweeping the remaining hosts when
	// the preferred one fails. This both balances load and preserves failover.
	if len(out) > 1 {
		start := int(c.nextHost.Add(1)-1) % len(out)
		if start != 0 {
			rotated := make([]*cdnHost, 0, len(out))
			rotated = append(rotated, out[start:]...)
			rotated = append(rotated, out[:start]...)
			out = rotated
		}
	}
	return out
}

func (c *cdnClient) markFailed(h *cdnHost) {
	c.mu.Lock()
	h.failUntil = time.Now().Add(hostFailureCooldown)
	c.mu.Unlock()
}

// fetchChunk downloads one chunk's raw bytes from the CDN. Each attempt sweeps
// every currently-healthy host, so a live host is reached even when most of
// the list is dead or in cooldown.
func (c *cdnClient) fetchChunk(ctx context.Context, depotID uint32, shaHex string, expectedSize uint32) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoffFor(attempt)):
			}
		}
		for _, host := range c.healthyHosts() {
			url := fmt.Sprintf("%s/depot/%d/chunk/%s", host.base, depotID, shaHex)
			data, err := c.get(ctx, url)
			if err != nil {
				// 401/403 means the depot itself needs Steam auth; no other
				// host will behave differently, so fail fast and clearly.
				var hse *httpStatusError
				if errors.As(err, &hse) && (hse.status == http.StatusUnauthorized || hse.status == http.StatusForbidden) {
					msg := fmt.Sprintf("Steam CDN refused the chunk (HTTP %d): this depot requires Steam CDN authentication, which the anonymous CLI cannot provide; use a Steam-authenticated downloader for this depot", hse.status)
					if hse.body != "" {
						msg += ": " + hse.body
					}
					return nil, errors.New(msg)
				}
				lastErr = err
				var dnsErr *net.DNSError
				if errors.As(err, &dnsErr) {
					lastErr = fmt.Errorf("cannot resolve %s (%v); the host may have been retired by Steam or DNS is restricted on this network — override with --cdn-host", host.base, dnsErr)
				}
				c.markFailed(host)
				continue
			}
			if expectedSize > 0 && uint32(len(data)) != expectedSize {
				lastErr = fmt.Errorf("chunk size mismatch from %s: got %d, expected %d", host.base, len(data), expectedSize)
				c.markFailed(host)
				continue
			}
			// Chunk identity is verified after decoding (the manifest id is the
			// SHA-1 of the decoded data on current manifests, and of the raw
			// bytes on classic ones) — see downloader.process.
			return data, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("download failed after retries: %w", lastErr)
}

func (c *cdnClient) get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "smd/"+version)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, &httpStatusError{status: resp.StatusCode, body: strings.TrimSpace(string(msg))}
	}
	return io.ReadAll(io.LimitReader(resp.Body, expectedChunkLimit))
}

const expectedChunkLimit int64 = 512 << 20 // sanity cap: no single chunk exceeds 512 MiB

func backoffFor(attempt int) time.Duration {
	d := time.Duration(250*(1<<uint(attempt))) * time.Millisecond
	jitter := time.Duration(rand.Intn(150)) * time.Millisecond
	return d + jitter
}

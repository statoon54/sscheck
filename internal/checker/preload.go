package checker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// defaultPreloadAPI is the status endpoint of hstspreload.org, the only
// third party a scan can talk to, and only when HSTSPreloadCheck is on.
const defaultPreloadAPI = "https://hstspreload.org/api/v2/status"

// maxPreloadAnswer caps the size of an answer of the API that is read.
const maxPreloadAnswer = 64 << 10

// preloadEntry is the cached answer for one host; once makes the concurrent
// workers asking for the same host share a single request.
type preloadEntry struct {
	once   sync.Once
	listed bool
	err    error
	// cut is set when the context of the caller that made the lookup ended
	// it: the answer is that caller's only.
	cut bool
}

// preloadCache holds the answers of the preload API for one Checker.
type preloadCache struct {
	mu      sync.Mutex
	entries map[string]*preloadEntry
}

// forget drops e, so that a lookup that ctx cut is not remembered.
func (p *preloadCache) forget(host string, e *preloadEntry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.entries[host] == e {
		delete(p.entries, host)
	}
}

func (p *preloadCache) entry(host string) *preloadEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.entries == nil {
		p.entries = map[string]*preloadEntry{}
	}
	e, ok := p.entries[host]
	if !ok {
		e = &preloadEntry{}
		p.entries[host] = e
	}
	return e
}

// preloaded reports whether host is in Chromium's HSTS preload list, which
// is what Observatory's isHstsPreloaded decides: the host itself, or a parent
// domain listed with include_subdomains. hstspreload.org's status endpoint
// applies that rule itself (a covered subdomain is "preloaded", with the
// parent in preloadedDomain), so the host is the only domain to ask about.
// Answers, failures included, are cached per Checker, except a lookup cut by
// ctx (cancelled or past its deadline), which is a failure for this caller
// only and is asked again next time: a caller that was waiting for it asks
// again at once, with its own context. An IP address is never sent to the API.
func (c *Checker) preloaded(ctx context.Context, host string) (bool, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if host == "" || net.ParseIP(host) != nil {
		return false, nil
	}
	for {
		e := c.preload.entry(host)
		e.once.Do(func() {
			e.listed, e.err = c.queryPreload(ctx, host)
			e.cut = e.err != nil && ctx.Err() != nil
		})
		if !e.cut {
			return e.listed, e.err
		}
		c.preload.forget(host, e)
		if ctx.Err() != nil {
			return e.listed, e.err
		}
	}
}

// queryPreload asks the API about one domain, with a client that carries
// neither the user's cookie nor custom headers, bounded by the timeout.
func (c *Checker) queryPreload(ctx context.Context, host string) (bool, error) {
	u := c.preloadAPI + "?domain=" + url.QueryEscape(host)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return false, fmt.Errorf("creating the preload request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.preloadClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("asking the preload list: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("preload list answered %s", resp.Status)
	}
	var answer struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxPreloadAnswer)).Decode(&answer); err != nil {
		return false, fmt.Errorf("reading the preload answer: %w", err)
	}
	return answer.Status == "preloaded", nil
}

// allPreloaded reports whether every host of the redirect chain is preloaded
// (Observatory's route.every(isHstsPreloaded)); a failed lookup, or one cut by
// ctx, counts as no.
func (c *Checker) allPreloaded(ctx context.Context, hops []hop) bool {
	for _, h := range hops {
		if ok, err := c.preloaded(ctx, h.URL.Hostname()); err != nil || !ok {
			return false
		}
	}
	return len(hops) > 0
}

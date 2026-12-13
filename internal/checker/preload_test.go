package checker

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakePreloadAPI stands in for hstspreload.org: answers maps a domain to the
// status the API gives it ("preloaded" for a domain covered through a parent
// carries the parent in preloadedDomain, as the real API does).
type fakePreloadAPI struct {
	*httptest.Server
	hits    atomic.Int32
	mu      sync.Mutex
	queries []string
	headers []http.Header
}

func newFakePreloadAPI(t *testing.T, answers map[string]string) *fakePreloadAPI {
	t.Helper()
	f := &fakePreloadAPI{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		domain := r.URL.Query().Get("domain")
		f.mu.Lock()
		f.queries = append(f.queries, domain)
		f.headers = append(f.headers, r.Header.Clone())
		f.mu.Unlock()
		status, ok := answers[domain]
		if !ok {
			status = "unknown"
		}
		answer := map[string]any{"name": domain, "status": status, "preloadedDomain": ""}
		if err := json.NewEncoder(w).Encode(answer); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func TestPreloaded(t *testing.T) {
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer broken.Close()
	garbage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, "not json"); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	}))
	defer garbage.Close()

	api := newFakePreloadAPI(t, map[string]string{
		"github.com":     "preloaded",
		"www.github.com": "preloaded", // covered by github.com's include_subdomains
		"soon.test":      "pending",
	})
	tests := []struct {
		name    string
		url     string
		host    string
		want    bool
		wantErr bool
	}{
		{"preloaded", api.URL, "github.com", true, false},
		{"covered through a parent", api.URL, "www.github.com", true, false},
		{"case and trailing dot", api.URL, "GitHub.com.", true, false},
		{"unknown", api.URL, "example.org", false, false},
		{"pending is not preloaded", api.URL, "soon.test", false, false},
		{"server error", broken.URL, "github.com", false, true},
		{"invalid answer", garbage.URL, "github.com", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New(&Options{Timeout: 5, HSTSPreloadCheck: true})
			c.preloadAPI = tt.url
			got, err := c.preloaded(context.Background(), tt.host)
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Errorf("preloaded(%q) = %v, %v; want %v, error %v", tt.host, got, err, tt.want, tt.wantErr)
			}
		})
	}

	t.Run("an IP address is not asked", func(t *testing.T) {
		before := api.hits.Load()
		c := New(&Options{Timeout: 5, HSTSPreloadCheck: true})
		c.preloadAPI = api.URL
		for _, ip := range []string{"127.0.0.1", "::1", "[::1]"} {
			if got, err := c.preloaded(context.Background(), ip); got || err != nil {
				t.Errorf("preloaded(%q) = %v, %v", ip, got, err)
			}
		}
		if api.hits.Load() != before {
			t.Error("the API was asked about an IP address")
		}
	})

	t.Run("no credential goes to the API", func(t *testing.T) {
		c := New(&Options{
			Timeout: 5, HSTSPreloadCheck: true, Cookie: "session=secret",
			CustomHeaders: map[string]string{"Authorization": "Bearer secret"},
		})
		c.preloadAPI = api.URL
		if _, err := c.preloaded(context.Background(), "cred.test"); err != nil {
			t.Fatal(err)
		}
		api.mu.Lock()
		defer api.mu.Unlock()
		h := api.headers[len(api.headers)-1]
		if h.Get("Cookie") != "" || h.Get("Authorization") != "" {
			t.Errorf("credentials sent to the API: %v", h)
		}
	})
}

func TestPreloadedCache(t *testing.T) {
	api := newFakePreloadAPI(t, map[string]string{"github.com": "preloaded"})
	c := New(&Options{Timeout: 5, HSTSPreloadCheck: true})
	c.preloadAPI = api.URL
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if got, err := c.preloaded(context.Background(), "github.com"); !got || err != nil {
				t.Errorf("preloaded = %v, %v", got, err)
			}
		})
	}
	wg.Wait()
	if n := api.hits.Load(); n != 1 {
		t.Errorf("%d API requests for one host, want 1", n)
	}
	if _, err := c.preloaded(context.Background(), "other.test"); err != nil || api.hits.Load() != 2 {
		t.Errorf("a second host should cost one more request (hits %d, err %v)", api.hits.Load(), err)
	}
}

// goodHeaders gives a site every Observatory bonus, so that the HSTS result is
// the only thing that varies.
func goodHeaders(w http.ResponseWriter, hsts string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Embedder-Policy", "require-corp")
	if hsts != "" {
		h.Set("Strict-Transport-Security", hsts)
	}
}

const (
	hstsPreloadDirectives = "max-age=63072000; includeSubDomains; preload"
	hstsPlain             = "max-age=31536000"
)

func secureSite(t *testing.T, hsts string, extra func(http.Header)) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		goodHeaders(w, hsts)
		if extra != nil {
			extra(w.Header())
		}
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(s.Close)
	return s
}

func scanPreload(t *testing.T, site *httptest.Server, api string, opts *Options) *Result {
	t.Helper()
	opts.Timeout, opts.Method = 5, methodGet
	c := New(opts)
	c.preloadAPI = api
	routeTo(c, site, site)
	return c.Check("www.example.com")
}

func ruleByID(r *Result, id string) *ScoreRule {
	for i := range r.ScoreRules {
		if r.ScoreRules[i].ID == id {
			return &r.ScoreRules[i]
		}
	}
	return nil
}

func hstsIssues(r *Result) []string {
	for _, h := range r.PresentHeaders {
		if h.Name == "Strict-Transport-Security" {
			return h.Issues
		}
	}
	return nil
}

func TestPreloadScoring(t *testing.T) {
	site := secureSite(t, hstsPlain, nil)
	preloadedAPI := newFakePreloadAPI(t, map[string]string{"www.example.com": "preloaded"})

	t.Run("preloaded host gets the bonus and replaces the HSTS result", func(t *testing.T) {
		r := scanPreload(t, site, preloadedAPI.URL, &Options{DisableSSL: true, HSTSPreloadCheck: true})
		bonus := ruleByID(r, "hsts-preloaded")
		if bonus == nil || !bonus.Applied || bonus.Description != "HSTS preload (bonus)" {
			t.Fatalf("hsts-preloaded = %+v; rules %+v", bonus, r.ScoreRules)
		}
		if r.Score < 100 {
			t.Errorf("score %d, want at least 100 with every bonus", r.Score)
		}
	})

	t.Run("not preloaded: the directives alone give nothing", func(t *testing.T) {
		unknown := newFakePreloadAPI(t, nil)
		directives := secureSite(t, hstsPreloadDirectives, nil)
		r := scanPreload(t, directives, unknown.URL, &Options{DisableSSL: true, HSTSPreloadCheck: true})
		if ruleByID(r, "hsts-preloaded") != nil {
			t.Errorf("bonus without being on the list: %+v", r.ScoreRules)
		}
		if unknown.hits.Load() == 0 {
			t.Error("the API was not asked")
		}
	})

	t.Run("a parent with include_subdomains covers www", func(t *testing.T) {
		api := newFakePreloadAPI(t, map[string]string{"www.example.com": "preloaded"})
		r := scanPreload(t, site, api.URL, &Options{DisableSSL: true, HSTSPreloadCheck: true})
		if ruleByID(r, "hsts-preloaded") == nil {
			t.Errorf("rules %+v", r.ScoreRules)
		}
	})

	t.Run("without a header, the list still counts", func(t *testing.T) {
		none := secureSite(t, "", nil)
		r := scanPreload(t, none, preloadedAPI.URL, &Options{DisableSSL: true, HSTSPreloadCheck: true})
		if ruleByID(r, "hsts-preloaded") == nil || ruleByID(r, "hsts-not-implemented") != nil {
			t.Errorf("rules %+v", r.ScoreRules)
		}
	})

	t.Run("check off: directive bonus, not verified, no API request", func(t *testing.T) {
		api := newFakePreloadAPI(t, map[string]string{"www.example.com": "preloaded"})
		directives := secureSite(t, hstsPreloadDirectives, nil)
		r := scanPreload(t, directives, api.URL, &Options{DisableSSL: true})
		bonus := ruleByID(r, "hsts-preloaded")
		if bonus == nil || !bonus.Applied || bonus.Description != "HSTS preload directive (not verified)" {
			t.Fatalf("hsts-preloaded = %+v", bonus)
		}
		if ruleByID(r, "hsts-implemented-max-age-at-least-six-months") != nil {
			t.Error("the HSTS result is not replaced")
		}
		if n := api.hits.Load(); n != 0 {
			t.Errorf("%d API requests with the check off", n)
		}
		plain := scanPreload(t, site, api.URL, &Options{DisableSSL: true})
		if ruleByID(plain, "hsts-preloaded") != nil {
			t.Error("bonus without the preload directive")
		}
		if api.hits.Load() != 0 {
			t.Error("API request with the check off")
		}
	})

	t.Run("check off: a short max-age keeps its penalty and gets no bonus", func(t *testing.T) {
		short := secureSite(t, "max-age=60; includeSubDomains; preload", nil)
		r := scanPreload(t, short, "", &Options{DisableSSL: true})
		if ruleByID(r, "hsts-preloaded") != nil || ruleByID(r, "hsts-implemented-max-age-less-than-six-months") == nil {
			t.Errorf("rules %+v", r.ScoreRules)
		}
	})
}

func TestPreloadInvalidCertificate(t *testing.T) {
	cookie := func(h http.Header) { h.Add("Set-Cookie", "a=b; HttpOnly; SameSite=Lax") }
	site := secureSite(t, hstsPreloadDirectives, cookie) // self-signed certificate
	api := newFakePreloadAPI(t, map[string]string{"www.example.com": "preloaded"})

	t.Run("directive only: the invalid certificate refuses the bonus", func(t *testing.T) {
		r := scanPreload(t, site, api.URL, &Options{})
		if !r.certInvalid || ruleByID(r, "hsts-preloaded") != nil || ruleByID(r, "hsts-invalid-cert") == nil {
			t.Errorf("rules %+v", r.ScoreRules)
		}
		if ruleByID(r, "cookies-without-secure-flag") == nil {
			t.Errorf("cookies must not count as protected: %+v", r.ScoreRules)
		}
	})

	t.Run("verified list: preloaded overrides the invalid certificate", func(t *testing.T) {
		r := scanPreload(t, site, api.URL, &Options{HSTSPreloadCheck: true})
		if !r.certInvalid || ruleByID(r, "hsts-invalid-cert") != nil {
			t.Fatalf("rules %+v", r.ScoreRules)
		}
		if ruleByID(r, "hsts-preloaded") == nil {
			t.Errorf("rules %+v", r.ScoreRules)
		}
		// Observatory: preloaded passes, so cookies are protected by HSTS.
		if ruleByID(r, "cookies-without-secure-flag-but-protected-by-hsts") == nil {
			t.Errorf("cookies should be protected by the preload list: %+v", r.ScoreRules)
		}
	})

	t.Run("verified list: not preloaded keeps the invalid certificate", func(t *testing.T) {
		unknown := newFakePreloadAPI(t, nil)
		r := scanPreload(t, site, unknown.URL, &Options{HSTSPreloadCheck: true})
		if ruleByID(r, "hsts-invalid-cert") == nil || ruleByID(r, "hsts-preloaded") != nil {
			t.Errorf("rules %+v", r.ScoreRules)
		}
	})
}

func TestPreloadAPIUnavailable(t *testing.T) {
	hang := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(hang)
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer failing.Close()
	site := secureSite(t, hstsPreloadDirectives, nil)

	for name, api := range map[string]string{"timeout": slow.URL, "error": failing.URL} {
		t.Run(name, func(t *testing.T) {
			opts := Options{DisableSSL: true, HSTSPreloadCheck: true, Method: methodGet, Timeout: 1}
			c := New(&opts)
			c.preloadAPI = api
			routeTo(c, site, site)
			start := time.Now()
			r := c.Check("www.example.com")
			if elapsed := time.Since(start); elapsed > 2500*time.Millisecond {
				t.Errorf("the scan took %v with a 1 s timeout", elapsed)
			}
			if r.Error != "" || ruleByID(r, "hsts-preloaded") != nil {
				t.Errorf("error %q, rules %+v", r.Error, r.ScoreRules)
			}
			if !strings.Contains(strings.Join(hstsIssues(r), "|"), "preload status unavailable") {
				t.Errorf("HSTS issues %v, want preload status unavailable", hstsIssues(r))
			}
		})
	}

	t.Run("no issue when the lookup works", func(t *testing.T) {
		api := newFakePreloadAPI(t, nil)
		r := scanPreload(t, site, api.URL, &Options{DisableSSL: true, HSTSPreloadCheck: true})
		if len(hstsIssues(r)) != 0 {
			t.Errorf("HSTS issues %v", hstsIssues(r))
		}
	})
}

func TestPreloadCacheAcrossTargets(t *testing.T) {
	site := secureSite(t, hstsPlain, nil)
	api := newFakePreloadAPI(t, map[string]string{"www.example.com": "preloaded"})
	c := New(&Options{Timeout: 5, Method: methodGet, DisableSSL: true, HSTSPreloadCheck: true})
	c.preloadAPI = api.URL
	routeTo(c, site, site)
	results := c.CheckAll([]string{"www.example.com", "https://www.example.com/a", "www.example.com"})
	for _, r := range results {
		if ruleByID(r, "hsts-preloaded") == nil {
			t.Errorf("%s: rules %+v", r.Target, r.ScoreRules)
		}
	}
	if n := api.hits.Load(); n != 1 {
		t.Errorf("%d API requests for one host, want 1", n)
	}
}

func TestPreloadRedirection(t *testing.T) {
	secure := secureSite(t, hstsPlain, nil)
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://www.example.com/", http.StatusMovedPermanently)
	}))
	defer redirecting.Close()
	api := newFakePreloadAPI(t, map[string]string{"www.example.com": "preloaded"})

	scan := func(api *fakePreloadAPI, check bool) *Result {
		c := New(&Options{
			Timeout: 5, Method: methodGet, DisableSSL: true, RedirectCheck: true, HSTSPreloadCheck: check,
		})
		c.preloadAPI = api.URL
		routeTo(c, redirecting, secure)
		return c.Check("www.example.com")
	}

	if r := scan(api, true); r.redirectRule != "redirection-all-redirects-preloaded" {
		t.Errorf("redirectRule = %q, want redirection-all-redirects-preloaded", r.redirectRule)
	}
	unknown := newFakePreloadAPI(t, nil)
	if r := scan(unknown, true); r.redirectRule != "redirection-to-https" {
		t.Errorf("not preloaded: redirectRule = %q", r.redirectRule)
	}
	api.hits.Store(0)
	if r := scan(api, false); r.redirectRule != "redirection-to-https" || api.hits.Load() != 0 {
		t.Errorf("check off: redirectRule = %q, %d API requests", r.redirectRule, api.hits.Load())
	}
}

func TestPreloadNeverWhenOff(t *testing.T) {
	api := newFakePreloadAPI(t, map[string]string{"www.example.com": "preloaded"})
	site := secureSite(t, hstsPreloadDirectives, nil)
	c := New(&Options{Timeout: 5, Method: methodGet, DisableSSL: true, RedirectCheck: true})
	c.preloadAPI = api.URL
	routeTo(c, site, site)
	c.CheckAll([]string{"www.example.com", "example.org"})
	if n := api.hits.Load(); n != 0 {
		t.Errorf("%d API requests with the check off", n)
	}
}

// The preload lookups of the redirect chain run under the redirection check's
// own timeout: a slow API does not stretch that phase past it, and the cut
// lookup is not remembered.
func TestPreloadLookupsBoundedByRedirectCheck(t *testing.T) {
	secure := secureSite(t, hstsPlain, nil)
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(600 * time.Millisecond)
		http.Redirect(w, r, "https://www.example.com/", http.StatusFound)
	}))
	defer redirecting.Close()
	var first atomic.Bool
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !first.Swap(true) {
			select { // a slow API, until the caller gives up
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		if _, err := io.WriteString(w, `{"status":"preloaded"}`); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	}))
	defer api.Close()

	c := New(&Options{Timeout: 1, Method: methodGet, DisableSSL: true, RedirectCheck: true, HSTSPreloadCheck: true})
	c.preloadAPI = api.URL
	routeTo(c, redirecting, secure)
	start := time.Now()
	rule, _ := c.checkRedirection("www.example.com", "/")
	if elapsed := time.Since(start); elapsed > 1300*time.Millisecond {
		t.Errorf("redirect phase took %v, want about the 1 s timeout", elapsed)
	}
	if rule != "redirection-to-https" {
		t.Errorf("rule = %q, want redirection-to-https (no preload bonus when the lookup is cut)", rule)
	}
	// Not cached: asked again with time to spare, the API answers.
	if ok, err := c.preloaded(context.Background(), "www.example.com"); !ok || err != nil {
		t.Errorf("second lookup = %v, %v; the cut lookup was remembered", ok, err)
	}
}

// A slow preload lookup must not eat into the time left to read the page:
// http.Client.Timeout covers the body, so the body is read first.
func TestPreloadLookupDoesNotCutThePage(t *testing.T) {
	slowAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(1200 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		io.WriteString(w, `{"status":"unknown"}`) //nolint:errcheck // test answer
	}))
	defer slowAPI.Close()
	page := `<html><script src="https://cdn.other.net/x.js"></script>` + strings.Repeat("x", 1<<20) + `</html>`
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Strict-Transport-Security", hstsPlain)
		io.WriteString(w, page) //nolint:errcheck // the client may give up
	}))
	site.Config.ErrorLog = log.New(io.Discard, "", 0)
	defer site.Close()

	for _, check := range []bool{false, true} {
		c := New(&Options{DisableSSL: true, HSTSPreloadCheck: check, Method: methodGet, Timeout: 1})
		c.preloadAPI = slowAPI.URL
		routeTo(c, site, site)
		r := c.Check("www.example.com")
		if r.Error != "" || ruleByID(r, "sri-not-implemented-but-external-scripts-loaded-securely") == nil {
			t.Errorf("preload check %v: error %q, rules %+v", check, r.Error, r.ScoreRules)
		}
	}
}

// A caller waiting on a lookup that another caller's context cut asks again
// with its own context instead of taking the other caller's error.
func TestPreloadedWaiterRetriesACutLookup(t *testing.T) {
	var hits atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			<-r.Context().Done() // the first lookup hangs until its caller gives up
			return
		}
		io.WriteString(w, `{"status":"preloaded"}`) //nolint:errcheck // test answer
	}))
	defer api.Close()
	c := New(&Options{Timeout: 5, HSTSPreloadCheck: true})
	c.preloadAPI = api.URL

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		_, err := c.preloaded(ctx, "github.com")
		first <- err
	}()
	for hits.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	second := make(chan error, 1)
	var listed bool
	go func() {
		var err error
		listed, err = c.preloaded(context.Background(), "github.com")
		second <- err
	}()
	time.Sleep(100 * time.Millisecond) // the second caller now waits on the first lookup
	cancel()
	if err := <-first; err == nil {
		t.Error("the cut lookup returned no error")
	}
	if err := <-second; err != nil || !listed {
		t.Errorf("waiting caller got %v, %v; want the answer of its own lookup", listed, err)
	}
}

package checker

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRedirectionRule(t *testing.T) {
	start := mustURL(t, "http://example.com/")
	h := func(s string, status int) hop { return hop{URL: mustURL(t, s), Status: status} }
	tests := []struct {
		name    string
		hops    []hop
		err     error
		certErr bool
		want    string
	}{
		{"no listener", nil, errors.New("connection refused"), false, "redirection-not-needed-no-http"},
		{"error wins over a certificate error", nil, errors.New("boom"), true, "redirection-not-needed-no-http"},
		{"no redirection", []hop{h("http://example.com/", 200)}, nil, false, "redirection-missing"},
		{
			"to https", []hop{h("http://example.com/", 301), h("https://example.com/", 200)},
			nil, false, "redirection-to-https",
		},
		{
			"to https with a port and another case",
			[]hop{h("http://example.com/", 301), h("https://EXAMPLE.com:8443/", 200)},
			nil, false, "redirection-to-https",
		},
		{
			"http first then https",
			[]hop{h("http://example.com/", 301), h("http://example.com/a", 301), h("https://example.com/a", 200)},
			nil, false, "redirection-not-to-https-on-initial-redirection",
		},
		{
			"never https",
			[]hop{h("http://example.com/", 301), h("http://example.com/a", 200)},
			nil, false, "redirection-not-to-https",
		},
		{
			"first hop to https, then back to http",
			[]hop{h("http://example.com/", 301), h("https://example.com/", 302), h("http://example.com/b", 200)},
			nil, false, "redirection-not-to-https",
		},
		{
			"off host",
			[]hop{h("http://example.com/", 301), h("https://other.example.org/", 200)},
			nil, false, "redirection-off-host-from-http",
		},
		{
			"off host then back on host is still off host",
			[]hop{h("http://example.com/", 301), h("https://other.example.org/", 301), h("https://example.com/", 200)},
			nil, false, "redirection-off-host-from-http",
		},
		{
			"invalid certificate",
			[]hop{h("http://example.com/", 301), h("https://example.com/", 200)},
			nil, true, "redirection-invalid-cert",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := redirectionRule(start, tt.hops, tt.err, tt.certErr); got != tt.want {
				t.Errorf("redirectionRule() = %q, want %q", got, tt.want)
			}
		})
	}
}

func scoreRuleIDs(r *Result) map[string]bool {
	ids := map[string]bool{}
	for _, sr := range r.ScoreRules {
		ids[sr.ID] = true
	}
	return ids
}

// routeTo sends every connection of the checker's clients to the test
// servers: port 80 to plain, anything else to secure. The checker thus talks
// to example.com on its default ports.
func routeTo(c *Checker, plain, secure *httptest.Server) {
	for _, client := range []*http.Client{c.client, c.insecure} {
		if client == nil {
			continue
		}
		tr := client.Transport.(*http.Transport) //nolint:errcheck,forcetypeassert // built by newClient
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			target := secure.Listener.Addr().String()
			if _, port, err := net.SplitHostPort(addr); err == nil && port == "80" {
				target = plain.Listener.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, network, target)
		}
	}
}

func TestRedirectionCheckIntegration(t *testing.T) {
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
	}))
	secure.Config.ErrorLog = log.New(io.Discard, "", 0) // untrusted certificate handshakes
	defer secure.Close()
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/", http.StatusMovedPermanently)
	}))
	defer redirecting.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer plain.Close()

	tests := []struct {
		name       string
		disableSSL bool
		http       *httptest.Server
		want       string
	}{
		{"redirects to https", true, redirecting, "redirection-to-https"},
		{"answers 200 over http", true, plain, "redirection-missing"},
		{"certificate not trusted", false, redirecting, "redirection-invalid-cert"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New(&Options{Timeout: 5, Method: methodGet, DisableSSL: tt.disableSSL, RedirectCheck: true})
			routeTo(c, tt.http, secure)
			if got := c.checkRedirection("example.com"); got != tt.want {
				t.Errorf("checkRedirection() = %q, want %q", got, tt.want)
			}
		})
	}

	t.Run("recorded in the score", func(t *testing.T) {
		for _, tt := range []struct {
			http    *httptest.Server
			want    string
			penalty bool
		}{{plain, "redirection-missing", true}, {redirecting, "", false}} {
			c := New(&Options{Timeout: 5, Method: methodGet, DisableSSL: true, RedirectCheck: true})
			routeTo(c, tt.http, secure)
			ids := scoreRuleIDs(c.Check("example.com"))
			for id := range ids {
				if strings.HasPrefix(id, "redirection-") && id != tt.want {
					t.Errorf("unexpected %s", id)
				}
			}
			if tt.penalty && !ids[tt.want] {
				t.Errorf("%s missing", tt.want)
			}
		}
	})
}

func TestRedirectionSkipped(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer server.Close()
	u := mustURL(t, server.URL)

	tests := []struct {
		name string
		opts Options
		url  string
	}{
		{"option off", Options{RedirectCheck: false}, "http://example.com"},
		{"explicit port in the target", Options{RedirectCheck: true}, server.URL},
		{"port option", Options{RedirectCheck: true, Port: u.Port()}, "http://example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hits.Store(0)
			opts := tt.opts
			opts.Timeout, opts.Method = 5, methodGet
			c := New(&opts)
			routeTo(c, server, server) // any request reaches the server
			r := c.Check(tt.url)
			if hits.Load() != 1 {
				t.Errorf("server hit %d times, want 1 (the main request only)", hits.Load())
			}
			for id := range scoreRuleIDs(r) {
				if strings.HasPrefix(id, "redirection-") {
					t.Errorf("unexpected rule %s", id)
				}
			}
		})
	}
}

func TestRedirectionChainLimits(t *testing.T) {
	var n atomic.Int32
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	defer loop.Close()
	c := New(&Options{Timeout: 5, Method: methodGet, RedirectCheck: true})
	if got := c.checkRedirection(mustURL(t, loop.URL).Host); got != "redirection-not-to-https" {
		t.Errorf("loop: got %q", got)
	}
	if n.Load() != 11 {
		t.Errorf("requests = %d, want 11 (the start and 10 redirects)", n.Load())
	}
}

func TestHSTSInvalidCert(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	defer server.Close()

	// Verification on: the untrusted certificate is scored, not an error.
	r := New(&Options{Timeout: 5, Method: methodGet}).Check(server.URL)
	if r.Error != "" {
		t.Fatalf("Error = %q", r.Error)
	}
	if !scoreRuleIDs(r)["hsts-invalid-cert"] || scoreRuleIDs(r)["hsts-implemented-max-age-at-least-six-months"] {
		t.Errorf("rules = %+v", r.ScoreRules)
	}
	// The user chose to ignore certificates: the certificate is not judged.
	r = New(&Options{Timeout: 5, Method: methodGet, DisableSSL: true}).Check(server.URL)
	if scoreRuleIDs(r)["hsts-invalid-cert"] {
		t.Errorf("hsts-invalid-cert with DisableSSL: %+v", r.ScoreRules)
	}
}

func TestRedirectionHonoursTimeout(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
	}))
	defer slow.Close()
	defer close(release)

	c := New(&Options{Timeout: 1, Method: methodGet, RedirectCheck: true})
	start := time.Now()
	got := c.checkRedirection(mustURL(t, slow.URL).Host)
	if got != "redirection-not-needed-no-http" {
		t.Errorf("checkRedirection() = %q", got)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v, want about the 1 s timeout", d)
	}
}

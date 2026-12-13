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
	"slices"
	"strings"
	"sync"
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
			if got := redirectionRule(start, tt.hops, tt.err, tt.certErr, false); got != tt.want {
				t.Errorf("redirectionRule() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRedirectionRulePreloaded(t *testing.T) {
	start := mustURL(t, "http://example.com/")
	hops := []hop{{URL: start, Status: 301}, {URL: mustURL(t, "https://example.com/"), Status: 200}}
	if got := redirectionRule(start, hops, nil, false, true); got != "redirection-all-redirects-preloaded" {
		t.Errorf("preloaded chain: %q", got)
	}
	if got := redirectionRule(start, hops[:1], nil, false, true); got != "redirection-all-redirects-preloaded" {
		t.Errorf("preloaded, no redirection: %q", got)
	}
	// As Observatory: no answer or an untrusted certificate come first.
	if got := redirectionRule(start, hops, nil, true, true); got != "redirection-invalid-cert" {
		t.Errorf("preloaded with a bad certificate: %q", got)
	}
	if got := redirectionRule(start, nil, errors.New("refused"), false, true); got != "redirection-not-needed-no-http" {
		t.Errorf("preloaded without http: %q", got)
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
			if got, _ := c.checkRedirection("example.com", "/"); got != tt.want {
				t.Errorf("checkRedirection() = %q, want %q", got, tt.want)
			}
		})
	}

	t.Run("recorded in the score", func(t *testing.T) {
		scan := func(httpSide *httptest.Server, check bool) *Result {
			c := New(&Options{Timeout: 5, Method: methodGet, DisableSSL: true, RedirectCheck: check})
			routeTo(c, httpSide, secure)
			return c.Check("example.com")
		}
		base := scan(plain, false)
		if len(scoreRuleIDs(base)) == 0 || base.Score >= 100 {
			t.Fatalf("baseline should carry penalties: %+v", base.ScoreRules)
		}
		if r := scan(plain, true); !scoreRuleIDs(r)["redirection-missing"] || r.Score != base.Score-20 {
			t.Errorf("200 over http: score %d (base %d), rules %+v", r.Score, base.Score, r.ScoreRules)
		}
		if r := scan(redirecting, true); r.Score != base.Score || len(r.ScoreRules) != len(base.ScoreRules) {
			t.Errorf("redirect to https: score %d (base %d), rules %+v", r.Score, base.Score, r.ScoreRules)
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
	if got, _ := c.checkRedirection(mustURL(t, loop.URL).Host, "/"); got != "redirection-not-to-https" {
		t.Errorf("loop: got %q", got)
	}
	if n.Load() != 11 {
		t.Errorf("requests = %d, want 11 (the start and 10 redirects)", n.Load())
	}
}

// untrustedServer is a TLS server (certificate not trusted by the checker)
// that records the headers of its requests.
func untrustedServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, *headerLog) {
	t.Helper()
	rec := &headerLog{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.Header.Clone())
		if handler != nil {
			handler(w, r)
		}
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0) // handshakes refused by the checker
	t.Cleanup(server.Close)
	return server, rec
}

type headerLog struct {
	mu   sync.Mutex
	seen []http.Header
}

func (l *headerLog) add(h http.Header) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen = append(l.seen, h)
}

func (l *headerLog) all() []http.Header {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.seen)
}

func TestHSTSInvalidCert(t *testing.T) {
	server, _ := untrustedServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		w.Header().Set("Set-Cookie", "session=abc")
	})

	// Verification on: the untrusted certificate is scored, not an error.
	r := New(&Options{Timeout: 5, Method: methodGet, ShowCookies: true}).Check(server.URL)
	if r.Error != "" {
		t.Fatalf("Error = %q", r.Error)
	}
	ids := scoreRuleIDs(r)
	if !ids["hsts-invalid-cert"] || ids["hsts-implemented-max-age-at-least-six-months"] || ids["hsts-preloaded"] {
		t.Errorf("rules = %+v", r.ScoreRules)
	}
	if !strings.Contains(r.CertificateError, "x509") {
		t.Errorf("CertificateError = %q, want the x509 error", r.CertificateError)
	}
	// The cookie is not "protected by HSTS" when the certificate is not trusted.
	if !ids["cookies-without-secure-flag-but-protected-by-hsts"] && !ids["cookies-without-secure-flag"] && !ids["cookies-session-without-secure-flag"] {
		t.Errorf("no cookie rule in %+v", r.ScoreRules)
	}
	if ids["cookies-without-secure-flag-but-protected-by-hsts"] || ids["cookies-session-without-secure-flag-but-protected-by-hsts"] {
		t.Errorf("cookie protected by HSTS despite the certificate: %+v", r.ScoreRules)
	}

	// The user chose to ignore certificates: the certificate is not judged.
	r = New(&Options{Timeout: 5, Method: methodGet, DisableSSL: true}).Check(server.URL)
	ids = scoreRuleIDs(r)
	if ids["hsts-invalid-cert"] || r.CertificateError != "" || !ids["hsts-preloaded"] && !ids["hsts-implemented-max-age-at-least-six-months"] {
		t.Errorf("DisableSSL: %+v / %q", r.ScoreRules, r.CertificateError)
	}
}

func TestHSTSInvalidCertWhenHTTPSRedirectsToHTTP(t *testing.T) {
	secure, _ := untrustedServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/", http.StatusFound)
	})
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer plain.Close()
	c := New(&Options{Timeout: 5, Method: methodGet, FollowRedirects: true})
	routeTo(c, plain, secure)
	r := c.Check("https://example.com")
	if !strings.HasPrefix(r.EffectiveURL, "http://") {
		t.Fatalf("EffectiveURL = %q, want an http URL", r.EffectiveURL)
	}
	if !scoreRuleIDs(r)["hsts-invalid-cert"] {
		t.Errorf("rules = %+v", r.ScoreRules)
	}
}

func TestNoCredentialsOverUnverifiedTLS(t *testing.T) {
	server, rec := untrustedServer(t, nil)
	opts := Options{
		Timeout: 5, Method: methodGet, Cookie: "session=secret",
		CustomHeaders: map[string]string{"Authorization": "Bearer secret"},
	}
	r := New(&opts).Check(server.URL)
	if r.CertificateError == "" {
		t.Fatal("expected a certificate error")
	}
	seen := rec.all()
	if len(seen) == 0 {
		t.Fatal("the unverified request never arrived")
	}
	for _, h := range seen {
		if h.Get("Cookie") != "" || h.Get("Authorization") != "" {
			t.Errorf("credentials sent over unverified TLS: %v", h)
		}
	}

	// When the user disables verification for the scan, credentials go as before.
	opts.DisableSSL = true
	New(&opts).Check(server.URL)
	last := rec.all()[len(seen):]
	if len(last) == 0 || last[0].Get("Cookie") != "session=secret" || last[0].Get("Authorization") != "Bearer secret" {
		t.Errorf("DisableSSL requests = %v", last)
	}
}

// Go turns the userinfo of a URL into an Authorization header: it is a
// credential too, kept from a peer whose certificate was not verified.
func TestNoURLCredentialsOverUnverifiedTLS(t *testing.T) {
	var redirectTo string
	server, rec := untrustedServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && redirectTo != "" {
			http.Redirect(w, r, redirectTo, http.StatusFound)
		}
	})
	withUser := func(path string) string {
		u := mustURL(t, server.URL)
		u.User, u.Path = url.UserPassword("alice", "secret"), path
		return u.String()
	}
	for _, follow := range []bool{false, true} {
		redirectTo = ""
		if follow {
			redirectTo = withUser("/next")
		}
		before := len(rec.all())
		r := New(&Options{Timeout: 5, Method: methodGet, FollowRedirects: follow}).Check(withUser("/"))
		if r.CertificateError == "" {
			t.Fatalf("follow %v: expected a certificate error (error %q)", follow, r.Error)
		}
		seen := rec.all()[before:]
		if len(seen) == 0 || follow && len(seen) < 2 {
			t.Fatalf("follow %v: %d unverified requests arrived", follow, len(seen))
		}
		for _, h := range seen {
			if h.Get("Authorization") != "" {
				t.Errorf("follow %v: URL credentials sent over unverified TLS: %v", follow, h)
			}
		}
	}

	// Verification turned off by the user: the URL credentials go as asked.
	before := len(rec.all())
	New(&Options{Timeout: 5, Method: methodGet, DisableSSL: true}).Check(withUser("/plain"))
	if seen := rec.all()[before:]; len(seen) == 0 || seen[0].Get("Authorization") == "" {
		t.Errorf("DisableSSL requests = %v", seen)
	}
}

func TestRedirectionNoURLCredentialsOverUnverifiedTLS(t *testing.T) {
	secure, rec := untrustedServer(t, nil)
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://alice:secret@example.com/", http.StatusMovedPermanently)
	}))
	defer redirecting.Close()
	c := New(&Options{Timeout: 5, Method: methodGet})
	routeTo(c, redirecting, secure)
	if rule, _ := c.checkRedirection("example.com", "/"); rule != "redirection-invalid-cert" {
		t.Fatalf("rule = %q", rule)
	}
	seen := rec.all()
	if len(seen) == 0 {
		t.Fatal("the unverified request never arrived")
	}
	for _, h := range seen {
		if h.Get("Authorization") != "" {
			t.Errorf("URL credentials sent over unverified TLS: %v", h)
		}
	}
}

func TestRedirectionNoCredentialsOverUnverifiedTLS(t *testing.T) {
	secure, rec := untrustedServer(t, nil)
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/", http.StatusMovedPermanently)
	}))
	defer redirecting.Close()
	c := New(&Options{
		Timeout: 5, Method: methodGet, Cookie: "session=secret",
		CustomHeaders: map[string]string{"Authorization": "Bearer secret"},
	})
	routeTo(c, redirecting, secure)
	rule, msg := c.checkRedirection("example.com", "/")
	if rule != "redirection-invalid-cert" || !strings.Contains(msg, "x509") {
		t.Fatalf("rule = %q, msg = %q", rule, msg)
	}
	seen := rec.all()
	if len(seen) == 0 {
		t.Fatal("the unverified request never arrived")
	}
	for _, h := range seen {
		if h.Get("Cookie") != "" || h.Get("Authorization") != "" {
			t.Errorf("credentials sent over unverified TLS: %v", h)
		}
	}
}

func TestRedirectionKeepsThePath(t *testing.T) {
	var got atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.URL.Path)
	}))
	defer server.Close()
	c := New(&Options{Timeout: 5, Method: methodGet})
	rule, _ := c.checkRedirection(mustURL(t, server.URL).Host, "/some/page")
	if got.Load() != "/some/page" || rule != "redirection-missing" {
		t.Errorf("path = %v, rule = %q", got.Load(), rule)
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
	got, _ := c.checkRedirection(mustURL(t, slow.URL).Host, "/")
	if got != "redirection-not-needed-no-http" {
		t.Errorf("checkRedirection() = %q", got)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v, want about the 1 s timeout", d)
	}
}

// connectProxy is a CONNECT proxy that tunnels every request to target and
// records the headers it receives.
func connectProxy(t *testing.T, tlsProxy bool, target string) (*httptest.Server, *headerLog) {
	t.Helper()
	rec := &headerLog{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.Header.Clone())
		hj, ok := w.(http.Hijacker)
		if !ok || r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusOK)
			return
		}
		up, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", target)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		conn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		go func() { io.Copy(up, conn); up.Close() }()   //nolint:errcheck // test tunnel
		go func() { io.Copy(conn, up); conn.Close() }() //nolint:errcheck // test tunnel
	})
	var s *httptest.Server
	if tlsProxy {
		s = httptest.NewTLSServer(h)
	} else {
		s = httptest.NewServer(h)
	}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(s.Close)
	return s, rec
}

func proxyWithCredentials(t *testing.T, s *httptest.Server) string {
	t.Helper()
	u := mustURL(t, s.URL)
	u.User = url.UserPassword("proxyuser", "proxypass")
	return u.String()
}

func TestHTTPSProxyWithUntrustedCertificateIsNotBlamedOnTheSite(t *testing.T) {
	target, _ := untrustedServer(t, nil)
	proxy, rec := connectProxy(t, true, target.Listener.Addr().String())
	c := New(&Options{
		Timeout: 5, Method: methodGet, ProxyURL: proxyWithCredentials(t, proxy), RedirectCheck: true,
		Cookie: "session=secret",
	})
	if c.insecure != nil {
		t.Fatal("an unverified client exists behind an https proxy")
	}
	r := c.Check("https://example.com")
	if !strings.Contains(r.Error, "proxyconnect") {
		t.Errorf("Error = %q, want the proxy error", r.Error)
	}
	if r.CertificateError != "" || r.certInvalid || len(r.ScoreRules) != 0 {
		t.Errorf("proxy blamed on the site: %q %+v", r.CertificateError, r.ScoreRules)
	}
	for _, h := range rec.all() {
		if h.Get("Proxy-Authorization") != "" {
			t.Errorf("credentials sent to an unverified proxy: %v", h)
		}
	}
	// The redirection check fails the same way: no certificate verdict.
	if rule, msg := c.checkRedirection("example.com", "/"); rule != "redirection-not-needed-no-http" || msg != "" {
		t.Errorf("redirection = %q, %q", rule, msg)
	}
}

func TestHTTPProxyKeepsTheRetryWithoutCredentials(t *testing.T) {
	target, seen := untrustedServer(t, nil)
	proxy, _ := connectProxy(t, false, target.Listener.Addr().String())
	c := New(&Options{
		Timeout: 5, Method: methodGet, ProxyURL: proxyWithCredentials(t, proxy),
		Cookie: "session=secret", CustomHeaders: map[string]string{"Authorization": "Bearer secret"},
	})
	if c.insecure == nil {
		t.Fatal("no unverified client behind an http proxy")
	}
	r := c.Check("https://example.com")
	if r.Error != "" || !scoreRuleIDs(r)["hsts-invalid-cert"] || r.CertificateError == "" {
		t.Fatalf("Error %q, CertificateError %q, rules %+v", r.Error, r.CertificateError, r.ScoreRules)
	}
	got := seen.all()
	if len(got) == 0 {
		t.Fatal("the unverified request never arrived")
	}
	for _, h := range got {
		if h.Get("Cookie") != "" || h.Get("Authorization") != "" {
			t.Errorf("credentials sent over unverified TLS: %v", h)
		}
	}
}

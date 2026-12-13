package checker

import (
	"context"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
)

// cookieJar keeps the cookies set by every response of one Check, as the
// cookie jar Observatory reads: a cookie replaces an earlier one with the
// same name, domain and path, and a cookie for a domain the response's host
// does not belong to is refused.
type cookieJar struct {
	mu      sync.Mutex
	keys    []cookieKey
	cookies map[cookieKey]*http.Cookie
}

type cookieKey struct{ name, domain, path string }

type cookieJarKey struct{}

// withCookieJar returns a context whose requests record their cookies in jar.
func withCookieJar(ctx context.Context, jar *cookieJar) context.Context {
	return context.WithValue(ctx, cookieJarKey{}, jar)
}

// recordCookies stores the cookies of resp in the jar of its request's
// context, if any.
func recordCookies(resp *http.Response) {
	if resp == nil || resp.Request == nil {
		return
	}
	if jar, ok := resp.Request.Context().Value(cookieJarKey{}).(*cookieJar); ok {
		jar.add(resp.Request.URL, resp.Cookies())
	}
}

func (j *cookieJar) add(from *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.cookies == nil {
		j.cookies = map[cookieKey]*http.Cookie{}
	}
	host := strings.ToLower(from.Hostname())
	for _, c := range cookies {
		domain := strings.TrimPrefix(strings.ToLower(c.Domain), ".")
		switch {
		case domain == "":
			domain = host
		case host != domain && !strings.HasSuffix(host, "."+domain):
			continue
		}
		p := c.Path
		if !strings.HasPrefix(p, "/") {
			p = defaultCookiePath(from.Path)
		}
		k := cookieKey{c.Name, domain, p}
		if _, ok := j.cookies[k]; !ok {
			j.keys = append(j.keys, k)
		}
		j.cookies[k] = c
	}
}

// all returns the cookies in the order they were first set.
func (j *cookieJar) all() []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]*http.Cookie, 0, len(j.keys))
	for _, k := range j.keys {
		out = append(out, j.cookies[k])
	}
	return out
}

func (j *cookieJar) reset() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.keys, j.cookies = nil, nil
}

// defaultCookiePath is the default-path of RFC 6265 section 5.1.4.
func defaultCookiePath(requestPath string) string {
	if !strings.HasPrefix(requestPath, "/") || strings.Count(requestPath, "/") == 1 {
		return "/"
	}
	return path.Dir(requestPath)
}

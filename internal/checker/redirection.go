package checker

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Observatory follows at most 10 redirects (so up to 11 responses) and only
// these statuses (session.js v1.7.2).
const maxRedirects = 10

func isRedirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// hop is one response of the HTTP redirect chain: the URL that was requested
// and the status it answered with.
type hop struct {
	URL    *url.URL
	Status int
}

// isCertError reports whether err is a failed certificate verification.
// An error from the connection to the proxy is never the site's.
func isCertError(err error) bool {
	var certErr *tls.CertificateVerificationError
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "proxyconnect" {
		return false
	}
	return errors.As(err, &certErr)
}

// certErrorText is the certificate verification error inside err.
func certErrorText(err error) string {
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return certErr.Error()
	}
	return err.Error()
}

// redirectionRule returns the Observatory rule ID of the redirection test
// (redirection.js v1.7.2). hops is the chain of responses starting with the
// request for start, err the failure that ended the chain (nothing answered
// over HTTP), certErr whether a certificate on the chain was not trusted and
// allPreloaded whether every host of the chain is in the HSTS preload list.
func redirectionRule(start *url.URL, hops []hop, err error, certErr, allPreloaded bool) string {
	switch {
	case err != nil || len(hops) == 0:
		return "redirection-not-needed-no-http"
	case certErr:
		return "redirection-invalid-cert"
	}
	if allPreloaded {
		return "redirection-all-redirects-preloaded"
	}
	last := hops[len(hops)-1].URL
	switch {
	case len(hops) == 1:
		return "redirection-missing"
	case last.Scheme != schemeHTTPS:
		return "redirection-not-to-https"
	case hops[1].URL.Scheme == schemeHTTP:
		return "redirection-not-to-https-on-initial-redirection"
	case start.Scheme == schemeHTTP && hops[1].URL.Scheme == schemeHTTPS &&
		!strings.EqualFold(start.Hostname(), hops[1].URL.Hostname()):
		return "redirection-off-host-from-http"
	}
	return "redirection-to-https"
}

// checkRedirection follows the redirects of http://<host>/ by hand and
// returns the rule ID of the result. The whole check, certificate retry and
// preload lookups of the chain included, lasts at most the checker's timeout.
func (c *Checker) checkRedirection(host, path string) (rule, certMsg string) {
	if path == "" {
		path = "/"
	}
	start := &url.URL{Scheme: schemeHTTP, Host: host, Path: path}
	if unescaped, err := url.PathUnescape(path); err == nil {
		start.Path, start.RawPath = unescaped, path
	}

	ctx := context.Background()
	if c.opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(c.opts.Timeout)*time.Second)
		defer cancel()
	}

	hops, err := c.followHTTP(ctx, c.client, start)
	certErr := false
	if origErr := err; err != nil && c.insecure != nil && isCertError(err) {
		// As Observatory: repeat without verification and report the certificate.
		hops, err = c.followHTTP(ctx, c.insecure, start)
		certErr = err == nil
		if certErr {
			certMsg = certErrorText(origErr)
		}
	}
	// Only with the preload check on, and only when the chain can be judged.
	allPreloaded := c.opts.HSTSPreloadCheck && err == nil && !certErr && c.allPreloaded(ctx, hops)
	return redirectionRule(start, hops, err, certErr, allPreloaded), certMsg
}

// followHTTP requests start with GET and follows redirects by hand, up to
// maxRedirects, whatever the client's own redirect policy. The cookie and the
// custom headers go only to https URLs of the starting host, and never, nor
// any URL userinfo, when the client does not verify certificates because of
// an untrusted one.
func (c *Checker) followHTTP(ctx context.Context, client *http.Client, start *url.URL) ([]hop, error) {
	authenticate := c.mayAuthenticate(client)
	noFollow := *client
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	var hops []hop
	cur := start
	for {
		reqURL := *cur
		if !authenticate {
			reqURL.User = nil // Go would send it as an Authorization header
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL.String(), http.NoBody)
		if err != nil {
			return hops, fmt.Errorf("creating the request: %w", err)
		}
		setBaseHeaders(req)
		if authenticate && cur.Scheme == schemeHTTPS && strings.EqualFold(cur.Hostname(), start.Hostname()) {
			if c.opts.Cookie != "" {
				req.Header.Set("Cookie", c.opts.Cookie)
			}
			for k, v := range c.opts.CustomHeaders {
				req.Header.Set(k, v)
			}
		}
		resp, err := noFollow.Do(req)
		if err != nil {
			return hops, fmt.Errorf("requesting %s: %w", cur, err)
		}
		resp.Body.Close() //nolint:errcheck // the body is not read
		hops = append(hops, hop{URL: cur, Status: resp.StatusCode})

		location := resp.Header.Get("Location")
		if !isRedirectStatus(resp.StatusCode) || len(hops) > maxRedirects || location == "" {
			return hops, nil
		}
		if cur, err = cur.Parse(location); err != nil {
			return hops, fmt.Errorf("invalid Location %q: %w", location, err)
		}
	}
}

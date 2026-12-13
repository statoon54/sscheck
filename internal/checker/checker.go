package checker

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Options contains the configuration for the checker
type Options struct {
	CustomHeaders   map[string]string
	Port            string
	Cookie          string
	Method          string
	ProxyURL        string
	Timeout         int
	Workers         int
	DisableSSL      bool
	JSONOutput      bool
	ShowInfo        bool
	ShowCache       bool
	ShowDeprecated  bool
	ShowCookies     bool
	ShowCORS        bool
	ShowRedirection bool
	FollowRedirects bool
	RedirectCheck   bool
	// HSTSPreloadCheck asks hstspreload.org whether each scanned domain is in
	// the HSTS preload list. It sends the domains to a third party.
	HSTSPreloadCheck bool
}

// Result contains the analysis result for a target
type Result struct {
	AllHeaders     http.Header      `json:"all_headers,omitempty"`
	Target         string           `json:"target"`
	EffectiveURL   string           `json:"effective_url"`
	Error          string           `json:"error,omitempty"`
	PresentHeaders []HeaderInfo     `json:"present_headers"`
	MissingHeaders []HeaderInfo     `json:"missing_headers"`
	InfoHeaders    []HeaderInfo     `json:"info_headers,omitempty"`
	CacheHeaders   []HeaderInfo     `json:"cache_headers,omitempty"`
	Cookies        []CookieInfo     `json:"cookies,omitempty"`
	CORS           *CORSInfo        `json:"cors,omitempty"`
	Redirection    *RedirectionInfo `json:"redirection,omitempty"`
	StatusCode     int              `json:"status_code"`
	SafeCount      int              `json:"safe_count"`
	UnsafeCount    int              `json:"unsafe_count"`
	Score          int              `json:"score"`
	Grade          string           `json:"grade"`
	ScoreRules     []ScoreRule      `json:"score_rules,omitempty"`

	// CertificateError is the verification error of a certificate that was
	// not trusted; the scan went on without verification.
	CertificateError string `json:"certificate_error,omitempty"`

	// certInvalid is set when the HTTPS certificate was not trusted and the
	// request was repeated without verification, as Observatory does.
	certInvalid bool
	// redirectRule is the Observatory rule ID of the HTTP to HTTPS redirection
	// check, empty when the check did not run.
	redirectRule string
	// preloaded is set when the preload list lookup found the host; preloadErr
	// when the lookup failed, preloadChecked when the check was on and ran.
	preloaded, preloadErr bool
	preloadChecked        bool
}

// Checker is the main security header checker
type Checker struct {
	client *http.Client
	// insecure repeats a request whose certificate was not trusted; nil when
	// verification is already disabled.
	insecure *http.Client
	opts     *Options

	// The preload lookup: a client of its own, never given the user's
	// credentials, the API URL, and the answers so far.
	preloadClient *http.Client
	preloadAPI    string
	preload       preloadCache
}

// New creates a new Checker instance
func New(opts *Options) *Checker {
	c := &Checker{opts: opts, client: newClient(opts, opts.DisableSSL), preloadAPI: defaultPreloadAPI}
	if opts.HSTSPreloadCheck {
		// hstspreload.org's certificate is always verified, whatever the scan does.
		c.preloadClient = newClient(opts, false)
	}
	// Through an https proxy, a transport that skips verification would skip
	// the proxy's too, and send it its credentials: no unverified retry.
	if !opts.DisableSSL && !httpsProxy(opts.ProxyURL) {
		c.insecure = newClient(opts, true)
		withoutURLCredentials(c.insecure)
	}
	return c
}

// withoutURLCredentials drops the userinfo of every URL the client is
// redirected to: Go would send it as an Authorization header.
func withoutURLCredentials(client *http.Client) {
	next := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		req.URL.User = nil
		return next(req, via)
	}
}

// httpsProxy reports whether the proxy URL is an https one.
func httpsProxy(proxy string) bool {
	u, err := url.Parse(proxy)
	return err == nil && strings.EqualFold(u.Scheme, schemeHTTPS)
}

// newClient builds an HTTP client from the options; skipVerify turns off the
// certificate verification.
func newClient(opts *Options, skipVerify bool) *http.Client {
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   time.Duration(opts.Timeout) * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   time.Duration(opts.Timeout) * time.Second,
		ResponseHeaderTimeout: time.Duration(opts.Timeout) * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
	}

	if skipVerify {
		transport.TLSClientConfig = &tls.Config{
			InsecureSkipVerify: true,
		} // #nosec G402 -- User explicitly requested to disable SSL verification
	}

	if opts.ProxyURL != "" {
		proxyURL, err := url.Parse(opts.ProxyURL)
		if err == nil {
			transport.Proxy = http.ProxyURL(proxyURL)
		}
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(opts.Timeout) * time.Second,
	}

	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !opts.FollowRedirects {
			return http.ErrUseLastResponse
		}
		if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		// The redirect is followed: its cookies are in the jar, as Observatory's.
		recordCookies(req.Response)
		return nil
	}

	return client
}

// CheckAll checks multiple targets concurrently
func (c *Checker) CheckAll(targets []string) []*Result {
	return c.CheckAllWithProgress(targets, nil)
}

// ProgressCallback is called when a check completes
type ProgressCallback func(completed int, total int, result *Result)

// CheckAllWithProgress checks multiple targets concurrently with progress callback
func (c *Checker) CheckAllWithProgress(targets []string, onProgress ProgressCallback) []*Result {
	results := make([]*Result, len(targets))
	var wg sync.WaitGroup
	var completedCount atomic.Int32

	// Set concurrency limit (acts as semaphore)
	workers := c.opts.Workers
	if workers <= 0 {
		workers = 10
	}
	if workers > len(targets) {
		workers = len(targets)
	}
	// semaphore channel
	sem := make(chan struct{}, workers)

	// Process each target with controlled concurrency
	for i, target := range targets {
		wg.Go(func() {
			sem <- struct{}{} // Acquire semaphore
			defer func() { <-sem }()
			result := c.Check(target)
			results[i] = result

			// Call progress callback if provided
			if onProgress != nil {
				currentCompleted := int(completedCount.Add(1))
				onProgress(currentCompleted, len(targets), result)
			}
		})
	}

	wg.Wait() // Wait for all goroutines to finish
	return results
}

// maxBodyBytes caps how much of a response body is read for HTML analysis.
const maxBodyBytes = 2 << 20

// readHTML returns the body of a response that Observatory would parse,
// reading at most maxBodyBytes: the media type is the Content-Type up to the
// first ';', compared as is with text/html and application/xhtml+xml, as
// Observatory does; an absent media type is parsed too. asHTML is true only
// for a declared HTML type, the only one whose <meta> policies are read. Any
// other type returns "" without reading the body.
func readHTML(resp *http.Response) (content string, asHTML bool) {
	mediaType, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	asHTML = mediaType == "text/html" || mediaType == "application/xhtml+xml"
	if mediaType != "" && !asHTML {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return "", false
	}
	return string(body), asHTML
}

// doRequestWithFallback makes an HTTP request with automatic fallback to GET if HEAD fails
func (c *Checker) doRequestWithFallback(ctx context.Context, client *http.Client, target string) (*http.Response, error) {
	resp, err := c.doRequest(ctx, client, target, c.opts.Method)
	if err != nil {
		return nil, err
	}

	// If HEAD returns 404 or 405, retry with GET
	if c.opts.Method == methodHead &&
		(resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed) {
		defer func() {
			err := resp.Body.Close()
			if err != nil {
				fmt.Printf("Failed to close response body: %v\n", err)
			}
		}()
		// Only the cookies of the GET chain count, as Observatory makes no HEAD.
		if jar, ok := ctx.Value(cookieJarKey{}).(*cookieJar); ok {
			jar.reset()
		}
		return c.doRequest(ctx, client, target, methodGet)
	}

	return resp, nil
}

// setBaseHeaders sets the headers every request of the checker carries.
func setBaseHeaders(req *http.Request) {
	req.Header.Set(
		"User-Agent",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")
}

// mayAuthenticate reports whether requests made with client may carry the
// cookie and the custom headers: not the retry after an untrusted certificate.
func (c *Checker) mayAuthenticate(client *http.Client) bool {
	return client != c.insecure
}

// doRequest creates and executes an HTTP request with the specified method
func (c *Checker) doRequest(ctx context.Context, client *http.Client, target, method string) (*http.Response, error) {
	parsed, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL: %w", err)
	}
	if parsed.Scheme != schemeHTTP && parsed.Scheme != schemeHTTPS {
		return nil, fmt.Errorf(
			"unsupported scheme %q: only http and https are allowed",
			parsed.Scheme,
		)
	}

	if !c.mayAuthenticate(client) {
		// Go would send the URL's userinfo as an Authorization header.
		parsed.User = nil
	}

	req, err := http.NewRequestWithContext(
		ctx,
		method,
		parsed.String(),
		http.NoBody,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	setBaseHeaders(req)

	// Credentials never go to a peer whose certificate was not verified,
	// unless the user turned the verification off for the whole scan.
	if c.mayAuthenticate(client) {
		if c.opts.Cookie != "" {
			req.Header.Set("Cookie", c.opts.Cookie)
		}
		for k, v := range c.opts.CustomHeaders {
			req.Header.Set(k, v)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to execute request: %w", err)
	}
	return resp, nil
}

// Check analyzes security headers for a single target
func (c *Checker) Check(target string) *Result {
	// What the result shows never carries the target's user and password:
	// it is printed, exported and shared.
	result := &Result{
		Target:         MaskURL(target),
		PresentHeaders: []HeaderInfo{},
		MissingHeaders: []HeaderInfo{},
		InfoHeaders:    []HeaderInfo{},
		CacheHeaders:   []HeaderInfo{},
	}

	// Normalize target URL
	target = NormalizeURL(target)

	// Append custom port if specified
	if c.opts.Port != "" {
		target = appendPort(target, c.opts.Port)
	}

	// Make request with fallback to GET if HEAD fails. The jar gathers the
	// cookies of the whole redirect chain, the retry below included.
	jar := &cookieJar{}
	ctx := withCookieJar(context.Background(), jar)
	resp, err := c.doRequestWithFallback(ctx, c.client, target)
	if origErr := err; err != nil && c.insecure != nil && isCertError(err) {
		// Observatory goes on without verification and scores the certificate.
		if resp, err = c.doRequestWithFallback(ctx, c.insecure, target); err == nil {
			result.certInvalid = true
			result.CertificateError = MaskText(certErrorText(origErr))
		}
	}
	if err != nil {
		result.Error = MaskText(fmt.Sprintf("Request failed: %v", err))
		return result
	}
	defer func() {
		err := resp.Body.Close()
		if err != nil {
			fmt.Printf("Failed to close response body: %v\n", err)
		}
	}()

	result.EffectiveURL = MaskURL(resp.Request.URL.String())
	result.StatusCode = resp.StatusCode
	result.AllHeaders = resp.Header

	// Check if HTTPS
	isHTTPS := strings.HasPrefix(result.EffectiveURL, "https://")

	// Read HTML content for SRI analysis. A HEAD request that fell back to GET
	// has a body too, so the test is on the request that produced the response.
	// The body is read at once: the client's timeout covers it, and the
	// lookups below would eat into it.
	var htmlContent string
	var asHTML bool
	if resp.Request.Method == methodGet {
		htmlContent, asHTML = readHTML(resp)
	}

	// HSTS preload list (opt-in): Observatory looks the scanned site up, not the final URL.
	if c.opts.HSTSPreloadCheck && isHTTPS {
		if parsed, err := url.Parse(target); err == nil {
			listed, err := c.preloaded(context.Background(), parsed.Hostname())
			result.preloaded, result.preloadErr, result.preloadChecked = listed, err != nil, true
		}
	}

	// Create a copy of security headers to work with
	secHeaders := make(map[string]string)
	maps.Copy(secHeaders, SecurityHeaders)

	// Check for CSP with frame-ancestors (makes X-Frame-Options unnecessary)
	cspValue := getHeaderValue(resp.Header, headerContentSecurityPolicy)
	if cspHasFrameAncestors(cspValue) {
		delete(secHeaders, headerXFrameOptions)
	}

	// Analyze security headers
	for header, severity := range secHeaders {
		value := getHeaderValue(resp.Header, header)
		if value != "" {
			result.SafeCount++
			info := HeaderInfo{
				Name:   header,
				Value:  value,
				Status: "ok",
			}

			// Check for problematic values
			switch strings.ToLower(header) {
			case "x-xss-protection":
				if value == "0" {
					info.Status = severityWarning
				}
			case "referrer-policy":
				issues := analyzeReferrerPolicy(value)
				if len(issues) > 0 {
					info.Status = severityWarning
					info.Issues = issues
				}
			case "strict-transport-security":
				issues := analyzeHSTS(value)
				if result.preloadErr {
					issues = append(issues, "preload status unavailable")
				}
				if len(issues) > 0 {
					if hasHSTSError(issues) {
						info.Status = severityError
					} else {
						info.Status = severityWarning
					}
					info.Issues = issues
				}
			case "content-security-policy":
				issues := analyzeCSP(value)
				if len(issues) > 0 {
					info.Status = severityWarning
					info.Issues = issues
				}
			case "cross-origin-resource-policy":
				issues := analyzeCORP(value)
				if len(issues) > 0 {
					info.Status = severityWarning
					info.Issues = issues
				}
			case "cross-origin-opener-policy":
				if _, issues := analyzeCOOP(value); len(issues) > 0 {
					info.Status = severityWarning
					info.Issues = issues
				}
			case "cross-origin-embedder-policy":
				if _, issues := analyzeCOEP(value); len(issues) > 0 {
					info.Status = severityWarning
					info.Issues = issues
				}
			case "x-content-type-options":
				if !strings.EqualFold(value, "nosniff") {
					info.Status = severityWarning
					info.Issues = []string{"invalid value, should be 'nosniff'"}
				}
			case "x-frame-options":
				issues := analyzeXFrameOptions(value)
				if len(issues) > 0 {
					info.Status = severityWarning
					info.Issues = issues
				}
			}

			result.PresentHeaders = append(result.PresentHeaders, info)
		} else {
			// Skip HSTS check for non-HTTPS
			if header == headerStrictTransportSecurity && !isHTTPS {
				continue
			}

			// Skip deprecated headers if not showing them
			if severity == severityDeprecated && !c.opts.ShowDeprecated {
				continue
			}

			result.UnsafeCount++
			result.MissingHeaders = append(result.MissingHeaders, HeaderInfo{
				Name:     header,
				Severity: severity,
			})
		}
	}

	// Check information disclosure headers
	if c.opts.ShowInfo {
		for _, header := range InformationHeaders {
			value := getHeaderValue(resp.Header, header)
			if value != "" {
				result.InfoHeaders = append(result.InfoHeaders, HeaderInfo{
					Name:  header,
					Value: value,
				})
			}
		}
	}

	// Check cache headers
	if c.opts.ShowCache {
		for _, header := range CacheHeaders {
			value := getHeaderValue(resp.Header, header)
			if value != "" {
				result.CacheHeaders = append(result.CacheHeaders, HeaderInfo{
					Name:  header,
					Value: value,
				})
			}
		}
	}

	// Initialize Observatory score
	result.Score = 100 // Baseline

	// Analyze cookies
	// Cookies are always analysed because the score depends on them; they are
	// kept in the result only when the caller asked to see them.
	// Like Observatory, the cookies of every response of the chain count, but
	// only the final response's raw lines are checked for an invalid SameSite.
	recordCookies(resp)
	result.Cookies = analyzeCookies(jar.all(), isHTTPS, hstsProtectsCookies(result, isHTTPS))
	markInvalidSameSite(result.Cookies, resp.Header.Values("Set-Cookie"))

	// Analyze CORS
	if c.opts.ShowCORS {
		result.CORS = analyzeCORS(resp.Header)
	}

	// HTTP to HTTPS redirection: a separate request, so only for a target
	// reachable on the default ports.
	if c.opts.RedirectCheck && c.opts.Port == "" {
		if parsed, err := url.Parse(target); err == nil && parsed.Port() == "" {
			var certMsg string
			result.redirectRule, certMsg = c.checkRedirection(parsed.Host, parsed.EscapedPath())
			if certMsg != "" && result.CertificateError == "" {
				result.CertificateError = "redirect: " + MaskText(certMsg)
			}
		}
	}

	// Apply final scoring adjustments based on collected data
	applyObservatoryScoring(result, isHTTPS, htmlContent, asHTML)
	if !c.opts.ShowCookies {
		result.Cookies = nil
	}
	result.Grade = scoreToGrade(result.Score)

	return result
}

// NormalizeURL ensures the target has a protocol. The scheme is matched
// case-insensitively and written in lower case ("Https://x" → "https://x").
func NormalizeURL(target string) string {
	if scheme, rest, ok := strings.Cut(target, "://"); ok {
		if s := strings.ToLower(scheme); s == schemeHTTP || s == schemeHTTPS {
			return s + "://" + rest
		}
	}
	// An IP address defaults to http, anything else to https.
	if net.ParseIP(target) != nil {
		return "http://" + target
	}
	return "https://" + target
}

// appendPort appends a custom port to the target URL
func appendPort(target, port string) string {
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	u.Host = u.Hostname() + ":" + port
	return u.String()
}

// getHeaderValue gets a header value case-insensitively
func getHeaderValue(headers http.Header, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return strings.Join(v, ", ")
		}
	}
	return ""
}

// analyzeCSP analyzes a Content-Security-Policy header for security issues
func analyzeCSP(csp string) []string {
	var issues []string

	// Parse CSP directives
	directives := parseCSPDirectives(csp)

	// Check for missing critical directives
	hasDefaultSrc := false
	hasScriptSrc := false
	hasObjectSrc := false

	for directive := range directives {
		switch directive {
		case "default-src":
			hasDefaultSrc = true
		case cspScriptSrc:
			hasScriptSrc = true
		case "object-src":
			hasObjectSrc = true
		}
	}

	// script-src or default-src should be defined
	if !hasScriptSrc && !hasDefaultSrc {
		issues = append(issues, "missing script-src directive (no default-src fallback)")
	}

	// object-src should be defined and restricted
	if !hasObjectSrc && !hasDefaultSrc {
		issues = append(issues, "missing object-src directive (no default-src fallback)")
	}

	// Check script-src for unsafe values
	scriptSrc := directives[cspScriptSrc]
	if scriptSrc == "" {
		scriptSrc = directives["default-src"]
	}

	if scriptSrc != "" {
		scriptSrcLower := strings.ToLower(scriptSrc)

		// Check for unsafe-inline
		if strings.Contains(scriptSrcLower, "'unsafe-inline'") {
			issues = append(issues, "script-src contains 'unsafe-inline'")
		}

		// Check for unsafe-eval
		if strings.Contains(scriptSrcLower, "'unsafe-eval'") {
			issues = append(issues, "script-src contains 'unsafe-eval'")
		}

		// Check for data: URI
		if strings.Contains(scriptSrcLower, "data:") {
			issues = append(issues, "script-src contains data: URI scheme")
		}

		// Check for overly broad sources
		for _, broad := range CSPBroadSources {
			if strings.Contains(scriptSrcLower, broad) {
				issues = append(
					issues,
					fmt.Sprintf("script-src contains overly broad source '%s'", broad),
				)
				break
			}
		}
	}

	// Check object-src for unsafe values
	objectSrc := directives["object-src"]
	if objectSrc == "" {
		objectSrc = directives["default-src"]
	}

	if objectSrc != "" {
		objectSrcLower := strings.ToLower(objectSrc)

		// object-src should ideally be 'none'
		if objectSrcLower != cspNone {
			// Check for overly broad sources
			for _, broad := range CSPBroadSources {
				if strings.Contains(objectSrcLower, broad) {
					issues = append(
						issues,
						fmt.Sprintf("object-src contains overly broad source '%s'", broad),
					)
					break
				}
			}
		}
	}

	// Check for insecure (http:/ftp:) sources, which Observatory penalizes on HTTPS sites
	if parsed, _, ok := parseCSPPolicies(csp); !ok {
		issues = append(issues, "invalid CSP syntax (unexpected characters in a directive name or value)")
	} else {
		for _, name := range slices.Sorted(maps.Keys(parsed)) {
			if slices.ContainsFunc(*parsed[name], func(s string) bool {
				s = strings.ToLower(s)
				return strings.HasPrefix(s, "http:") || strings.HasPrefix(s, "ftp:")
			}) {
				issues = append(issues, fmt.Sprintf("%s allows an insecure http:/ftp: source", name))
			}
		}
	}

	// Check for base-uri not being restricted
	if _, hasBaseUri := directives["base-uri"]; !hasBaseUri {
		// Only warn if CSP is otherwise comprehensive
		if hasDefaultSrc || hasScriptSrc {
			issues = append(issues, "missing base-uri directive")
		}
	}

	// Check for form-action not being restricted
	if _, hasFormAction := directives["form-action"]; !hasFormAction {
		if hasDefaultSrc || hasScriptSrc {
			issues = append(issues, "missing form-action directive")
		}
	}

	// Note: upgrade-insecure-requests is recommended for HTTPS sites but not enforced

	return issues
}

// parseCSPDirectives parses a CSP header into a map of directive -> value
func parseCSPDirectives(csp string) map[string]string {
	directives := make(map[string]string)

	// Split by semicolon
	parts := strings.SplitSeq(csp, ";")
	for part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		// Split directive name from values
		before, after, ok := strings.Cut(part, " ")
		if !ok {
			// Directive with no value (e.g., upgrade-insecure-requests)
			directives[strings.ToLower(part)] = ""
		} else {
			name := strings.ToLower(before)
			value := strings.TrimSpace(after)
			directives[name] = value
		}
	}

	return directives
}

// analyzeReferrerPolicy analyzes a Referrer-Policy header for security issues
func analyzeReferrerPolicy(value string) []string {
	var issues []string

	// Referrer-Policy can have multiple values separated by commas
	// The browser uses the last valid value
	policies := strings.Split(value, ",")
	lastPolicy := ""
	for _, p := range policies {
		p = strings.TrimSpace(strings.ToLower(p))
		if p != "" {
			lastPolicy = p
		}
	}

	if lastPolicy == "" {
		return issues
	}

	// Check for unsafe values
	if slices.Contains(ReferrerPolicyUnsafe, lastPolicy) {
		issues = append(
			issues,
			fmt.Sprintf("policy '%s' may leak sensitive URL information", lastPolicy),
		)
	}

	// Check if it's a valid known value
	allKnown := slices.Concat(ReferrerPolicyPrivate, ReferrerPolicyUnsafe)
	found := slices.Contains(allKnown, lastPolicy)
	if !found {
		issues = append(issues, fmt.Sprintf("unrecognized policy value '%s'", lastPolicy))
	}

	return issues
}

// analyzeHSTS analyzes a Strict-Transport-Security header for security issues
func analyzeHSTS(value string) []string {
	var issues []string
	valueLower := strings.ToLower(value)

	if strings.Contains(valueLower, ",") {
		return append(issues, "invalid header: set multiple times")
	}

	// Extract max-age value
	maxAgeRegex := regexp.MustCompile(`max-age=(\d+)`)
	matches := maxAgeRegex.FindStringSubmatch(valueLower)

	if len(matches) < 2 {
		issues = append(issues, "missing or invalid max-age directive")
		return issues
	}

	maxAge, err := strconv.Atoi(matches[1])
	if err != nil {
		issues = append(issues, "invalid max-age value")
		return issues
	}

	if maxAge == 0 {
		issues = append(issues, "max-age=0 disables HSTS")
	} else if maxAge < HSTSMinMaxAge {
		issues = append(issues, fmt.Sprintf("max-age=%d is less than recommended 6 months (%d seconds)", maxAge, HSTSMinMaxAge))
	}

	// Check for preload without includeSubDomains
	if strings.Contains(valueLower, "preload") &&
		!strings.Contains(valueLower, "includesubdomains") {
		issues = append(issues, "preload requires includeSubDomains")
	}

	return issues
}

// hasHSTSError checks if HSTS issues include critical errors
func hasHSTSError(issues []string) bool {
	for _, issue := range issues {
		if strings.Contains(issue, "max-age=0") || strings.Contains(issue, "missing") ||
			strings.Contains(issue, "invalid") {
			return true
		}
	}
	return false
}

// analyzeCORP analyzes a Cross-Origin-Resource-Policy header
func analyzeCORP(value string) []string {
	var issues []string
	valueLower := strings.ToLower(strings.TrimSpace(value))

	validValues := []string{valueSameOrigin, "same-site", valueCrossOrigin}
	found := slices.Contains(validValues, valueLower)

	if !found {
		issues = append(issues, fmt.Sprintf("unrecognized value '%s'", value))
	} else if valueLower == valueCrossOrigin {
		issues = append(issues, "cross-origin allows resources to be shared with any origin")
	}

	return issues
}

// analyzeXFrameOptions analyzes X-Frame-Options header
func analyzeXFrameOptions(value string) []string {
	var issues []string
	valueLower := strings.ToLower(strings.TrimSpace(value))

	if valueLower != "deny" && valueLower != "sameorigin" &&
		!strings.HasPrefix(valueLower, "allow-from") {
		issues = append(
			issues,
			fmt.Sprintf("unrecognized value '%s', should be DENY or SAMEORIGIN", value),
		)
	}

	if strings.HasPrefix(valueLower, "allow-from") {
		issues = append(issues, "ALLOW-FROM is deprecated and not supported by modern browsers")
	}

	return issues
}

// analyzeCookies analyzes cookies for security issues; protectedByHSTS is the
// condition the score uses (hstsProtectsCookies).
func analyzeCookies(cookies []*http.Cookie, isHTTPS, protectedByHSTS bool) []CookieInfo {
	var result []CookieInfo

	for _, cookie := range cookies {
		info := CookieInfo{
			Name:     cookie.Name,
			Secure:   cookie.Secure,
			HttpOnly: cookie.HttpOnly,
			SameSite: sameSiteToString(cookie.SameSite),
			Path:     cookie.Path,
		}

		// Check for issues
		isSession := isSessionCookie(cookie.Name)
		isCSRF := isCSRFCookie(cookie.Name)

		// Secure flag checks
		if !cookie.Secure {
			if isHTTPS {
				if protectedByHSTS {
					info.Issues = append(info.Issues, "missing Secure flag (protected by HSTS)")
				} else {
					info.Issues = append(info.Issues, "missing Secure flag on HTTPS site")
				}
			} else {
				info.Issues = append(info.Issues, "missing Secure flag (site not using HTTPS)")
			}
		}

		// HttpOnly flag for session cookies
		if isSession && !cookie.HttpOnly {
			info.Issues = append(info.Issues, "session cookie missing HttpOnly flag")
		}

		// SameSite checks
		switch cookie.SameSite {
		case http.SameSiteDefaultMode, 0:
			if isSession {
				info.Issues = append(info.Issues, "session cookie missing SameSite attribute")
			}
			if isCSRF {
				info.Issues = append(info.Issues, "CSRF token cookie missing SameSite attribute")
			}
		case http.SameSiteNoneMode:
			if !cookie.Secure {
				info.Issues = append(info.Issues, "SameSite=None requires Secure flag")
			}
		}

		result = append(result, info)
	}

	return result
}

// markInvalidSameSite flags the cookies whose raw Set-Cookie line has a
// SameSite attribute other than strict, lax or none (any case). Go's
// http.Cookie hides this, so the raw lines are read.
func markInvalidSameSite(cookies []CookieInfo, rawLines []string) {
	for _, line := range rawLines {
		if !hasInvalidSameSite(line) {
			continue
		}
		name, _, _ := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		for i := range cookies {
			if cookies[i].Name == name && !cookies[i].SameSiteInvalid {
				cookies[i].SameSiteInvalid = true
				cookies[i].Issues = append(cookies[i].Issues, "invalid SameSite value")
			}
		}
	}
}

// hasInvalidSameSite reports whether a raw Set-Cookie line carries an
// invalid SameSite attribute, like Observatory's containsInvalidSameSiteCookie.
func hasInvalidSameSite(line string) bool {
	for part := range strings.SplitSeq(line, ";") {
		key, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		if !strings.EqualFold(strings.TrimSpace(key), "samesite") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "lax", "strict", "none":
		default:
			return true
		}
	}
	return false
}

// sameSiteToString converts SameSite mode to string
func sameSiteToString(mode http.SameSite) string {
	switch mode {
	case http.SameSiteStrictMode:
		return "Strict"
	case http.SameSiteLaxMode:
		return "Lax"
	case http.SameSiteNoneMode:
		return "None"
	default:
		return ""
	}
}

// isSessionCookie checks if a cookie name suggests it's a session cookie
func isSessionCookie(name string) bool {
	nameLower := strings.ToLower(name)
	for _, pattern := range SessionCookieNames {
		if strings.Contains(nameLower, pattern) {
			return true
		}
	}
	return false
}

// isCSRFCookie checks if a cookie name suggests it's a CSRF token
func isCSRFCookie(name string) bool {
	nameLower := strings.ToLower(name)
	for _, pattern := range CSRFCookieNames {
		if strings.Contains(nameLower, pattern) {
			return true
		}
	}
	return false
}

// analyzeCORS analyzes CORS headers for security issues
func analyzeCORS(headers http.Header) *CORSInfo {
	allowOrigin := getHeaderValue(headers, headerAccessControlAllowOrigin)
	if allowOrigin == "" {
		return nil // CORS not implemented
	}

	info := &CORSInfo{
		AllowOrigin: allowOrigin,
		AllowCredentials: strings.EqualFold(
			getHeaderValue(headers, "Access-Control-Allow-Credentials"),
			"true",
		),
		AllowMethods: getHeaderValue(headers, "Access-Control-Allow-Methods"),
		AllowHeaders: getHeaderValue(headers, "Access-Control-Allow-Headers"),
	}

	// Check for dangerous configurations
	if allowOrigin == "*" {
		if info.AllowCredentials {
			info.Issues = append(
				info.Issues,
				"CRITICAL: Allow-Origin '*' with Allow-Credentials is a CSRF vulnerability",
			)
		} else {
			info.Issues = append(info.Issues, "public access via wildcard origin")
		}
	}

	if strings.EqualFold(allowOrigin, "null") {
		info.Issues = append(
			info.Issues,
			"allowing 'null' origin can be exploited via sandboxed iframes",
		)
	}

	return info
}

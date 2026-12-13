package checker

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// applyObservatoryScoring applies Mozilla Observatory scoring based on already collected data
func applyObservatoryScoring(result *Result, isHTTPS bool, htmlContent string, readMetas bool) {
	result.ScoreRules = []ScoreRule{} // Initialize
	sc := &scorer{result: result}
	page := parseHTML(htmlContent) // parsed once for SRI and the policy meta tags
	if !readMetas {
		// Observatory reads <meta> policies only from a response declared as HTML.
		page.cspMetas, page.referrerMeta = nil, ""
	}

	// CSP scoring
	cspHeader := getHeaderByName(result.PresentHeaders, headerContentSecurityPolicy)
	cspValue, cspReportOnly := "", getHeaderValue(result.AllHeaders, headerContentSecurityPolicyReportOnly)
	if cspHeader != nil {
		cspValue = cspHeader.Value
	}
	sc.add(cspRule(cspValue, cspReportOnly, page.cspMetas, isHTTPS))

	// Redirection scoring: one result per site, when the check ran
	if result.redirectRule != "" {
		sc.add(result.redirectRule)
	}

	// Cookie scoring: one result per site, as Observatory's cookies test
	hstsHeader := getHeaderByName(result.PresentHeaders, "Strict-Transport-Security")
	hstsValue, hstsPresent := "", hstsHeader != nil
	if hstsPresent {
		hstsValue = hstsHeader.Value
	}
	if id := cookieRule(result.Cookies, hstsProtectsCookies(result, isHTTPS)); id != "" {
		sc.add(id)
	}

	// CORS scoring - only if CORS was analyzed
	if result.CORS != nil {
		for _, issue := range result.CORS.Issues {
			if strings.Contains(issue, "CRITICAL") {
				sc.add("cross-origin-resource-sharing-implemented-with-universal-access")
				break
			}
		}
	}

	// Referrer-Policy scoring (not implemented scores 0); the meta tag counts too
	refValue := ""
	if refHeader := getHeaderByName(result.PresentHeaders, headerReferrerPolicy); refHeader != nil {
		refValue = refHeader.Value
	}
	if id := referrerRule(refValue, page.referrerMeta); id != "" {
		sc.add(id)
	}

	// HSTS scoring: one result per site, as Observatory's strict-transport-security test
	hstsID := hstsRule(hstsValue, hstsPresent, isHTTPS)
	if result.certInvalid {
		// Upstream tests responses.https, whatever the final URL is.
		hstsID = ruleHSTSInvalidCert
	}
	switch {
	case result.preloaded:
		// On the preload list (verified): overrides everything else, even an
		// untrusted certificate, as upstream does.
		hstsID = ruleHSTSPreloaded
	case !result.preloadChecked && hstsID == ruleHSTSLongEnough &&
		hasPreloadDirectives(hstsValue):
		// Check off: the directives are the only evidence, and only a valid
		// policy over a trusted certificate can claim them.
		hstsID = ruleHSTSPreloaded
		sc.describe(hstsID, "HSTS preload directive (not verified)")
	}
	sc.add(hstsID)

	// X-Content-Type-Options scoring
	xctoHeader := getHeaderByName(result.PresentHeaders, "X-Content-Type-Options")
	if xctoHeader == nil {
		sc.add("x-content-type-options-not-implemented")
	} else if len(xctoHeader.Issues) > 0 {
		sc.add("x-content-type-options-header-invalid")
	}

	// X-Frame-Options scoring: one result per site
	xfoValue := joinedHeaderValue(result, "X-Frame-Options")
	sc.add(xfoRule(xfoValue, cspFrameAncestors(cspValue, cspReportOnly, page.cspMetas, isHTTPS)))

	// Subresource Integrity: needs the page body, so only with GET on an HTML response
	if id := sriRule(page, result.EffectiveURL); id != "" {
		sc.add(id)
	}

	// Cross-Origin-Resource-Policy scoring
	corpValue := ""
	if h := getHeaderByName(result.PresentHeaders, headerCrossOriginResourcePolicy); h != nil {
		corpValue = h.Value
	}
	sc.add(corpRule(corpValue))

	// Cross-Origin-Opener-Policy and Cross-Origin-Embedder-Policy scoring
	coopValue, coepValue := "", ""
	if h := getHeaderByName(result.PresentHeaders, headerCrossOriginOpenerPolicy); h != nil {
		coopValue = h.Value
	}
	if h := getHeaderByName(result.PresentHeaders, headerCrossOriginEmbedderPolicy); h != nil {
		coepValue = h.Value
	}
	coopID, _ := analyzeCOOP(coopValue)
	sc.add(coopID)
	coepID, _ := analyzeCOEP(coepValue)
	sc.add(coepID)

	sc.finish()
}

// analyzeCOOP returns the Observatory rule ID for a Cross-Origin-Opener-Policy
// value ("" means the header is absent) and the issues to show under the header.
func analyzeCOOP(value string) (id string, issues []string) {
	return analyzeCrossOriginPolicy("coop", "Cross-Origin-Opener-Policy", value,
		[]string{"same-origin", "same-origin-allow-popups", "noopener-allow-popups", "unsafe-none"})
}

// analyzeCOEP returns the Observatory rule ID for a Cross-Origin-Embedder-Policy
// value ("" means the header is absent) and the issues to show under the header.
func analyzeCOEP(value string) (id string, issues []string) {
	return analyzeCrossOriginPolicy("coep", "Cross-Origin-Embedder-Policy", value,
		[]string{"require-corp", "credentialless", "unsafe-none"})
}

func analyzeCrossOriginPolicy(prefix, name, value string, valid []string) (id string, issues []string) {
	v := strings.ToLower(strings.TrimSpace(value))
	switch {
	case v == "":
		return prefix + "-not-implemented", nil
	case slices.Contains(valid, v):
		return prefix + "-implemented-with-" + v, nil
	default:
		return prefix + "-header-invalid", []string{
			fmt.Sprintf("invalid %s value '%s', expected one of: %s", name, value, strings.Join(valid, ", ")),
		}
	}
}

// scoreToGrade converts a score to Mozilla Observatory grade
func scoreToGrade(score int) string {
	switch {
	case score >= 100:
		return gradeAPlus
	case score >= 90:
		return gradeA
	case score >= 85:
		return gradeAMinus
	case score >= 80:
		return gradeBPlus
	case score >= 70:
		return gradeB
	case score >= 65:
		return gradeBMinus
	case score >= 60:
		return gradeCPlus
	case score >= 50:
		return gradeC
	case score >= 45:
		return gradeCMinus
	case score >= 40:
		return gradeDPlus
	case score >= 30:
		return gradeD
	case score >= 25:
		return gradeDMinus
	default:
		return gradeF
	}
}

// getHeaderByName finds a header in the result by name
func getHeaderByName(headers []HeaderInfo, name string) *HeaderInfo {
	for i := range headers {
		if strings.EqualFold(headers[i].Name, name) {
			return &headers[i]
		}
	}
	return nil
}

// Grade converts a numeric score to its Mozilla Observatory letter grade.
func Grade(score int) string {
	return scoreToGrade(score)
}

const (
	cspScriptSrc           = "script-src"
	cspUnsafeInline        = "'unsafe-inline'"
	ruleCSPInvalid         = "csp-header-invalid"
	ruleCSPMissing         = "csp-not-implemented"
	ruleCSPReportingOnly   = "csp-not-implemented-but-reporting-enabled"
	ruleCSPPassiveInsecure = "csp-implemented-with-insecure-scheme-in-passive-content-only"
	ruleCSPStyleOnly       = "csp-implemented-with-unsafe-inline-in-style-src-only"
	ruleCSPNone            = "csp-implemented-with-no-unsafe-default-src-none"
	ruleCSPNoUnsafe        = "csp-implemented-with-no-unsafe"
	cspNone                = "'none'"
)

// cspDangerouslyBroad are the sources Observatory treats as allowing almost anything.
var cspDangerouslyBroad = []string{"ftp:", "http:", "https:", "*", "http://*", "http://*.*", "https://*", "https://*.*"}

// cspNotInMeta are the directives a meta tag cannot set.
var cspNotInMeta = []string{"frame-ancestors", "report-uri", "sandbox"}

// cspPassiveDirectives are the directives that only load passive content.
var cspPassiveDirectives = []string{"img-src", "media-src"}

// cspNonceHashPrefixes start the nonce and hash sources.
var cspNonceHashPrefixes = []string{"'sha256-", "'sha384-", "'sha512-", "'nonce-"}

// parseCSPPolicies parses the (possibly comma-joined) policies of a
// Content-Security-Policy header into directive -> sources, following
// Observatory's cspParser.js for: policies shorter than 6 characters and
// duplicate directives within a policy (invalid, except report-uri and
// report-to which set duplicates), lower-cased sources, and a source list
// without value meaning 'none'. Unlike Observatory, which combines several
// policies, the first occurrence of a directive wins across policies.
// ok is false when the header is invalid.
func parseCSPPolicies(csp string) (directives map[string]*[]string, duplicates, ok bool) {
	directives = map[string]*[]string{}
	for _, c := range csp {
		if c > unicode.MaxASCII || unicode.IsControl(c) {
			return nil, false, false
		}
	}
	for policy := range strings.SplitSeq(csp, ",") {
		if len(strings.TrimSpace(policy)) < len("img-src")-1 {
			return nil, false, false
		}
		seen := map[string]bool{}
		for part := range strings.SplitSeq(policy, ";") {
			fields := strings.Fields(strings.ToLower(part))
			if len(fields) == 0 {
				continue
			}
			name := fields[0]
			for _, c := range name {
				if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
					return nil, false, false
				}
			}
			if seen[name] {
				if name != "report-uri" && name != "report-to" {
					return nil, false, false
				}
				duplicates = true
			}
			seen[name] = true
			sources := fields[1:]
			if len(sources) == 0 && strings.HasSuffix(name, "-src") {
				sources = []string{cspNone}
			}
			if _, found := directives[name]; !found {
				directives[name] = &sources
			}
		}
	}
	return directives, duplicates, true
}

// cspRule returns the single Observatory rule ID for a Content-Security-Policy
// header value, the content of the page's CSP meta tags and a
// Content-Security-Policy-Report-Only header value. Header and meta policies
// are read together; frame-ancestors, report-uri and sandbox in a meta tag
// are ignored, and a page whose header and meta policies are all empty is
// not implemented (or reporting only).
// Follows mdn-http-observatory v1.7.2 src/analyzer/tests/csp.js: the first
// match wins, in this order: header invalid, unsafe-inline, insecure scheme
// (active, https sites only), unsafe-eval, insecure scheme (passive only),
// unsafe-inline in style-src only, default-src 'none', no unsafe sources.
func cspRule(csp, reportOnly string, metas []string, https bool) string {
	notImplemented := func() string {
		if strings.TrimSpace(reportOnly) != "" {
			return ruleCSPReportingOnly
		}
		return ruleCSPMissing
	}
	if strings.TrimSpace(csp) == "" && len(metas) == 0 {
		return notImplemented()
	}
	headerDirectives := map[string]*[]string{}
	if strings.TrimSpace(csp) != "" {
		if parsed, _, ok := parseCSPPolicies(csp); ok {
			headerDirectives = parsed
		}
	}
	directives, duplicates, ok := parseCSPPolicies(joinCSP(csp, metas))
	if !ok {
		return ruleCSPInvalid
	}
	metaDirectives, _, _ := parseCSPPolicies(strings.Join(metas, ", "))
	for _, name := range cspNotInMeta {
		delete(metaDirectives, name)
	}
	if len(headerDirectives)+len(metaDirectives) == 0 {
		return notImplemented()
	}

	// Like Observatory, a fallback shares the default-src list, so cleanups
	// below also apply to default-src.
	fallback := func(names ...string) *[]string {
		for _, n := range names {
			if v, found := directives[n]; found {
				return v
			}
		}
		return &[]string{"*"}
	}
	objectSrc := fallback("object-src", "default-src")
	scriptSrc := fallback(cspScriptSrc, "default-src")
	styleSrc := fallback("style-src", "default-src")

	hasNonceHash := func(sources []string) bool {
		return slices.ContainsFunc(sources, func(s string) bool {
			return slices.ContainsFunc(cspNonceHashPrefixes, func(p string) bool { return strings.HasPrefix(s, p) })
		})
	}
	for _, list := range []*[]string{scriptSrc, styleSrc} {
		if hasNonceHash(*list) {
			*list = slices.DeleteFunc(*list, func(s string) bool { return s == cspUnsafeInline })
		}
	}
	if hasNonceHash(*scriptSrc) && slices.Contains(*scriptSrc, "'strict-dynamic'") {
		*scriptSrc = slices.DeleteFunc(*scriptSrc, func(s string) bool {
			return s == "'self'" || s == cspUnsafeInline ||
				slices.ContainsFunc(cspDangerouslyBroad, func(b string) bool { return strings.HasPrefix(s, b) })
		})
	} else if slices.Contains(*scriptSrc, "'strict-dynamic'") {
		return ruleCSPInvalid
	}

	containsAny := func(sources, set []string) bool {
		return slices.ContainsFunc(sources, func(s string) bool { return slices.Contains(set, s) })
	}
	unsafeInline := append([]string{cspUnsafeInline, "data:"}, cspDangerouslyBroad...)
	insecure := func(s string) bool { return strings.HasPrefix(s, "http:") || strings.HasPrefix(s, "ftp:") }

	var active, passive []string
	for name, sources := range directives {
		if name != cspScriptSrc && !slices.Contains(cspPassiveDirectives, name) {
			active = append(active, *sources...)
		}
	}
	active = append(active, *scriptSrc...)
	for _, name := range cspPassiveDirectives {
		passive = append(passive, *fallback(name, "default-src")...)
	}
	// fallback() yields "*" for an absent directive; that is not an insecure source.

	result := func() string {
		switch {
		case containsAny(*scriptSrc, unsafeInline) || containsAny(*objectSrc, cspDangerouslyBroad):
			return "csp-implemented-with-unsafe-inline"
		case https && slices.ContainsFunc(active, insecure):
			return "csp-implemented-with-insecure-scheme"
		case slices.Contains(*scriptSrc, "'unsafe-eval'") || slices.Contains(*styleSrc, "'unsafe-eval'"):
			return "csp-implemented-with-unsafe-eval"
		case https && slices.ContainsFunc(passive, insecure):
			return ruleCSPPassiveInsecure
		case containsAny(*styleSrc, unsafeInline):
			return ruleCSPStyleOnly
		}
		if d := directives["default-src"]; d != nil && len(*d) == 1 && (*d)[0] == cspNone {
			return ruleCSPNone
		}
		return ruleCSPNoUnsafe
	}()
	// A passing policy with duplicate report-uri/report-to is reported as such (csp.js 304-316).
	passing := []string{
		ruleCSPNoUnsafe, ruleCSPNone,
		ruleCSPStyleOnly,
		ruleCSPPassiveInsecure,
	}
	if duplicates && slices.Contains(passing, result) {
		return "csp-implemented-but-duplicate-directives"
	}
	return result
}

// hasPreloadDirectives reports whether an HSTS header carries both the
// preload and includeSubDomains directives that hstspreload.org requires.
func hasPreloadDirectives(value string) bool {
	value = strings.ToLower(value)
	return strings.Contains(value, "preload") && strings.Contains(value, "includesubdomains")
}

// hstsProtectsCookies reports whether the site's cookies count as "protected
// by HSTS" in Observatory's cookies test: a passing HSTS header over a trusted
// certificate, or the preload list. result.PresentHeaders must be filled.
func hstsProtectsCookies(result *Result, isHTTPS bool) bool {
	value, present := "", false
	if h := getHeaderByName(result.PresentHeaders, headerStrictTransportSecurity); h != nil {
		value, present = h.Value, true
	}
	return (hstsPasses(value, present, isHTTPS) && !result.certInvalid) || result.preloaded
}

// hstsPasses reports whether the site has an HSTS policy lasting at least six
// months, which is what Observatory's cookies test calls "protected by HSTS":
// strictTransportSecurityTest(...).pass. Only a header received over HTTPS
// counts, and a header set several times (a ',') fails. Preload-list passing
// is not decided here.
func hstsPasses(value string, present, https bool) bool {
	return hstsRule(value, present, https) == ruleHSTSLongEnough
}

// hstsRule returns the Observatory rule ID of the Strict-Transport-Security
// test (strict-transport-security.js v1.7.2) for the header received on the
// final response; present is false when there is no header. Like upstream,
// a max-age without digits parses as NaN and counts as long enough, and
// the certificate check (hsts-invalid-cert) is done by the caller.
func hstsRule(value string, present, https bool) string {
	switch {
	case !https:
		return "hsts-not-implemented-no-https"
	case !present:
		return "hsts-not-implemented"
	}
	value = value[:min(len(value), 1024)]
	if strings.Contains(value, ",") {
		return ruleHSTSInvalid
	}
	found := false
	maxAge := 0
	for part := range strings.SplitSeq(value, ";") {
		part = strings.ToLower(strings.TrimSpace(part))
		if rest, ok := strings.CutPrefix(part, "max-age="); ok {
			found = true
			maxAge = jsParseInt(rest[:min(len(rest), 120)])
		}
	}
	switch {
	case !found:
		return ruleHSTSInvalid
	case maxAge < observatoryHSTSMinMaxAge:
		return "hsts-implemented-max-age-less-than-six-months"
	default:
		return ruleHSTSLongEnough
	}
}

const (
	ruleHSTSInvalid     = "hsts-header-invalid"
	ruleHSTSInvalidCert = "hsts-invalid-cert"
	ruleHSTSPreloaded   = "hsts-preloaded"
	ruleHSTSLongEnough  = "hsts-implemented-max-age-at-least-six-months"
	valueCrossOrigin    = "cross-origin"
)

// observatoryHSTSMinMaxAge is Observatory's six months (15768000 is exact, but many sites use 15552000).
const observatoryHSTSMinMaxAge = 15_552_000

// jsParseInt mimics Number.parseInt(s, 10) for the comparison with
// observatoryHSTSMinMaxAge: leading digits (optional sign) are read, large values
// saturate, and no digits (NaN) returns a value that is never "less than".
func jsParseInt(s string) int {
	s = strings.TrimLeft(s, " \t\n\r\v\f")
	neg := false
	if s != "" && (s[0] == '-' || s[0] == '+') {
		neg = s[0] == '-'
		s = s[1:]
	}
	n, digits := 0, 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		digits++
		if n < 1<<40 {
			n = n*10 + int(c-'0')
		}
	}
	switch {
	case digits == 0:
		return observatoryHSTSMinMaxAge // NaN < x is false
	case neg:
		return -n
	}
	return n
}

// referrerRule returns the Observatory rule ID of the Referrer-Policy test
// (referrer-policy.js v1.7.2) for the header value and the content of a
// <meta name="referrer">: the last known policy of the comma-joined values
// decides, so the meta tag wins; "" means not implemented (score 0).
func referrerRule(header, meta string) string {
	value := strings.Join(slices.DeleteFunc([]string{header, meta}, func(s string) bool { return s == "" }), ", ")
	if strings.TrimSpace(value) == "" {
		return ""
	}
	policy := ""
	for token := range strings.SplitSeq(value, ",") {
		token = strings.ToLower(strings.TrimSpace(token))
		if slices.Contains(ReferrerPolicyPrivate, token) || slices.Contains(ReferrerPolicyUnsafe, token) {
			policy = token
		}
	}
	switch {
	case slices.Contains(ReferrerPolicyPrivate, policy):
		return "referrer-policy-private"
	case slices.Contains(ReferrerPolicyUnsafe, policy):
		return "referrer-policy-unsafe"
	default:
		return "referrer-policy-header-invalid"
	}
}

// corpRule returns the Observatory rule ID of the Cross-Origin-Resource-Policy
// test (cross-origin-resource-policy.js v1.7.2); the header values of a
// duplicated header are comma-joined, which makes them invalid.
func corpRule(value string) string {
	value = strings.ToLower(strings.TrimSpace(value[:min(len(value), 256)]))
	switch value {
	case "":
		return "corp-not-implemented"
	case "same-site":
		return "corp-implemented-with-same-site"
	case valueSameOrigin:
		return "corp-implemented-with-same-origin"
	case valueCrossOrigin:
		return "corp-implemented-with-cross-origin"
	default:
		return "corp-header-invalid"
	}
}

// xfoRule returns the Observatory rule ID of the X-Frame-Options test
// (x-frame-options.js v1.7.2): frame-ancestors in the CSP wins over the header.
func xfoRule(value string, viaCSP bool) string {
	value = strings.ToLower(strings.TrimSpace(value[:min(len(value), 1024)]))
	switch {
	case viaCSP:
		return "x-frame-options-implemented-via-csp"
	case value == "":
		return "x-frame-options-not-implemented"
	case value == "deny" || value == "sameorigin":
		return "x-frame-options-sameorigin-or-deny"
	case strings.HasPrefix(value, "allow-from"):
		return "x-frame-options-allow-from-origin"
	default:
		return "x-frame-options-header-invalid"
	}
}

// joinCSP joins the header policies and the meta policies into one list.
func joinCSP(csp string, metas []string) string {
	policies := slices.Clone(metas)
	if strings.TrimSpace(csp) != "" {
		policies = append([]string{csp}, policies...)
	}
	return strings.Join(policies, ", ")
}

// cspFrameAncestors reports whether the CSP test of x-frame-options.js
// (csp.data["frame-ancestors"]) finds a frame-ancestors directive: in the
// combined header and meta policies, undropped, and only when the CSP test
// got past its early returns (invalid or not implemented).
func cspFrameAncestors(csp, reportOnly string, metas []string, https bool) bool {
	switch cspRule(csp, reportOnly, metas, https) {
	case ruleCSPInvalid, ruleCSPMissing, ruleCSPReportingOnly:
		return false
	}
	directives, _, _ := parseCSPPolicies(joinCSP(csp, metas))
	_, found := directives["frame-ancestors"]
	return found
}

// cspHasFrameAncestors reports whether a valid CSP has a frame-ancestors directive.
func cspHasFrameAncestors(csp string) bool {
	directives, _, ok := parseCSPPolicies(csp)
	if !ok {
		return false
	}
	_, found := directives["frame-ancestors"]
	return found
}

// joinedHeaderValue returns a response header as Observatory reads it: the
// values of a repeated header joined with ", ". It falls back to the displayed value.
func joinedHeaderValue(result *Result, name string) string {
	if v := getHeaderValue(result.AllHeaders, name); v != "" {
		return v
	}
	if h := getHeaderByName(result.PresentHeaders, name); h != nil {
		return h.Value
	}
	return ""
}

// cookiesIgnored lists cookies that Observatory drops before scoring.
var cookiesIgnored = map[string]bool{"heroku-session-affinity": true}

// cookieRulesWorstLast ranks the cookie results from best to worst, in the
// order of Observatory's cookies test: the worst result found wins, whatever
// its score modifier.
var cookieRulesWorstLast = []string{
	"cookies-without-secure-flag-but-protected-by-hsts",
	"cookies-without-secure-flag",
	"cookies-session-without-secure-flag-but-protected-by-hsts",
	"cookies-samesite-flag-invalid",
	"cookies-anticsrf-without-samesite-flag",
	"cookies-session-without-httponly-flag",
	"cookies-session-without-secure-flag",
}

// cookieRule returns the ID of the single Observatory cookie result, or ""
// when there are no cookies to judge.
func cookieRule(cookies []CookieInfo, hasHSTS bool) string {
	worst, worstRank := "", -1
	found, missingSameSite := false, false
	note := func(id string) {
		for rank, candidate := range cookieRulesWorstLast {
			if candidate == id && rank > worstRank {
				worst, worstRank = id, rank
			}
		}
	}
	for _, c := range cookies {
		if cookiesIgnored[c.Name] {
			continue
		}
		found = true
		name := strings.ToLower(c.Name)
		session := strings.Contains(name, "login") || strings.Contains(name, "sess")
		antiCSRF := strings.Contains(name, "csrf")

		if c.SameSiteInvalid || (!c.Secure && strings.EqualFold(c.SameSite, "none")) {
			note("cookies-samesite-flag-invalid")
		}
		if !c.Secure {
			if hasHSTS {
				note("cookies-without-secure-flag-but-protected-by-hsts")
			} else {
				note("cookies-without-secure-flag")
			}
		}
		if antiCSRF && c.SameSite == "" {
			note("cookies-anticsrf-without-samesite-flag")
		}
		if session && !c.Secure {
			if hasHSTS {
				note("cookies-session-without-secure-flag-but-protected-by-hsts")
			} else {
				note("cookies-session-without-secure-flag")
			}
		}
		if session && !c.HttpOnly {
			note("cookies-session-without-httponly-flag")
		}
		if c.SameSite == "" {
			missingSameSite = true
		}
	}
	switch {
	case !found:
		return ""
	case worst != "":
		return worst
	case missingSameSite:
		return "cookies-secure-with-httponly-sessions"
	default:
		return "cookies-secure-with-httponly-sessions-and-samesite"
	}
}

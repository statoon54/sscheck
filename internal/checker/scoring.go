package checker

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	// scriptRegex matches script tags with src attribute
	scriptRegex = regexp.MustCompile("(?i)<script[^>]*\\ssrc=[\"']([^\"']+)[\"'][^>]*>")
	// integrityRegex matches integrity attribute in script tags
	integrityRegex = regexp.MustCompile("(?i)\\sintegrity=[\"'][^\"']+[\"']")
)

// applyObservatoryScoring applies Mozilla Observatory scoring based on already collected data
func applyObservatoryScoring(result *Result, isHTTPS bool, htmlContent string) {
	result.ScoreRules = []ScoreRule{} // Initialize
	sc := &scorer{result: result}

	// CSP scoring
	cspHeader := getHeaderByName(result.PresentHeaders, headerContentSecurityPolicy)
	cspValue, cspReportOnly := "", getHeaderValue(result.AllHeaders, headerContentSecurityPolicyReportOnly)
	if cspHeader != nil {
		cspValue = cspHeader.Value
	}
	sc.add(cspRule(cspValue, cspReportOnly, isHTTPS))

	// Cookie scoring: one result per site, as Observatory's cookies test
	hstsHeader := getHeaderByName(result.PresentHeaders, "Strict-Transport-Security")
	if id := cookieRule(result.Cookies, hstsPasses(hstsHeader)); id != "" {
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

	// Referrer-Policy scoring
	refHeader := getHeaderByName(result.PresentHeaders, headerReferrerPolicy)
	if refHeader != nil {
		// Parse value - multiple policies can be comma-separated, browser uses last valid one
		policies := strings.Split(refHeader.Value, ",")
		var lastPolicy string
		for _, policy := range slices.Backward(policies) {
			p := strings.TrimSpace(strings.ToLower(policy))
			if p != "" {
				lastPolicy = p
				break
			}
		}

		if lastPolicy != "" {
			// Check for unsafe values first (penalty)
			hasUnsafe := false
			if slices.Contains(ReferrerPolicyUnsafe, lastPolicy) {
				sc.add("referrer-policy-unsafe")
				hasUnsafe = true
			}

			// Check for private values (bonus - applied only if score >= 90 and no unsafe values)
			if !hasUnsafe {
				if slices.Contains(ReferrerPolicyPrivate, lastPolicy) {
					sc.add("referrer-policy-private")
				}
			}
		}
	}
	// Note: Referrer-Policy not implemented = 0 (no penalty according to Mozilla docs)

	// HSTS scoring
	if isHTTPS && hstsHeader == nil {
		sc.add("hsts-not-implemented")
	} else if hstsHeader != nil {
		// Check max-age duration
		for _, issue := range hstsHeader.Issues {
			if strings.Contains(issue, "less than 6 months") {
				sc.add("hsts-implemented-max-age-less-than-six-months")
				break
			}
		}
		// Check for preload bonus (applied only if score >= 90)
		value := strings.ToLower(hstsHeader.Value)
		if strings.Contains(value, "preload") && strings.Contains(value, "includesubdomains") {
			sc.add("hsts-preloaded")
		}
	}

	// X-Content-Type-Options scoring
	xctoHeader := getHeaderByName(result.PresentHeaders, "X-Content-Type-Options")
	if xctoHeader == nil {
		sc.add("x-content-type-options-not-implemented")
	} else if len(xctoHeader.Issues) > 0 {
		sc.add("x-content-type-options-header-invalid")
	}

	// X-Frame-Options scoring
	xfoHeader := getHeaderByName(result.PresentHeaders, "X-Frame-Options")
	cspFrameAncestors := cspHeader != nil &&
		strings.Contains(strings.ToLower(cspHeader.Value), "frame-ancestors")

	if xfoHeader != nil || cspFrameAncestors {
		// Bonus for XFO implementation (applied only if score >= 90)
		if xfoHeader != nil {
			sc.add("x-frame-options-sameorigin-or-deny")
		} else {
			sc.add("x-frame-options-implemented-via-csp")
		}
	} else {
		sc.add("x-frame-options-not-implemented")
	}

	if xfoHeader != nil && len(xfoHeader.Issues) > 0 {
		sc.add("x-frame-options-header-invalid")
	}

	// Subresource Integrity (SRI) scoring
	// Only available with GET requests that return HTML content
	if htmlContent != "" {
		// Parse HTML to find external scripts
		externalScripts, scriptsWithSRI := analyzeScriptTags(htmlContent, result.EffectiveURL)
		if externalScripts > 0 {
			if scriptsWithSRI == externalScripts {
				// All external scripts have SRI (bonus - applied only if score >= 90)
				sc.add("sri-implemented-and-external-scripts-loaded-securely")
			} else {
				// Some external scripts without SRI
				sc.add("sri-not-implemented-but-external-scripts-loaded-securely")
			}
		}
	}
	// Note: HEAD requests cannot assess SRI (HTML parsing required)

	// Cross-Origin-Resource-Policy scoring
	corpHeader := getHeaderByName(result.PresentHeaders, headerCrossOriginResourcePolicy)
	if corpHeader != nil {
		value := strings.ToLower(corpHeader.Value)
		if value == valueSameOrigin {
			sc.add("corp-implemented-with-same-origin")
		} else if value == "same-site" {
			sc.add("corp-implemented-with-same-site")
		} else if len(corpHeader.Issues) > 0 {
			sc.add("corp-header-invalid")
		}
	}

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

// analyzeScriptTags parses HTML to find external script tags and checks for SRI
func analyzeScriptTags(htmlContent, baseURL string) (externalScripts, scriptsWithSRI int) {
	matches := scriptRegex.FindAllStringSubmatch(htmlContent, -1)

	for _, match := range matches {
		if len(match) < 2 {
			continue
		}

		src := match[1]

		// Check if it's an external script (not relative path or data: URI)
		if isExternalScript(src, baseURL) {
			externalScripts++

			// Check if the full script tag contains integrity attribute
			fullTag := match[0]
			if integrityRegex.MatchString(fullTag) {
				scriptsWithSRI++
			}
		}
	}

	return externalScripts, scriptsWithSRI
}

// isExternalScript checks if a script src is external (different domain)
func isExternalScript(src, baseURL string) bool {
	// Data URIs are not external
	if strings.HasPrefix(src, "data:") {
		return false
	}

	// Relative paths are not external
	if !strings.HasPrefix(src, "http://") && !strings.HasPrefix(src, "https://") &&
		!strings.HasPrefix(src, "//") {
		return false
	}

	// Protocol-relative URLs
	if strings.HasPrefix(src, "//") {
		src = "https:" + src
	}

	// Parse URLs to compare domains
	baseURLParsed, err := url.Parse(baseURL)
	if err != nil {
		return true // Assume external if we can't parse
	}

	srcParsed, err := url.Parse(src)
	if err != nil {
		return true
	}

	// Compare hosts
	return baseURLParsed.Host != srcParsed.Host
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
// header value and a Content-Security-Policy-Report-Only header value.
// Follows mdn-http-observatory v1.7.2 src/analyzer/tests/csp.js: the first
// match wins, in this order: header invalid, unsafe-inline, insecure scheme
// (active, https sites only), unsafe-eval, insecure scheme (passive only),
// unsafe-inline in style-src only, default-src 'none', no unsafe sources.
func cspRule(csp, reportOnly string, https bool) string {
	if strings.TrimSpace(csp) == "" {
		if strings.TrimSpace(reportOnly) != "" {
			return ruleCSPReportingOnly
		}
		return ruleCSPMissing
	}
	directives, duplicates, ok := parseCSPPolicies(csp)
	if !ok {
		return ruleCSPInvalid
	}
	if len(directives) == 0 {
		if strings.TrimSpace(reportOnly) != "" {
			return ruleCSPReportingOnly
		}
		return ruleCSPMissing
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

// hstsPasses reports whether the header is a valid HSTS policy lasting at
// least six months, which is what Observatory's cookies test calls "protected
// by HSTS".
func hstsPasses(h *HeaderInfo) bool {
	if h == nil {
		return false
	}
	for _, issue := range h.Issues {
		if strings.Contains(issue, "max-age") {
			return false
		}
	}
	return true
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

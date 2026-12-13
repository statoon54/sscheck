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
	for _, id := range cspRules(cspValue, cspReportOnly) {
		// Observatory only flags insecure schemes on HTTPS sites.
		if !isHTTPS && strings.HasPrefix(id, "csp-implemented-with-insecure-scheme") {
			continue
		}
		sc.add(id)
	}

	// Cookie scoring - only if cookies were analyzed
	if len(result.Cookies) > 0 {
		hasSecureCookies := true
		hasHttpOnlySessions := true
		hasSameSite := true
		hasSessionWithoutSecure := false
		hasSessionWithoutHttpOnly := false

		for _, cookie := range result.Cookies {
			if !cookie.Secure {
				hasSecureCookies = false
				if isSessionCookie(cookie.Name) {
					hasSessionWithoutSecure = true
				}
			}
			if isSessionCookie(cookie.Name) && !cookie.HttpOnly {
				hasHttpOnlySessions = false
				hasSessionWithoutHttpOnly = true
			}
			if cookie.SameSite == "" {
				hasSameSite = false
			}
		}

		// Apply cookie scoring rules
		if hasSecureCookies && hasHttpOnlySessions && hasSameSite {
			sc.add("cookies-secure-with-httponly-sessions-and-samesite")
		} else if hasSessionWithoutSecure {
			sc.add("cookies-session-without-secure-flag")
		} else if hasSessionWithoutHttpOnly {
			sc.add("cookies-session-without-httponly-flag")
		} else if !hasSecureCookies {
			hstsHeader := getHeaderByName(result.PresentHeaders, "Strict-Transport-Security")
			if hstsHeader != nil {
				sc.add("cookies-without-secure-flag-but-protected-by-hsts")
			} else {
				sc.add("cookies-without-secure-flag")
			}
		}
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
	hstsHeader := getHeaderByName(result.PresentHeaders, "Strict-Transport-Security")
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
	cspScriptSrc    = "script-src"
	cspUnsafeInline = "'unsafe-inline'"
	ruleCSPInvalid  = "csp-header-invalid"
	ruleCSPMissing  = "csp-not-implemented"
)

// cspDangerouslyBroad are the sources Observatory treats as allowing almost anything.
var cspDangerouslyBroad = []string{"ftp:", "http:", "https:", "*", "http://*", "http://*.*", "https://*", "https://*.*"}

// cspPassiveDirectives are the directives that only load passive content.
var cspPassiveDirectives = []string{"img-src", "media-src"}

// cspNonceHashPrefixes start the nonce and hash sources.
var cspNonceHashPrefixes = []string{"'sha256-", "'sha384-", "'sha512-", "'nonce-"}

// parseCSPPolicies parses the (possibly comma-joined) policies of a
// Content-Security-Policy header into directive -> sources. The first
// occurrence of a directive wins. ok is false when the header is invalid.
func parseCSPPolicies(csp string) (directives map[string][]string, ok bool) {
	directives = map[string][]string{}
	for _, c := range csp {
		if c > unicode.MaxASCII || unicode.IsControl(c) {
			return nil, false
		}
	}
	for policy := range strings.SplitSeq(csp, ",") {
		for part := range strings.SplitSeq(policy, ";") {
			fields := strings.Fields(part)
			if len(fields) == 0 {
				continue
			}
			name := strings.ToLower(fields[0])
			for _, c := range name {
				if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
					return nil, false
				}
			}
			if _, seen := directives[name]; !seen {
				directives[name] = fields[1:]
			}
		}
	}
	return directives, true
}

// cspRules returns the Observatory rule IDs earned by a Content-Security-Policy
// header value and a Content-Security-Policy-Report-Only header value.
// Follows mdn-http-observatory v1.7.2 src/analyzer/tests/csp.js; unlike
// Observatory, which keeps only the first matching result, the penalties
// are all returned.
func cspRules(csp, reportOnly string) []string {
	if strings.TrimSpace(csp) == "" {
		if strings.TrimSpace(reportOnly) != "" {
			return []string{"csp-not-implemented-but-reporting-enabled"}
		}
		return []string{ruleCSPMissing}
	}
	directives, ok := parseCSPPolicies(csp)
	if !ok {
		return []string{ruleCSPInvalid}
	}
	if len(directives) == 0 {
		return []string{ruleCSPMissing}
	}

	fallback := func(names ...string) []string {
		for _, n := range names {
			if v, found := directives[n]; found {
				return slices.Clone(v)
			}
		}
		return []string{"*"}
	}
	objectSrc := fallback("object-src", "default-src")
	scriptSrc := fallback(cspScriptSrc, "default-src")
	styleSrc := fallback("style-src", "default-src")

	hasNonceHash := func(sources []string) bool {
		return slices.ContainsFunc(sources, func(s string) bool {
			return slices.ContainsFunc(cspNonceHashPrefixes, func(p string) bool { return strings.HasPrefix(s, p) })
		})
	}
	for _, list := range []*[]string{&scriptSrc, &styleSrc} {
		if hasNonceHash(*list) {
			*list = slices.DeleteFunc(*list, func(s string) bool { return s == cspUnsafeInline })
		}
	}
	if hasNonceHash(scriptSrc) && slices.Contains(scriptSrc, "'strict-dynamic'") {
		scriptSrc = slices.DeleteFunc(scriptSrc, func(s string) bool {
			return s == "'self'" || s == cspUnsafeInline ||
				slices.ContainsFunc(cspDangerouslyBroad, func(b string) bool { return strings.HasPrefix(s, b) })
		})
	} else if slices.Contains(scriptSrc, "'strict-dynamic'") {
		return []string{ruleCSPInvalid}
	}

	containsAny := func(sources, set []string) bool {
		return slices.ContainsFunc(sources, func(s string) bool { return slices.Contains(set, s) })
	}
	unsafeInline := append([]string{cspUnsafeInline, "data:"}, cspDangerouslyBroad...)
	insecure := func(s string) bool { return strings.HasPrefix(s, "http:") || strings.HasPrefix(s, "ftp:") }

	var active, passive []string
	for name, sources := range directives {
		if name != cspScriptSrc && !slices.Contains(cspPassiveDirectives, name) {
			active = append(active, sources...)
		}
	}
	active = append(active, scriptSrc...)
	for _, name := range cspPassiveDirectives {
		passive = append(passive, fallback(name, "default-src")...)
	}
	// fallback() yields "*" for an absent directive; that is not an insecure source.

	var ids []string
	if containsAny(scriptSrc, unsafeInline) || containsAny(objectSrc, cspDangerouslyBroad) {
		ids = append(ids, "csp-implemented-with-unsafe-inline")
	}
	switch {
	case slices.ContainsFunc(active, insecure):
		ids = append(ids, "csp-implemented-with-insecure-scheme")
	case slices.ContainsFunc(passive, insecure):
		ids = append(ids, "csp-implemented-with-insecure-scheme-in-passive-content-only")
	}
	if slices.Contains(scriptSrc, "'unsafe-eval'") || slices.Contains(styleSrc, "'unsafe-eval'") {
		ids = append(ids, "csp-implemented-with-unsafe-eval")
	}
	if len(ids) > 0 {
		return ids
	}
	if containsAny(styleSrc, unsafeInline) {
		return nil // unsafe-inline in style-src only: no penalty, no bonus
	}
	if d := directives["default-src"]; len(d) == 1 && d[0] == "'none'" {
		if fa, found := directives["form-action"]; found && !containsAny(fa, cspDangerouslyBroad) {
			return []string{"csp-implemented-with-no-unsafe-default-src-none"}
		}
	}
	return []string{"csp-implemented-with-no-unsafe"}
}

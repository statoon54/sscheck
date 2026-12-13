package checker

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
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

	// CSP scoring - check if present and for issues
	cspHeader := getHeaderByName(result.PresentHeaders, headerContentSecurityPolicy)
	if cspHeader == nil {
		sc.add("csp-not-implemented")
	} else {
		// CSP is present, check for unsafe directives in issues
		// Mozilla Observatory applies -20 for:
		// 1. unsafe-inline in script-src
		// 2. data: in script-src
		// 3. overly broad sources (https:, http:, *) in script-src or object-src
		// 4. missing script-src or object-src (no default-src fallback)
		hasUnsafeImplementation := false
		hasUnsafeEval := false

		for _, issue := range cspHeader.Issues {
			issueLower := strings.ToLower(issue)

			// Check for unsafe implementation (-20)
			if !hasUnsafeImplementation {
				if (strings.Contains(issueLower, "unsafe-inline") && strings.Contains(issueLower, "script-src")) ||
					(strings.Contains(issueLower, "data:") && strings.Contains(issueLower, "script-src")) ||
					(strings.Contains(issueLower, "overly broad") && (strings.Contains(issueLower, "script-src") || strings.Contains(issueLower, "object-src"))) ||
					strings.Contains(issueLower, "missing script-src") ||
					strings.Contains(issueLower, "missing object-src") {
					sc.add("csp-implemented-with-unsafe-inline")
					hasUnsafeImplementation = true
				}
			}

			// Check for unsafe-eval (-10)
			if !hasUnsafeEval && strings.Contains(issueLower, "unsafe-eval") {
				sc.add("csp-implemented-with-unsafe-eval")
				hasUnsafeEval = true
			}
		}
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

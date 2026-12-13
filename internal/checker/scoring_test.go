package checker

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// TestScoreToGrade tests the score to grade conversion
func TestScoreToGrade(t *testing.T) {
	tests := []struct {
		name  string
		score int
		want  string
	}{
		{"A+ grade max", 145, gradeAPlus},
		{"A+ grade min", 100, gradeAPlus},
		{"A grade", 95, gradeA},
		{"A grade min", 90, gradeA},
		{"A- grade", 85, gradeAMinus},
		{"B+ grade", 80, gradeBPlus},
		{"B grade", 75, gradeB},
		{"B grade min", 70, gradeB},
		{"B- grade", 65, gradeBMinus},
		{"C+ grade", 60, gradeCPlus},
		{"C grade", 55, gradeC},
		{"C grade min", 50, gradeC},
		{"C- grade", 45, gradeCMinus},
		{"D+ grade", 40, gradeDPlus},
		{"D grade", 35, gradeD},
		{"D grade min", 30, gradeD},
		{"D- grade", 25, gradeDMinus},
		{"F grade", 24, gradeF},
		{"F grade zero", 0, gradeF},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scoreToGrade(tt.score)
			if got != tt.want {
				t.Errorf("scoreToGrade(%d) = %s, want %s", tt.score, got, tt.want)
			}
		})
	}
}

// TestApplyScorePenalty tests each rule's effect on the score, keyed by Observatory ID
func TestApplyScorePenalty(t *testing.T) {
	tests := []struct {
		name          string
		initialScore  int
		rule          string
		expectedScore int
	}{
		{"CSP missing", 100, "csp-not-implemented", 75},
		{"CSP unsafe-inline", 100, "csp-implemented-with-unsafe-inline", 80},
		{"CSP unsafe-eval", 100, "csp-implemented-with-unsafe-eval", 90},
		{"Cookies secure all (bonus)", 100, "cookies-secure-with-httponly-sessions-and-samesite", 105},
		{"Cookies session no secure", 100, "cookies-session-without-secure-flag", 60},
		{"Cookies session no httponly", 100, "cookies-session-without-httponly-flag", 70},
		{"Cookies no secure", 100, "cookies-without-secure-flag", 80},
		{"Cookies no secure with HSTS", 100, "cookies-without-secure-flag-but-protected-by-hsts", 95},
		{"CORS wildcard critical", 100, "cross-origin-resource-sharing-implemented-with-universal-access", 50},
		{"Referrer private (bonus)", 100, "referrer-policy-private", 105},
		{"Referrer unsafe", 100, "referrer-policy-unsafe", 95},
		{"HSTS missing", 100, "hsts-not-implemented", 80},
		{"HSTS short", 100, "hsts-implemented-max-age-less-than-six-months", 90},
		{"HSTS preload (bonus)", 100, "hsts-preloaded", 105},
		{"XCTO missing", 100, "x-content-type-options-not-implemented", 95},
		{"XCTO invalid", 100, "x-content-type-options-header-invalid", 95},
		{"XFO present (bonus)", 100, "x-frame-options-sameorigin-or-deny", 105},
		{"XFO missing", 100, "x-frame-options-not-implemented", 80},
		{"XFO invalid", 100, "x-frame-options-header-invalid", 80},
		{"CORP same-origin (bonus)", 100, "corp-implemented-with-same-origin", 110},
		{"CORP invalid", 100, "corp-header-invalid", 95},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := &Result{Score: tt.initialScore}
			s := &scorer{result: res}
			s.add(tt.rule)
			s.finish()
			if res.Score != tt.expectedScore {
				t.Errorf("add(%q) from %d = %d, want %d",
					tt.rule, tt.initialScore, res.Score, tt.expectedScore)
			}
		})
	}
}

// TestApplyObservatoryScoring tests the full Observatory scoring logic with correct expected values
func TestApplyObservatoryScoring(t *testing.T) {
	tests := []struct {
		name          string
		result        *Result
		isHTTPS       bool
		expectedScore int
		expectedGrade string
		explanation   string
	}{
		{
			name: "Perfect security headers",
			result: &Result{
				Score: 100,
				PresentHeaders: []HeaderInfo{
					{Name: headerContentSecurityPolicy, Value: "default-src 'self'"},
					{
						Name:  "Strict-Transport-Security",
						Value: "max-age=31536000; includeSubDomains; preload",
					},
					{Name: "X-Content-Type-Options", Value: "nosniff"},
					{Name: headerXFrameOptions, Value: valueDeny},
					{Name: headerReferrerPolicy, Value: "strict-origin-when-cross-origin"},
					{Name: headerCrossOriginResourcePolicy, Value: "same-origin"},
				},
				Cookies: []CookieInfo{
					{Name: "session", Secure: true, HttpOnly: true, SameSite: "Strict"},
				},
			},
			isHTTPS:       true,
			expectedScore: 135,
			expectedGrade: gradeAPlus,
			explanation:   "100 + 5 (csp no unsafe) + 5 (cookies secure) + 5 (referrer private) + 5 (hsts preload) + 5 (xfo present) + 10 (corp same-origin) = 135",
		},
		{
			name: "No security headers on HTTPS",
			result: &Result{
				Score:          100,
				PresentHeaders: []HeaderInfo{},
			},
			isHTTPS:       true,
			expectedScore: 30,
			expectedGrade: "D",
			explanation:   "100 - 25 (csp missing) - 20 (hsts missing) - 5 (xcto missing) - 20 (xfo missing) = 30",
		},
		{
			name: "No security headers on HTTP",
			result: &Result{
				Score:          100,
				PresentHeaders: []HeaderInfo{},
			},
			isHTTPS:       false,
			expectedScore: 30,
			expectedGrade: "D",
			explanation:   "100 - 25 (csp missing) - 20 (hsts-not-implemented-no-https) - 5 (xcto missing) - 20 (xfo missing) = 30",
		},
		{
			name: "CSP with unsafe-inline",
			result: &Result{
				Score: 100,
				PresentHeaders: []HeaderInfo{
					{
						Name:   headerContentSecurityPolicy,
						Value:  "script-src 'unsafe-inline'",
						Issues: []string{"script-src contains 'unsafe-inline'"},
					},
				},
			},
			isHTTPS:       true,
			expectedScore: 35,
			expectedGrade: gradeD,
			explanation:   "100 - 20 (csp unsafe-inline) - 20 (hsts missing) - 5 (xcto missing) - 20 (xfo missing) = 35",
		},
		{
			name: "CSP with unsafe-eval",
			result: &Result{
				Score: 100,
				PresentHeaders: []HeaderInfo{
					{
						Name:   headerContentSecurityPolicy,
						Value:  "default-src 'self'; script-src 'unsafe-eval'",
						Issues: []string{"script-src contains 'unsafe-eval'"},
					},
				},
			},
			isHTTPS:       true,
			expectedScore: 45,
			expectedGrade: gradeCMinus,
			explanation:   "100 - 10 (csp unsafe-eval) - 20 (hsts missing) - 5 (xcto missing) - 20 (xfo missing) = 45",
		},
		{
			name: "Insecure session cookie",
			result: &Result{
				Score: 100,
				Cookies: []CookieInfo{
					{Name: "sessionid", Secure: false, HttpOnly: true, SameSite: "Lax"},
				},
			},
			isHTTPS:       true,
			expectedScore: 0,
			expectedGrade: gradeF,
			explanation:   "100 - 40 (session no secure) - 25 (csp missing) - 20 (hsts missing) - 5 (xcto missing) - 20 (xfo missing) = -10 → 0 (capped)",
		},
		{
			name: "CORS wildcard with credentials",
			result: &Result{
				Score: 100,
				CORS: &CORSInfo{
					AllowOrigin:      "*",
					AllowCredentials: true,
					Issues: []string{
						"CRITICAL: Allow-Origin '*' with Allow-Credentials is a CSRF vulnerability",
					},
				},
			},
			isHTTPS:       true,
			expectedScore: 0,
			expectedGrade: gradeF,
			explanation:   "100 - 50 (cors critical) - 25 (csp missing) - 20 (hsts missing) - 5 (xcto missing) - 20 (xfo missing) = -20 → 0 (capped)",
		},
		{
			name: "CSP with frame-ancestors",
			result: &Result{
				Score: 100,
				PresentHeaders: []HeaderInfo{
					{
						Name:  headerContentSecurityPolicy,
						Value: "default-src 'self'; frame-ancestors 'none'",
					},
				},
			},
			isHTTPS:       true,
			expectedScore: 75,
			expectedGrade: gradeB,
			explanation:   "100 - 20 (hsts missing) - 5 (xcto missing) = 75. XFO bonus not applied (score < 90)",
		},
		{
			name: "HSTS with preload",
			result: &Result{
				Score: 100,
				PresentHeaders: []HeaderInfo{
					{
						Name:  "Strict-Transport-Security",
						Value: "max-age=31536000; includeSubDomains; preload",
					},
				},
			},
			isHTTPS:       true,
			expectedScore: 50,
			expectedGrade: gradeC,
			explanation:   "100 - 25 (csp missing) - 5 (xcto missing) - 20 (xfo missing) = 50. HSTS preload bonus not applied (score < 90)",
		},
		{
			name: "External scripts without SRI (GET request)",
			result: &Result{
				Score:          100,
				EffectiveURL:   "https://example.com",
				PresentHeaders: []HeaderInfo{},
			},
			isHTTPS:       true,
			expectedScore: 25,
			expectedGrade: gradeDMinus,
			explanation:   "100 - 25 (csp missing) - 20 (hsts missing) - 5 (xcto missing) - 20 (xfo missing) - 5 (sri missing) = 25",
		},
		{
			name: "External scripts with SRI (GET request)",
			result: &Result{
				Score:          100,
				EffectiveURL:   "https://example.com",
				PresentHeaders: []HeaderInfo{},
			},
			isHTTPS:       true,
			expectedScore: 30,
			expectedGrade: gradeD,
			explanation:   "100 - 25 (csp missing) - 20 (hsts missing) - 5 (xcto missing) - 20 (xfo missing) = 30. SRI bonus not applied (score < 90)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Determine htmlContent based on test case
			var htmlContent string
			if strings.Contains(tt.name, "External scripts without SRI") {
				// HTML with external script without integrity
				htmlContent = `<html><head>
					<script src="https://cdn.example.com/script.js"></script>
				</head></html>`
			} else if strings.Contains(tt.name, "External scripts with SRI") {
				// HTML with external script with integrity
				htmlContent = `<html><head>
					<script src="https://cdn.example.com/script.js" integrity="sha384-abc123"></script>
				</head></html>`
			}

			applyObservatoryScoring(tt.result, tt.isHTTPS, htmlContent)
			tt.result.Grade = scoreToGrade(tt.result.Score)

			if tt.result.Score != tt.expectedScore {
				t.Errorf("Score mismatch:\n  got:  %d (grade: %s)\n  want: %d (grade: %s)\n  %s",
					tt.result.Score, tt.result.Grade,
					tt.expectedScore, tt.expectedGrade,
					tt.explanation)
			}

			if tt.result.Grade != tt.expectedGrade {
				t.Errorf("Grade mismatch: got %s, want %s (score: %d)",
					tt.result.Grade, tt.expectedGrade, tt.result.Score)
			}
		})
	}
}

// TestGetHeaderByName tests the header lookup function
func TestGetHeaderByName(t *testing.T) {
	headers := []HeaderInfo{
		{Name: headerContentSecurityPolicy, Value: "default-src 'self'"},
		{Name: "Strict-Transport-Security", Value: "max-age=31536000"},
		{Name: "X-Content-Type-Options", Value: "nosniff"},
	}

	tests := []struct {
		name       string
		headers    []HeaderInfo
		searchName string
		want       *HeaderInfo
	}{
		{
			name:       "Find existing header",
			headers:    headers,
			searchName: headerContentSecurityPolicy,
			want:       &headers[0],
		},
		{
			name:       "Find with different case",
			headers:    headers,
			searchName: "content-security-policy",
			want:       &headers[0],
		},
		{
			name:       "Header not found",
			headers:    headers,
			searchName: "X-Frame-Options",
			want:       nil,
		},
		{
			name:       "Empty headers list",
			headers:    []HeaderInfo{},
			searchName: "Any-Header",
			want:       nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getHeaderByName(tt.headers, tt.searchName)
			if (got == nil) != (tt.want == nil) {
				t.Errorf("getHeaderByName() = %v, want %v", got, tt.want)
			}
			if got != nil && tt.want != nil && got.Name != tt.want.Name {
				t.Errorf("getHeaderByName() name = %s, want %s", got.Name, tt.want.Name)
			}
		})
	}
}

// TestScoringIntegration tests the full scoring integration with HTTP server
func TestScoringIntegration(t *testing.T) {
	// Create a test server with good security headers
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(headerContentSecurityPolicy, "default-src 'self'; script-src 'self'")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set(headerXFrameOptions, valueDeny)
		w.Header().Set(headerReferrerPolicy, "strict-origin-when-cross-origin")
		w.Header().Set(headerCrossOriginResourcePolicy, "same-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	checker := New(&Options{
		Timeout:    10,
		DisableSSL: true,
		Method:     methodGet,
	})

	result := checker.Check(ts.URL)

	if result.Error != "" {
		t.Fatalf("Check failed: %s", result.Error)
	}

	// Should have a high score with good security headers
	if result.Score < 100 {
		t.Errorf("Expected score >= 100 for good security, got %d (grade: %s)",
			result.Score, result.Grade)
	}

	// Should have an A+ or A grade
	if result.Grade != gradeAPlus && result.Grade != "A" {
		t.Errorf("Expected grade A+ or A for good security, got %s", result.Grade)
	}
}

// TestScoringIntegrationPoorSecurity tests scoring with poor security
func TestScoringIntegrationPoorSecurity(t *testing.T) {
	// Create a test server with no security headers
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Deliberately no security headers
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	checker := New(&Options{
		Timeout: 10,
		Method:  methodGet,
	})

	result := checker.Check(ts.URL)

	if result.Error != "" {
		t.Fatalf("Check failed: %s", result.Error)
	}

	// Should have a low score with no security headers
	if result.Score > 50 {
		t.Errorf("Expected score <= 50 for poor security, got %d (grade: %s)",
			result.Score, result.Grade)
	}

	// Should have a low grade
	if result.Grade == gradeAPlus || result.Grade == gradeA ||
		result.Grade == gradeBPlus {
		t.Errorf("Expected low grade for poor security, got %s", result.Grade)
	}
}

// TestAnalyzeScriptTags tests the SRI script tag analysis
func TestAnalyzeScriptTags(t *testing.T) {
	tests := []struct {
		name             string
		htmlContent      string
		baseURL          string
		expectedExternal int
		expectedWithSRI  int
	}{
		{
			name:             "No scripts",
			htmlContent:      "<html><body>Hello</body></html>",
			baseURL:          "https://example.com",
			expectedExternal: 0,
			expectedWithSRI:  0,
		},
		{
			name: "One external script without SRI",
			htmlContent: `<html><head>
				<script src="https://cdn.example.com/script.js"></script>
			</head></html>`,
			baseURL:          "https://example.com",
			expectedExternal: 1,
			expectedWithSRI:  0,
		},
		{
			name: "One external script with SRI",
			htmlContent: `<html><head>
				<script src="https://cdn.example.com/script.js" integrity="sha384-abc123"></script>
			</head></html>`,
			baseURL:          "https://example.com",
			expectedExternal: 1,
			expectedWithSRI:  1,
		},
		{
			name: "Multiple external scripts mixed SRI",
			htmlContent: `<html><head>
				<script src="https://cdn1.example.com/script1.js" integrity="sha384-abc"></script>
				<script src="https://cdn2.example.com/script2.js"></script>
				<script src="https://cdn3.example.com/script3.js" integrity="sha256-xyz"></script>
			</head></html>`,
			baseURL:          "https://example.com",
			expectedExternal: 3,
			expectedWithSRI:  2,
		},
		{
			name: "Relative path scripts (not external)",
			htmlContent: `<html><head>
				<script src="/js/local.js"></script>
				<script src="script.js"></script>
			</head></html>`,
			baseURL:          "https://example.com",
			expectedExternal: 0,
			expectedWithSRI:  0,
		},
		{
			name: "Same domain script (not external)",
			htmlContent: `<html><head>
				<script src="https://example.com/script.js"></script>
			</head></html>`,
			baseURL:          "https://example.com",
			expectedExternal: 0,
			expectedWithSRI:  0,
		},
		{
			name: "Data URI script (not external)",
			htmlContent: `<html><head>
				<script src="data:text/javascript,alert('hi')"></script>
			</head></html>`,
			baseURL:          "https://example.com",
			expectedExternal: 0,
			expectedWithSRI:  0,
		},
		{
			name: "Protocol-relative URL",
			htmlContent: `<html><head>
				<script src="//cdn.example.com/script.js" integrity="sha384-test"></script>
			</head></html>`,
			baseURL:          "https://example.com",
			expectedExternal: 1,
			expectedWithSRI:  1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			external, withSRI := analyzeScriptTags(tt.htmlContent, tt.baseURL)
			if external != tt.expectedExternal {
				t.Errorf(
					"analyzeScriptTags() external = %d, want %d",
					external,
					tt.expectedExternal,
				)
			}
			if withSRI != tt.expectedWithSRI {
				t.Errorf("analyzeScriptTags() withSRI = %d, want %d", withSRI, tt.expectedWithSRI)
			}
		})
	}
}

// TestIsExternalScript tests the external script detection
func TestIsExternalScript(t *testing.T) {
	tests := []struct {
		name     string
		src      string
		baseURL  string
		expected bool
	}{
		{
			name:     "Different domain",
			src:      "https://cdn.example.com/script.js",
			baseURL:  "https://example.com",
			expected: true,
		},
		{
			name:     "Same domain",
			src:      "https://example.com/script.js",
			baseURL:  "https://example.com",
			expected: false,
		},
		{
			name:     "Relative path",
			src:      "/js/script.js",
			baseURL:  "https://example.com",
			expected: false,
		},
		{
			name:     "Relative path without slash",
			src:      "script.js",
			baseURL:  "https://example.com",
			expected: false,
		},
		{
			name:     "Data URI",
			src:      "data:text/javascript,alert('hi')",
			baseURL:  "https://example.com",
			expected: false,
		},
		{
			name:     "Protocol-relative different domain",
			src:      "//cdn.example.com/script.js",
			baseURL:  "https://example.com",
			expected: true,
		},
		{
			name:     "Protocol-relative same domain",
			src:      "//example.com/script.js",
			baseURL:  "https://example.com",
			expected: false,
		},
		{
			name:     "Different subdomain",
			src:      "https://cdn.example.com/script.js",
			baseURL:  "https://www.example.com",
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isExternalScript(tt.src, tt.baseURL)
			if result != tt.expected {
				t.Errorf("isExternalScript(%q, %q) = %v, want %v",
					tt.src, tt.baseURL, result, tt.expected)
			}
		})
	}
}

func TestCOOPRule(t *testing.T) {
	tests := []struct {
		name      string
		value     string
		wantID    string
		wantIssue bool
	}{
		{"same-origin", "same-origin", "coop-implemented-with-same-origin", false},
		{"same-origin-allow-popups", "same-origin-allow-popups", "coop-implemented-with-same-origin-allow-popups", false},
		{"noopener-allow-popups", "noopener-allow-popups", "coop-implemented-with-noopener-allow-popups", false},
		{"unsafe-none", "unsafe-none", "coop-implemented-with-unsafe-none", false},
		{"case and spaces", "  Same-Origin ", "coop-implemented-with-same-origin", false},
		{"bogus", "bogus", "coop-header-invalid", true},
		{"two values", "same-origin, unsafe-none", "coop-header-invalid", true},
		{"absent", "", "coop-not-implemented", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, issues := analyzeCOOP(tt.value)
			if id != tt.wantID {
				t.Errorf("id = %q, want %q", id, tt.wantID)
			}
			if (len(issues) > 0) != tt.wantIssue {
				t.Errorf("issues = %v, want issue: %v", issues, tt.wantIssue)
			}
		})
	}
}

func TestCOEPRule(t *testing.T) {
	tests := []struct {
		name      string
		value     string
		wantID    string
		wantIssue bool
	}{
		{"require-corp", "require-corp", "coep-implemented-with-require-corp", false},
		{"credentialless", "credentialless", "coep-implemented-with-credentialless", false},
		{"unsafe-none", "unsafe-none", "coep-implemented-with-unsafe-none", false},
		{"case and spaces", " Require-CORP ", "coep-implemented-with-require-corp", false},
		{"bogus", "bogus", "coep-header-invalid", true},
		{"two values", "require-corp, credentialless", "coep-header-invalid", true},
		{"absent", "", "coep-not-implemented", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, issues := analyzeCOEP(tt.value)
			if id != tt.wantID {
				t.Errorf("id = %q, want %q", id, tt.wantID)
			}
			if (len(issues) > 0) != tt.wantIssue {
				t.Errorf("issues = %v, want issue: %v", issues, tt.wantIssue)
			}
		})
	}
}

func scoreWithCrossOriginHeaders(t *testing.T, coop, coep string, base int) *Result {
	t.Helper()
	result := &Result{
		Score: base,
		PresentHeaders: []HeaderInfo{
			{Name: headerContentSecurityPolicy, Value: "default-src 'self'"},
			{Name: "Strict-Transport-Security", Value: "max-age=31536000"},
			{Name: "X-Content-Type-Options", Value: "nosniff"},
			{Name: headerXFrameOptions, Value: valueDeny},
		},
	}
	if coop != "" {
		_, issues := analyzeCOOP(coop)
		result.PresentHeaders = append(result.PresentHeaders,
			HeaderInfo{Name: headerCrossOriginOpenerPolicy, Value: coop, Issues: issues})
	}
	if coep != "" {
		_, issues := analyzeCOEP(coep)
		result.PresentHeaders = append(result.PresentHeaders,
			HeaderInfo{Name: headerCrossOriginEmbedderPolicy, Value: coep, Issues: issues})
	}
	applyObservatoryScoring(result, true, "")
	return result
}

func TestCOOPBonusNeedsNinety(t *testing.T) {
	// Base 100, plus the CSP bonus (5), the X-Frame-Options bonus (5), COOP (10) and COEP (10).
	got := scoreWithCrossOriginHeaders(t, "same-origin", "require-corp", 100)
	without := scoreWithCrossOriginHeaders(t, "", "", 100)
	if got.Score-without.Score != 20 {
		t.Errorf("COOP+COEP bonus = %d, want 20", got.Score-without.Score)
	}
	if got.Score != 130 {
		t.Errorf("score = %d, want 130", got.Score)
	}

	// Below 90 the bonuses are not granted: only the missing-header penalties apply.
	low := &Result{Score: 100, PresentHeaders: []HeaderInfo{
		{Name: headerCrossOriginOpenerPolicy, Value: "same-origin"},
		{Name: headerCrossOriginEmbedderPolicy, Value: "require-corp"},
	}}
	applyObservatoryScoring(low, true, "")
	if low.Score >= 90 {
		t.Fatalf("setup: score = %d, want below 90", low.Score)
	}
	withoutBonus := &Result{Score: 100}
	applyObservatoryScoring(withoutBonus, true, "")
	if low.Score != withoutBonus.Score {
		t.Errorf("score = %d, want %d (no bonus below 90)", low.Score, withoutBonus.Score)
	}
}

func TestCOOPInvalidPenalty(t *testing.T) {
	got := scoreWithCrossOriginHeaders(t, "bogus", "bogus", 100)
	without := scoreWithCrossOriginHeaders(t, "", "", 100)
	if without.Score-got.Score != 10 {
		t.Errorf("penalty = %d, want 10", without.Score-got.Score)
	}
}

// TestCSPRules checks the Observatory rule IDs produced for CSP headers
func TestCSPRules(t *testing.T) {
	tests := []struct {
		name       string
		csp        string
		reportOnly string
		want       string
	}{
		{"missing", "", "", "csp-not-implemented"},
		{"report-only", "", "default-src 'self'", "csp-not-implemented-but-reporting-enabled"},
		{"none with form-action", "default-src 'none'; form-action 'self'", "", "csp-implemented-with-no-unsafe-default-src-none"},
		{"none without form-action", "default-src 'none'", "", "csp-implemented-with-no-unsafe-default-src-none"},
		{"self", "default-src 'self'", "", "csp-implemented-with-no-unsafe"},
		{"script unsafe-inline", "default-src 'self'; script-src 'self' 'unsafe-inline'", "", "csp-implemented-with-unsafe-inline"},
		{"script unsafe-inline with nonce", "default-src 'self'; script-src 'nonce-abc' 'unsafe-inline'", "", "csp-implemented-with-no-unsafe"},
		{"style unsafe-inline only", "default-src 'self'; style-src 'self' 'unsafe-inline'", "", "csp-implemented-with-unsafe-inline-in-style-src-only"},
		{"insecure active", "default-src 'self'; script-src http://cdn.example", "", "csp-implemented-with-insecure-scheme"},
		{"insecure passive", "default-src 'self'; img-src http:", "", "csp-implemented-with-insecure-scheme-in-passive-content-only"},
		{"https broad", "default-src 'self'; script-src https:", "", "csp-implemented-with-unsafe-inline"},
		{"unsafe-eval", "default-src 'self'; script-src 'unsafe-eval'", "", "csp-implemented-with-unsafe-eval"},
		{"unsafe-inline wins over unsafe-eval", "default-src 'self'; script-src 'unsafe-inline' 'unsafe-eval'", "", "csp-implemented-with-unsafe-inline"},
		{"unsafe-eval wins over passive insecure", "default-src 'self'; script-src 'unsafe-eval'; img-src http:", "", "csp-implemented-with-unsafe-eval"},
		{"no script-src or object-src", "frame-ancestors 'self'", "", "csp-implemented-with-unsafe-inline"},
		{"duplicate report-uri", "default-src 'self'; report-uri /a; report-uri /b", "", "csp-implemented-but-duplicate-directives"},
		{"duplicate report-to on none", "default-src 'none'; report-to a; report-to b", "", "csp-implemented-but-duplicate-directives"},
		{"duplicate report-uri does not hide a penalty", "default-src 'self'; script-src 'unsafe-inline'; report-uri /a; report-uri /b", "", "csp-implemented-with-unsafe-inline"},
		{"duplicate other directive", "default-src 'self'; default-src 'none'", "", "csp-header-invalid"},
		{"strict-dynamic cleanup reaches default-src", "default-src 'nonce-x' 'strict-dynamic' http://cdn", "", "csp-implemented-with-no-unsafe"},
		{"strict-dynamic with nonce", "default-src 'self'; script-src 'nonce-x' 'strict-dynamic' https:; object-src 'none'", "", "csp-implemented-with-no-unsafe"},
		{"strict-dynamic without nonce", "script-src 'strict-dynamic'; object-src 'none'", "", "csp-header-invalid"},
		{"no directives, report-only", "; ; ; ;", "default-src 'self'", "csp-not-implemented-but-reporting-enabled"},
		{"no directives", "; ; ; ;", "", "csp-not-implemented"},
		{"too short", ";", "", "csp-header-invalid"},
		// Observatory intersects policies (script-src only in the second would become 'none'); sscheck takes the first occurrence of each directive.
		{"multiple policies", "default-src 'self', script-src 'unsafe-inline'; object-src 'none'", "", "csp-implemented-with-unsafe-inline"},
		{"bad directive name", "default_src 'self'", "", "csp-header-invalid"},
		{"non-ASCII value", "default-src 'self' é", "", "csp-header-invalid"},
		{"control character", "default-src 'self'\x01", "", "csp-header-invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cspRule(tt.csp, tt.reportOnly, true); got != tt.want {
				t.Errorf("cspRule(%q, %q) = %q, want %q", tt.csp, tt.reportOnly, got, tt.want)
			}
		})
	}
}

// TestCSPRuleHTTP checks that insecure schemes are only flagged on HTTPS sites
func TestCSPRuleHTTP(t *testing.T) {
	if got := cspRule("default-src 'self'; script-src http://x", "", false); got != "csp-implemented-with-no-unsafe" {
		t.Errorf("active http: on HTTP site = %q", got)
	}
	if got := cspRule("default-src 'self'; img-src http:", "", false); got != "csp-implemented-with-no-unsafe" {
		t.Errorf("passive http: on HTTP site = %q", got)
	}
}

// TestCSPScoring checks CSP bonuses, report-only and the HTTPS-only insecure scheme rule end to end
func TestCSPScoring(t *testing.T) {
	score := func(csp string, https bool, h http.Header) int {
		r := &Result{Score: 100, AllHeaders: h}
		if csp != "" {
			r.PresentHeaders = []HeaderInfo{{Name: headerContentSecurityPolicy, Value: csp}}
		}
		applyObservatoryScoring(r, https, "")
		return r.Score
	}
	if got := score("default-src 'none'; form-action 'self'; frame-ancestors 'none'", false, nil); got != 75 {
		t.Errorf("default-src none: score %d, want 75 (100 - 20 hsts without https - 5 xcto; below 90, so no bonus)", got)
	}
	// Without XFO and XCTO both sites lose 25 and 20 for HSTS (missing, or no HTTPS), the HTTPS one 20 more for the insecure scheme.
	if got := score("default-src 'self'; script-src http://x", false, nil); got != 55 {
		t.Errorf("insecure scheme on HTTP site: score %d, want 55 (no insecure scheme penalty)", got)
	}
	if got := score("default-src 'self'; script-src http://x", true, nil); got != 35 {
		t.Errorf("insecure scheme on HTTPS site: score %d, want 35", got)
	}
	reporting := http.Header{"Content-Security-Policy-Report-Only": {"default-src 'self'"}}
	r := &Result{Score: 100, AllHeaders: reporting}
	applyObservatoryScoring(r, false, "")
	found := false
	for _, sr := range r.ScoreRules {
		found = found || sr.ID == "csp-not-implemented-but-reporting-enabled"
	}
	if !found {
		t.Errorf("report-only header: rule not applied: %+v", r.ScoreRules)
	}
}

// TestCookieRule checks the single cookie result, picked as Observatory's
// cookies test does: the worst result found wins.
func TestCookieRule(t *testing.T) {
	secure := func(name string) CookieInfo {
		return CookieInfo{Name: name, Secure: true, HttpOnly: true, SameSite: "Lax"}
	}
	tests := []struct {
		name    string
		cookies []CookieInfo
		hsts    bool
		want    string
	}{
		{"no cookies", nil, false, ""},
		{"heroku affinity cookie ignored", []CookieInfo{{Name: "heroku-session-affinity"}}, false, ""},
		{"all good", []CookieInfo{secure("a")}, false, "cookies-secure-with-httponly-sessions-and-samesite"},
		{"one without SameSite", []CookieInfo{secure("a"), {Name: "b", Secure: true, HttpOnly: true}}, false, "cookies-secure-with-httponly-sessions"},
		{"plain cookie without Secure", []CookieInfo{{Name: "a", SameSite: "Lax"}}, false, "cookies-without-secure-flag"},
		{"plain cookie without Secure, HSTS", []CookieInfo{{Name: "a", SameSite: "Lax"}}, true, "cookies-without-secure-flag-but-protected-by-hsts"},
		{"session without Secure", []CookieInfo{{Name: "sessionid", HttpOnly: true, SameSite: "Lax"}}, false, "cookies-session-without-secure-flag"},
		{"session without Secure, HSTS", []CookieInfo{{Name: "sessionid", HttpOnly: true, SameSite: "Lax"}}, true, "cookies-session-without-secure-flag-but-protected-by-hsts"},
		{"session without HttpOnly", []CookieInfo{{Name: "PHPSESSID", Secure: true, SameSite: "Lax"}}, false, "cookies-session-without-httponly-flag"},
		{"login cookie is a session", []CookieInfo{{Name: "Login", Secure: true, SameSite: "Lax"}}, false, "cookies-session-without-httponly-flag"},
		{"token is not a session upstream", []CookieInfo{{Name: "token", Secure: true, SameSite: "Lax"}}, false, "cookies-secure-with-httponly-sessions-and-samesite"},
		{"anti-CSRF without SameSite", []CookieInfo{{Name: "XSRF-CSRF", Secure: true, HttpOnly: true}}, false, "cookies-anticsrf-without-samesite-flag"},
		{"invalid SameSite", []CookieInfo{{Name: "a", Secure: true, HttpOnly: true, SameSiteInvalid: true}}, false, "cookies-samesite-flag-invalid"},
		{"SameSite=None without Secure", []CookieInfo{{Name: "a", SameSite: "None"}}, false, "cookies-samesite-flag-invalid"},
		// The worst result wins by Observatory's ranking, not by score.
		{"invalid SameSite beats plain no Secure", []CookieInfo{{Name: "a", SameSiteInvalid: true, SameSite: "Lax"}}, false, "cookies-samesite-flag-invalid"},
		{"anti-CSRF beats invalid SameSite", []CookieInfo{{Name: "csrf", Secure: true, HttpOnly: true}, {Name: "b", Secure: true, SameSiteInvalid: true}}, false, "cookies-anticsrf-without-samesite-flag"},
		{"HttpOnly beats anti-CSRF", []CookieInfo{{Name: "csrf", Secure: true}, {Name: "sess", Secure: true, SameSite: "Lax"}}, false, "cookies-session-without-httponly-flag"},
		{"session without Secure beats HttpOnly", []CookieInfo{{Name: "sess", HttpOnly: true, SameSite: "Lax"}, {Name: "login", Secure: true, SameSite: "Lax"}}, false, "cookies-session-without-secure-flag"},
		{"session no Secure with HSTS loses to invalid SameSite", []CookieInfo{{Name: "sess", HttpOnly: true, SameSite: "Lax"}, {Name: "b", Secure: true, SameSiteInvalid: true}}, true, "cookies-samesite-flag-invalid"},
		{"plain no Secure loses to session no Secure with HSTS", []CookieInfo{{Name: "a", SameSite: "Lax"}, {Name: "sess", HttpOnly: true, SameSite: "Lax"}}, true, "cookies-session-without-secure-flag-but-protected-by-hsts"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cookieRule(tt.cookies, tt.hsts); got != tt.want {
				t.Errorf("cookieRule() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestHSTSPasses(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		present bool
		https   bool
		want    bool
	}{
		{"no header", "", false, true, false},
		{"valid", "max-age=31536000", true, true, true},
		{"short max-age", "max-age=10", true, true, false},
		{"header received over HTTP does not count", "max-age=31536000", true, false, false},
		{"header set twice fails", "max-age=31536000, max-age=31536000", true, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hstsPasses(tt.value, tt.present, tt.https); got != tt.want {
				t.Errorf("hstsPasses = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestSmallRules: the rule each Referrer-Policy, HSTS, CORP and X-Frame-Options
// value gets, following the upstream tests of v1.7.2.
func TestSmallRules(t *testing.T) {
	score := func(headers []HeaderInfo, https bool) map[string]int {
		r := &Result{Score: 100, PresentHeaders: headers}
		applyObservatoryScoring(r, https, "")
		got := map[string]int{}
		for _, sr := range r.ScoreRules {
			got[sr.ID] = sr.Modifier
		}
		return got
	}
	h := func(name, value string) []HeaderInfo { return []HeaderInfo{{Name: name, Value: value}} }

	tests := []struct {
		name    string
		headers []HeaderInfo
		https   bool
		want    map[string]int // rule ID -> modifier, must be scored
		absent  []string       // rule IDs that must not be scored
	}{
		{"referrer known policy before unknown token", h("Referrer-Policy", "no-referrer, bogus"), true, nil, []string{"referrer-policy-header-invalid"}},
		{"referrer only unknown tokens", h("Referrer-Policy", "bogus"), true, map[string]int{"referrer-policy-header-invalid": -5}, nil},
		{"referrer unsafe last", h("Referrer-Policy", "strict-origin, unsafe-url"), true, map[string]int{"referrer-policy-unsafe": -5}, nil},
		{"hsts without max-age", h("Strict-Transport-Security", "includeSubDomains"), true, map[string]int{"hsts-header-invalid": -20}, nil},
		{"hsts empty max-age counts as long enough", h("Strict-Transport-Security", "max-age=; includeSubDomains"), true, nil,
			[]string{"hsts-header-invalid", "hsts-implemented-max-age-less-than-six-months", "hsts-not-implemented"}},
		{"hsts set twice", h("Strict-Transport-Security", "max-age=31536000, max-age=31536000"), true, map[string]int{"hsts-header-invalid": -20}, nil},
		{"hsts short", h("Strict-Transport-Security", "max-age=3600"), true, map[string]int{"hsts-implemented-max-age-less-than-six-months": -10}, nil},
		{"hsts on http", h("Strict-Transport-Security", "max-age=31536000"), false, map[string]int{"hsts-not-implemented-no-https": -20}, nil},
		{"hsts absent on http", nil, false, map[string]int{"hsts-not-implemented-no-https": -20}, []string{"hsts-not-implemented"}},
		{"corp duplicated", h("Cross-Origin-Resource-Policy", "same-origin, same-site"), true, map[string]int{"corp-header-invalid": -5}, nil},
		{"corp unknown", h("Cross-Origin-Resource-Policy", "bogus"), true, map[string]int{"corp-header-invalid": -5}, nil},
		{"corp same-site", h("Cross-Origin-Resource-Policy", "same-site"), true, map[string]int{"corp-implemented-with-same-site": 10}, nil},
		{"corp cross-origin", h("Cross-Origin-Resource-Policy", "cross-origin"), true, nil, []string{"corp-header-invalid"}},
		{"xfo allow-from", h("X-Frame-Options", "ALLOW-FROM https://a.example"), true, nil,
			[]string{"x-frame-options-header-invalid", "x-frame-options-not-implemented"}},
		{"hsts leading space before value", h("Strict-Transport-Security", "max-age= 3600"), true, map[string]int{"hsts-implemented-max-age-less-than-six-months": -10}, nil},
		{"xfo bogus", h("X-Frame-Options", "bogus"), true, map[string]int{"x-frame-options-header-invalid": -20}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := score(tt.headers, tt.https)
			for id, mod := range tt.want {
				if m, ok := got[id]; !ok || m != mod {
					t.Errorf("want %s (%d) in %v", id, mod, got)
				}
			}
			for _, id := range tt.absent {
				if _, ok := got[id]; ok {
					t.Errorf("%s must not be scored: %v", id, got)
				}
			}
		})
	}
}

// TestDuplicatedHeaders: repeated headers are read as one comma-joined value,
// from real response headers.
func TestDuplicatedHeaders(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for _, kv := range [][2]string{
			{"Strict-Transport-Security", "max-age=31536000"},
			{"Cross-Origin-Resource-Policy", "same-origin"},
			{"Referrer-Policy", "unsafe-url"},
			{"X-Frame-Options", "DENY"},
		} {
			w.Header().Add(kv[0], kv[1])
			w.Header().Add(kv[0], kv[1])
		}
		w.Header().Add("Referrer-Policy", "no-referrer")
	}))
	defer srv.Close()
	c := New(&Options{Timeout: 5, Method: "GET", DisableSSL: true})
	res := c.Check(srv.URL)
	got := map[string]bool{}
	for _, sr := range res.ScoreRules {
		got[sr.ID] = true
	}
	for _, id := range []string{"hsts-header-invalid", "corp-header-invalid", "x-frame-options-header-invalid"} {
		if !got[id] {
			t.Errorf("%s not scored: %+v", id, res.ScoreRules)
		}
	}
	if got["referrer-policy-unsafe"] {
		t.Errorf("last known referrer token is private: %+v", res.ScoreRules)
	}
}

func TestXFODuplicatedAllHeaders(t *testing.T) {
	r := &Result{Score: 100, AllHeaders: http.Header{"X-Frame-Options": {"DENY", "DENY"}}}
	applyObservatoryScoring(r, true, "")
	for _, sr := range r.ScoreRules {
		if sr.ID == "x-frame-options-header-invalid" {
			return
		}
	}
	t.Errorf("duplicated X-Frame-Options not invalid: %+v", r.ScoreRules)
}

func TestRuleFunctions(t *testing.T) {
	if got := referrerRule("no-referrer, bogus"); got != "referrer-policy-private" {
		t.Errorf("referrerRule = %s", got)
	}
	if got := xfoRule("ALLOW-FROM https://a.example", false); got != "x-frame-options-allow-from-origin" {
		t.Errorf("xfoRule allow-from = %s", got)
	}
	if got := xfoRule("bogus", true); got != "x-frame-options-implemented-via-csp" {
		t.Errorf("xfoRule via csp = %s", got)
	}
	if got := hstsRule("max-age=; preload", true, true); got != "hsts-implemented-max-age-at-least-six-months" {
		t.Errorf("hstsRule NaN = %s", got)
	}
	if got := corpRule("cross-origin"); got != "corp-implemented-with-cross-origin" {
		t.Errorf("corpRule = %s", got)
	}
}

// TestSameSiteInvalidFromRawHeader: Go's http.Cookie hides invalid SameSite
// values, so the raw Set-Cookie lines are read.
func TestSameSiteInvalidFromRawHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "a=1; SameSite=Strictt")
		w.Header().Add("Set-Cookie", "b=1; SameSite=")
		w.Header().Add("Set-Cookie", "c=1; samesite=lax")
	}))
	defer srv.Close()

	// ShowCookies off: scored all the same, but not displayed.
	for _, show := range []bool{false, true} {
		c := New(&Options{Timeout: 5, Method: "GET", ShowCookies: show})
		res := c.Check(srv.URL)
		if show {
			got := map[string]bool{}
			for _, ck := range res.Cookies {
				got[ck.Name] = ck.SameSiteInvalid
			}
			want := map[string]bool{"a": true, "b": true, "c": false}
			for k, v := range want {
				if got[k] != v {
					t.Errorf("SameSiteInvalid[%s] = %v, want %v", k, got[k], v)
				}
			}
			for _, ck := range res.Cookies {
				if has := slices.Contains(ck.Issues, "invalid SameSite value"); has != want[ck.Name] {
					t.Errorf("cookie %s issue present = %v, want %v (issues %v)", ck.Name, has, want[ck.Name], ck.Issues)
				}
			}
		} else if res.Cookies != nil {
			t.Errorf("cookies shown without ShowCookies: %v", res.Cookies)
		}
		found := false
		for _, r := range res.ScoreRules {
			if r.ID == "cookies-samesite-flag-invalid" {
				found = true
			}
		}
		if !found {
			t.Errorf("show=%v: cookies-samesite-flag-invalid not scored: %+v", show, res.ScoreRules)
		}
	}
}

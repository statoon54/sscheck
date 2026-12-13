package checker

import (
	"slices"
	"testing"
)

func TestSRIRule(t *testing.T) {
	const (
		selfJS  = `<script src="/app.js"></script>`
		selfSRI = `<script src="/app.js" integrity="sha384-abc"></script>`
		cdnJS   = `<script src="https://cdn.other.net/x.js"></script>`
		cdnSRI  = `<script src="https://cdn.other.net/x.js" integrity="sha384-abc"></script>`
		httpJS  = `<script src="http://cdn.other.net/x.js"></script>`
		httpSRI = `<script src="http://cdn.other.net/x.js" integrity="sha384-abc"></script>`
	)
	tests := []struct {
		name string
		html string
		page string
		want string
	}{
		{"empty body (not HTML or HEAD)", "", "https://example.com/", ""},
		{"no scripts", "<p>hi</p>", "https://example.com/", "sri-not-implemented-but-no-scripts-loaded"},
		{"inline script only is not 'no scripts'", "<script>1</script>", "https://example.com/", "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"},
		{"same-origin integrity does not hide an earlier worse result", httpJS + selfSRI, "https://example.com/", "sri-not-implemented-and-external-scripts-not-loaded-securely"},
		{"script inside noscript counts", `<noscript>` + httpJS + `</noscript>`, "https://example.com/", "sri-not-implemented-and-external-scripts-not-loaded-securely"},
		{"same origin only", selfJS, "https://example.com/", "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"},
		{"same origin only on http", selfJS, "http://example.com/", "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"},
		{"external https with integrity", cdnSRI, "https://example.com/", "sri-implemented-and-external-scripts-loaded-securely"},
		{"same origin and external, all with integrity", selfSRI + cdnSRI, "https://example.com/", "sri-implemented-and-all-scripts-loaded-securely"},
		{"external first, then same origin, all with integrity", cdnSRI + selfSRI, "https://example.com/", "sri-implemented-and-all-scripts-loaded-securely"},
		{"same origin with integrity only", selfSRI, "https://example.com/", "sri-implemented-and-all-scripts-loaded-securely"},
		{"same origin with integrity on http", selfSRI, "http://example.com/", "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"},
		{"external https without integrity", cdnJS, "https://example.com/", "sri-not-implemented-but-external-scripts-loaded-securely"},
		{"external http with integrity", httpSRI, "https://example.com/", "sri-implemented-but-external-scripts-not-loaded-securely"},
		{"external http without integrity", httpJS, "https://example.com/", "sri-not-implemented-and-external-scripts-not-loaded-securely"},
		{"worst result wins", cdnSRI + cdnJS + httpJS, "https://example.com/", "sri-not-implemented-and-external-scripts-not-loaded-securely"},
		{"order of results: no integrity beats http with integrity", httpSRI + cdnJS, "https://example.com/", "sri-not-implemented-but-external-scripts-loaded-securely"},
		{"empty integrity is not SRI", `<script src="https://cdn.other.net/x.js" integrity=""></script>`, "https://example.com/", "sri-not-implemented-but-external-scripts-loaded-securely"},
		{"commented script ignored", "<!-- " + httpJS + " -->" + selfJS, "https://example.com/", "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"},
		{"only a commented script", "<!-- " + cdnJS + " -->", "https://example.com/", "sri-not-implemented-but-no-scripts-loaded"},
		{"script text inside a script is not a tag", `<script>var s = '` + httpJS + `';</script>`, "https://example.com/", "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"},
		{"upper case tag and attributes", `<SCRIPT SRC="https://cdn.other.net/x.js" INTEGRITY="sha384-abc"></SCRIPT>`, "https://example.com/", "sri-implemented-and-external-scripts-loaded-securely"},
		{"unquoted attributes", `<script src=https://cdn.other.net/x.js integrity=sha384-abc></script>`, "https://example.com/", "sri-implemented-and-external-scripts-loaded-securely"},
		{"same registrable domain is not external", `<script src="https://cdn.example.com/x.js"></script>`, "https://www.example.com/", "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"},
		{"same registrable domain over http is not external", `<script src="http://cdn.example.com/x.js"></script>`, "https://www.example.com/", "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"},
		{"multi-label public suffix", `<script src="https://b.co.uk/x.js"></script>`, "https://a.co.uk/", "sri-not-implemented-but-external-scripts-loaded-securely"},
		{"private suffix is not a registry (ICANN list only)", `<script src="https://b.github.io/x.js"></script>`, "https://a.github.io/", "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"},
		{"IP addresses have no registrable domain", `<script src="https://10.0.0.2/x.js"></script>`, "https://10.0.0.1/", "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"},
		{"protocol-relative is external and not secure (upstream)", `<script src="//cdn.other.net/x.js" integrity="sha384-abc"></script>`, "https://example.com/", "sri-implemented-but-external-scripts-not-loaded-securely"},
		{"protocol-relative without integrity", `<script src="//cdn.other.net/x.js"></script>`, "https://example.com/", "sri-not-implemented-and-external-scripts-not-loaded-securely"},
		{"script without src is ignored when others exist", "<script>1</script>" + cdnSRI, "https://example.com/", "sri-implemented-and-external-scripts-loaded-securely"},
		{"empty src is ignored", `<script src=""></script>`, "https://example.com/", "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"},
		{"first of duplicated attributes wins", `<script src="https://cdn.other.net/x.js" integrity="" integrity="sha384-abc"></script>`, "https://example.com/", "sri-not-implemented-but-external-scripts-loaded-securely"},
		{"entities in src are decoded", `<script src="https://cdn.other.net/x.js?a=1&amp;b=2" integrity="sha384-abc"></script>`, "https://example.com/", "sri-implemented-and-external-scripts-loaded-securely"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sriRule(parseHTML(tt.html), tt.page); got != tt.want {
				t.Errorf("sriRule(%q, %q) = %q, want %q", tt.html, tt.page, got, tt.want)
			}
		})
	}
}

func TestParseHTMLMeta(t *testing.T) {
	tests := []struct {
		name         string
		html         string
		wantCSP      []string
		wantReferrer string
	}{
		{"none", "<p>hi</p>", nil, ""},
		{"csp", `<meta http-equiv="Content-Security-Policy" content="default-src 'self'">`, []string{"default-src 'self'"}, ""},
		{"csp name is trimmed and case-insensitive", `<META HTTP-EQUIV=" content-security-policy " CONTENT="default-src 'none'">`, []string{"default-src 'none'"}, ""},
		{"several csp metas", `<meta http-equiv="Content-Security-Policy" content="default-src 'self'"><meta http-equiv="Content-Security-Policy" content="img-src 'self'">`,
			[]string{"default-src 'self'", "img-src 'self'"}, ""},
		{"empty content ignored", `<meta http-equiv="Content-Security-Policy" content="">`, nil, ""},
		{"other http-equiv ignored", `<meta http-equiv="refresh" content="5">`, nil, ""},
		{"referrer", `<meta name="referrer" content="no-referrer">`, nil, "no-referrer"},
		{"last referrer wins", `<meta name="referrer" content="origin"><meta name="Referrer" content="same-origin">`, nil, "same-origin"},
		{"empty referrer does not replace", `<meta name="referrer" content="origin"><meta name="referrer" content="">`, nil, "origin"},
		{"name=referrer with http-equiv and content is not read", `<meta name="referrer" http-equiv="x" content="origin">`, nil, ""},
		{"meta inside noscript", `<noscript><meta name="referrer" content="origin"></noscript>`, nil, "origin"},
		{"commented meta", `<!-- <meta name="referrer" content="origin"> -->`, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := parseHTML(tt.html)
			if !slices.Equal(p.cspMetas, tt.wantCSP) || p.referrerMeta != tt.wantReferrer {
				t.Errorf("parseHTML(%q) = csp %q referrer %q, want %q %q", tt.html, p.cspMetas, p.referrerMeta, tt.wantCSP, tt.wantReferrer)
			}
		})
	}
}

func TestCSPRuleMeta(t *testing.T) {
	tests := []struct {
		name   string
		header string
		metas  []string
		want   string
	}{
		{"meta only", "", []string{"default-src 'self'"}, "csp-implemented-with-no-unsafe"},
		{"meta none", "", []string{"default-src 'none'"}, "csp-implemented-with-no-unsafe-default-src-none"},
		{"meta with unsafe-inline", "", []string{"default-src 'self'; script-src 'unsafe-inline'"}, "csp-implemented-with-unsafe-inline"},
		{"meta frame-ancestors only is not a policy", "", []string{"frame-ancestors 'none'"}, "csp-not-implemented"},
		{"meta sandbox and report-uri only", "", []string{"sandbox; report-uri /r"}, "csp-not-implemented"},
		{"invalid meta", "", []string{";"}, "csp-header-invalid"},
		{"header and meta", "default-src 'self'", []string{"img-src 'self'"}, "csp-implemented-with-no-unsafe"},
		{"header with unsafe-inline, meta clean", "default-src 'self'; script-src 'unsafe-inline'", []string{"default-src 'none'"}, "csp-implemented-with-unsafe-inline"},
		{"header invalid wins", "default-src 'self'; default-src 'none'", []string{"img-src 'self'"}, "csp-header-invalid"},
		{"meta frame-ancestors does not hide the rest", "", []string{"default-src 'self'; frame-ancestors 'none'"}, "csp-implemented-with-no-unsafe"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cspRule(tt.header, "", tt.metas, true); got != tt.want {
				t.Errorf("cspRule(%q, %q) = %q, want %q", tt.header, tt.metas, got, tt.want)
			}
		})
	}
	if got := cspRule("", "default-src 'self'", []string{"frame-ancestors 'none'"}, true); got != "csp-not-implemented-but-reporting-enabled" {
		t.Errorf("report-only with a meta that is not a policy = %q", got)
	}
}

func TestReferrerRuleMeta(t *testing.T) {
	tests := []struct {
		name, header, meta, want string
	}{
		{"none", "", "", ""},
		{"meta only", "", "no-referrer", "referrer-policy-private"},
		{"meta unsafe", "", "unsafe-url", "referrer-policy-unsafe"},
		{"meta invalid", "", "bogus", "referrer-policy-header-invalid"},
		{"meta wins over header", "no-referrer", "unsafe-url", "referrer-policy-unsafe"},
		{"meta wins over unsafe header", "unsafe-url", "same-origin", "referrer-policy-private"},
		{"invalid meta falls back to the header", "no-referrer", "bogus", "referrer-policy-private"},
		{"header only", "origin", "", "referrer-policy-unsafe"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := referrerRule(tt.header, tt.meta); got != tt.want {
				t.Errorf("referrerRule(%q, %q) = %q, want %q", tt.header, tt.meta, got, tt.want)
			}
		})
	}
}

// TestScoringWithHTMLMeta checks that meta policies and scripts reach the score.
func TestScoringWithHTMLMeta(t *testing.T) {
	r := &Result{Score: 100, EffectiveURL: "https://example.com/"}
	applyObservatoryScoring(r, true, `<meta http-equiv="Content-Security-Policy" content="default-src 'none'"><meta name="referrer" content="no-referrer"><script src="https://cdn.other.net/x.js"></script>`, true)
	var got []string
	for _, sr := range r.ScoreRules {
		got = append(got, sr.ID)
	}
	for _, want := range []string{"referrer-policy-private", "sri-not-implemented-but-external-scripts-loaded-securely"} {
		if !slices.Contains(got, want) {
			t.Errorf("rules %v lack %s", got, want)
		}
	}
	if slices.Contains(got, "csp-not-implemented") {
		t.Errorf("rules %v still say csp-not-implemented", got)
	}
}

func TestFrameAncestorsViaMeta(t *testing.T) {
	tests := []struct {
		name       string
		header     string
		reportOnly string
		metas      []string
		want       bool
	}{
		{"header", "default-src 'self'; frame-ancestors 'none'", "", nil, true},
		{"meta with other directives", "", "", []string{"default-src 'self'; frame-ancestors 'none'"}, true},
		{"meta with header", "default-src 'self'", "", []string{"frame-ancestors 'self'"}, true},
		{"meta frame-ancestors alone leaves the CSP not implemented", "", "", []string{"frame-ancestors 'none'"}, false},
		{"none", "default-src 'self'", "", []string{"img-src 'self'"}, false},
		{"report-only only", "", "frame-ancestors 'none'", nil, false},
		{"invalid meta", "", "", []string{"frame-ancestors 'none'; frame-ancestors 'self'"}, false},
		{"invalid header", "frame-ancestors 'none'; frame-ancestors 'self'", "", nil, false},
		{"too short meta", "", "", []string{";"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cspFrameAncestors(tt.header, tt.reportOnly, tt.metas, true); got != tt.want {
				t.Errorf("cspFrameAncestors(%q, %q, %q) = %v, want %v", tt.header, tt.reportOnly, tt.metas, got, tt.want)
			}
		})
	}
}

func TestScoringMetaFrameAncestorsAndContentType(t *testing.T) {
	const page = `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; frame-ancestors 'none'"><meta name="referrer" content="no-referrer">`
	ids := func(readMetas bool) []string {
		r := &Result{Score: 100, EffectiveURL: "https://example.com/"}
		applyObservatoryScoring(r, true, page, readMetas)
		var out []string
		for _, sr := range r.ScoreRules {
			out = append(out, sr.ID)
		}
		return out
	}
	if got := ids(true); !slices.Contains(got, "x-frame-options-implemented-via-csp") || !slices.Contains(got, "referrer-policy-private") {
		t.Errorf("rules %v: want XFO via the meta CSP and the meta referrer", got)
	}
	if got := ids(false); slices.Contains(got, "referrer-policy-private") || slices.Contains(got, "x-frame-options-implemented-via-csp") {
		t.Errorf("metas read from a body not declared HTML: %v", got)
	}
}

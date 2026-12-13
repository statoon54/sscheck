package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/nsgotest"

	"github.com/statoon54/sscheck/internal/checker"
)

// longCSP is a Content-Security-Policy as long as GitHub's, with long
// unbreakable tokens.
func longCSP() string {
	var b strings.Builder
	b.WriteString("default-src 'none'; ")
	for i := range 12 {
		fmt.Fprintf(&b, "connect-src https://api%d.example.com/%s wss://%s.example.com; ", i,
			strings.Repeat("segment-", 6), strings.Repeat("abcdefghij", 5))
	}
	return b.String()
}

// githubLike is a site with GitHub's findings: a long CSP, six present
// headers (one with issues), eight missing, five rules (one not applied),
// information and cache headers.
func githubLike() *checker.Result {
	hdr := func(name, value string, issues ...string) checker.HeaderInfo {
		return checker.HeaderInfo{Name: name, Value: value, Issues: issues}
	}
	return &checker.Result{Target: "github.com", EffectiveURL: "https://github.com/", StatusCode: 200, Score: 85, Grade: "A",
		PresentHeaders: []checker.HeaderInfo{
			hdr("Content-Security-Policy", longCSP()),
			hdr("Strict-Transport-Security", "max-age=31536000", "no includeSubDomains"),
			hdr("X-Content-Type-Options", "nosniff"),
			hdr("X-Frame-Options", "deny"),
			hdr("Referrer-Policy", "origin-when-cross-origin, strict-origin-when-cross-origin"),
			hdr("Cross-Origin-Opener-Policy", "same-origin"),
		},
		MissingHeaders: []checker.HeaderInfo{hdr("Permissions-Policy", ""), hdr("Cross-Origin-Embedder-Policy", ""),
			hdr("Cross-Origin-Resource-Policy", ""), hdr("X-XSS-Protection", ""), hdr("Expect-CT", ""),
			hdr("Report-To", ""), hdr("NEL", ""), hdr("Origin-Agent-Cluster", "")},
		InfoHeaders:  []checker.HeaderInfo{hdr("Server", "github.com")},
		CacheHeaders: []checker.HeaderInfo{hdr("Cache-Control", "max-age=0, private, must-revalidate")},
		ScoreRules: []checker.ScoreRule{
			{Description: "HSTS with preload", Modifier: 5, Applied: true},
			{Description: "CSP uses unsafe-inline", Modifier: -20, Applied: true},
			{Description: "COOP same-origin", Modifier: 5, Applied: true},
			{Description: "Permissions-Policy present", Modifier: 5, Applied: false},
			{Description: "Referrer-Policy strict", Modifier: 5, Applied: true},
		},
	}
}

// githubApp scans githubLike and selects it.
func githubApp(t *testing.T) *nsgotest.App {
	t.Helper()
	app := startScanApp(t, tempConfig(t), reporting([]*checker.Result{githubLike()}))
	runScan(app, "github.com")
	app.WaitFor("id:row-0", 5*time.Second)
	app.Press("id:row-0")
	app.Settle()
	return app
}

func TestDetailLongValueOpensAWindow(t *testing.T) {
	app := githubApp(t)
	value := app.Find("id:detail-value-0")
	if value.MaxLines != 3 {
		t.Fatalf("long value MaxLines = %d, want 3", value.MaxLines)
	}
	// No tooltip: hovering the value shows it no second time.
	app.Hover("id:detail-value-0")
	app.Settle()
	if n := len(app.QueryMounted("text:" + longCSP())); n != 1 {
		t.Errorf("hovering the value mounted it %d times, want 1 (no tooltip)", n)
	}
	if len(app.QueryMounted("id:detail-dialog-0")) != 0 {
		t.Fatalf("window open before the button is pressed")
	}
	app.Press("id:detail-view-0")
	app.Settle()
	dialog := app.FindMounted("id:detail-dialog-0")
	if !strings.Contains(textsOf(dialog), "Content-Security-Policy") {
		t.Errorf("window title = %q, want the header name", textsOf(dialog))
	}
	// A CSP is shown one directive per row, its name apart from its sources.
	if got := app.FindMounted("id:detail-dialog-0-key-0").Text; got != "default-src" {
		t.Errorf("first directive = %q, want default-src", got)
	}
	if got := app.FindMounted("id:detail-dialog-0-rest-0").Text; got != "'none'" {
		t.Errorf("first sources = %q, want 'none'", got)
	}
	if n := len(app.QueryMounted("id:detail-dialog-0-key-12")); n != 1 {
		t.Errorf("13 directives expected, the 13th mounted %d times", n)
	}
	app.Press("id:detail-dialog-0-copy")
	app.Settle()
	if app.Clipboard != longCSP() {
		t.Errorf("clipboard = %q, want the whole value", app.Clipboard)
	}
	app.Press("id:detail-dialog-0-close")
	app.Settle()
	if len(app.QueryMounted("id:detail-dialog-0")) != 0 {
		t.Errorf("window still open after Close")
	}
	// A short value has no button.
	if len(app.QueryMounted("id:detail-view-2")) != 0 {
		t.Errorf("short value has a button")
	}
}

func TestValueParts(t *testing.T) {
	tests := []struct {
		name, value string
		want        []valuePart
	}{
		{"Content-Security-Policy", "default-src 'self';  script-src 'self' https://a.example ;; upgrade-insecure-requests",
			[]valuePart{{"default-src", "'self'"}, {"script-src", "'self' https://a.example"}, {"upgrade-insecure-requests", ""}}},
		{"content-security-policy-report-only", "img-src *", []valuePart{{"img-src", "*"}}},
		{"Permissions-Policy", "camera=(), geolocation=(self \"https://a.example\")",
			[]valuePart{{"camera", "()"}, {"geolocation", "(self \"https://a.example\")"}}},
		{"Strict-Transport-Security", "max-age=31536000; includeSubDomains", nil},
	}
	for _, tt := range tests {
		got := valueParts(tt.name, tt.value)
		if fmt.Sprint(got) != fmt.Sprint(tt.want) {
			t.Errorf("valueParts(%q, %q) = %v, want %v", tt.name, tt.value, got, tt.want)
		}
	}
}

func TestDetailNameAndValueAreSeparate(t *testing.T) {
	app := githubApp(t)
	name := app.FindMounted("id:detail-header-2")
	if name.Text != "X-Content-Type-Options" {
		t.Errorf("name = %q, want the header name alone", name.Text)
	}
	if v := app.FindMounted("id:detail-value-2"); v.Text != "nosniff" {
		t.Errorf("value = %q, want nosniff alone", v.Text)
	}
}

func TestDetailSectionTitlesCarryCounts(t *testing.T) {
	app := githubApp(t)
	for id, want := range map[string]string{
		"present": "6", "missing": "8", "rules": "5", "info": "1", "cache": "1",
	} {
		if got := app.FindMounted("id:detail-section-" + id + "-count").Text; got != want {
			t.Errorf("section %s count = %q, want %q", id, got, want)
		}
	}
}

func TestDetailScrollsAndFits(t *testing.T) {
	app := githubApp(t)
	panel := app.Find("id:detail")
	scroll := app.Find("id:detail-scroll")
	content := scroll.Children[0]
	if content.WindowFrame().Size.Height <= scroll.WindowFrame().Size.Height {
		t.Errorf("content %v high, not taller than its scroll view %v", content.WindowFrame().Size.Height, scroll.WindowFrame().Size.Height)
	}
	if b := scroll.WindowFrame(); b.Origin.Y+b.Size.Height > panel.WindowFrame().Origin.Y+panel.WindowFrame().Size.Height+0.5 {
		t.Errorf("the scroll view runs past the panel's bottom")
	}
	if w := panel.WindowFrame().Size.Width; w < 340 || w > 520 {
		t.Errorf("panel is %v wide, want 340 to 520", w)
	}
	var walk func(v *nsgotest.View)
	walk = func(v *nsgotest.View) {
		if r := right(v); r > right(panel)+0.5 {
			t.Errorf("%q ends at %v, past the panel's edge %v", v.Text, r, right(panel))
		}
		for _, c := range v.Children {
			walk(c)
		}
	}
	walk(panel)
}

func TestDetailShowsCertificateWarning(t *testing.T) {
	r := githubLike()
	app := startScanApp(t, tempConfig(t), reporting([]*checker.Result{r}))
	runScan(app, "github.com")
	app.WaitFor("id:row-0", 5*time.Second)
	app.Press("id:row-0")
	app.Settle()
	if app.Exists("id:detail-cert-warning") {
		t.Fatal("warning shown for a trusted certificate")
	}

	r2 := githubLike()
	r2.CertificateError = "tls: failed to verify certificate: x509: certificate has expired"
	app = startScanApp(t, tempConfig(t), reporting([]*checker.Result{r2}))
	runScan(app, "github.com")
	app.WaitFor("id:row-0", 5*time.Second)
	app.Press("id:row-0")
	app.Settle()
	got := textsOf(app.Find("id:detail-cert-warning"))
	if !strings.Contains(got, "Certificate not trusted") || !strings.Contains(got, "x509: certificate has expired") {
		t.Errorf("warning = %q", got)
	}
}

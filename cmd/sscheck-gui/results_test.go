package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"

	"github.com/statoon54/sscheck/internal/checker"
)

// mockupResults are the six servers of the mockup: five reached, one not.
func mockupResults() []*checker.Result {
	hdr := func(name, value string, issues ...string) checker.HeaderInfo {
		return checker.HeaderInfo{Name: name, Value: value, Issues: issues}
	}
	return []*checker.Result{
		{Target: "mozilla.org", EffectiveURL: "https://www.mozilla.org/", StatusCode: 200, Score: 85, Grade: "A",
			PresentHeaders: []checker.HeaderInfo{hdr("X-Frame-Options", "DENY")}},
		{Target: "github.com", EffectiveURL: "https://github.com/", StatusCode: 200, Score: 100, Grade: "A+",
			PresentHeaders: []checker.HeaderInfo{
				hdr("Strict-Transport-Security", "max-age=31536000", "no includeSubDomains"),
				hdr("X-Content-Type-Options", "nosniff"),
			},
			MissingHeaders: []checker.HeaderInfo{hdr("Permissions-Policy", "")},
			ScoreRules: []checker.ScoreRule{
				{Description: "HSTS with preload", Modifier: 5, Applied: true},
				{Description: "CSP uses unsafe-inline", Modifier: -10, Applied: true},
			}},
		{Target: "example.org", EffectiveURL: "https://example.org/", StatusCode: 200, Score: 60, Grade: "B"},
		{Target: "old.example", EffectiveURL: "http://old.example/", StatusCode: 200, Score: 45, Grade: "D"},
		{Target: "legacy.net", EffectiveURL: "http://legacy.net/", StatusCode: 200, Score: 25, Grade: "F"},
		{Target: "down.example", Error: "dial tcp: no such host"},
	}
}

// reporting scans by answering results, reporting each as done.
func reporting(results []*checker.Result) ScanFunc {
	return func(_ context.Context, _ []string, _ checker.Options, progress func(int, int, *checker.Result)) []*checker.Result {
		for i, r := range results {
			progress(i+1, len(results), r)
		}
		return results
	}
}

// startScanApp runs the app with scan, in English, and imports servers.
func startScanApp(t *testing.T, path string, scan ScanFunc) *nsgotest.App {
	t.Helper()
	deps := Deps{ConfigPath: path, Scan: scan, Now: time.Now}
	app := nsgotest.Start(t, NewRoot(deps), nsgotest.Size(1100, 720),
		nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: "en-US"}))
	return app
}

func runScan(app *nsgotest.App, servers string) {
	paste(app, servers)
	app.Press("id:scan")
}

const sixServers = "mozilla.org\ngithub.com\nexample.org\nold.example\nlegacy.net\ndown.example"

// textsOf is every text under v, joined by newlines.
func textsOf(v *nsgotest.View) string {
	var parts []string
	var walk func(*nsgotest.View)
	walk = func(n *nsgotest.View) {
		if n.Text != "" {
			parts = append(parts, n.Text)
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(v)
	return strings.Join(parts, "\n")
}

func TestScanFillsTable(t *testing.T) {
	app := startScanApp(t, tempConfig(t), reporting(mockupResults()))
	runScan(app, sixServers)
	app.WaitUntil(5*time.Second, func() bool {
		return app.Exists("id:progress") && strings.Contains(app.Find("id:progress").Text, "Done — 6 / 6")
	})
	if got := app.Find("id:progress-counts").Text; got != "✓ 5 succeeded · ✗ 1 error" {
		t.Errorf("counts = %q", got)
	}
	for i := range 6 {
		app.Find("id:row-" + string(rune('0'+i)))
	}
	if app.Exists("id:row-6") {
		t.Error("more than six rows")
	}
	if got := app.Find("id:results-average").Text; got != "Average (5 sites) 63" {
		t.Errorf("footer = %q", got)
	}
	// The failed site's row says why, in the column of the missing headers.
	if tbl := textsOf(app.Find("id:results-table")); !strings.Contains(tbl, "dial tcp: no such host") {
		t.Errorf("the error is not in the table:\n%s", tbl)
	}
	if app.Exists("id:results-empty") {
		t.Error("empty state shown with results")
	}
	app.Find("id:results-table")
}

func TestRowSelectionShowsDetail(t *testing.T) {
	app := startScanApp(t, tempConfig(t), reporting(mockupResults()))
	runScan(app, sixServers)
	app.WaitFor("id:row-1", 5*time.Second)
	app.Settle()
	app.Press("id:row-1")
	d := textsOf(app.Find("id:detail"))
	for _, want := range []string{"github.com", "A+", "Strict-Transport-Security", "no includeSubDomains",
		"Permissions-Policy", "HSTS with preload", "+5", "CSP uses unsafe-inline", "−10"} {
		if !strings.Contains(d, want) {
			t.Errorf("detail lacks %q:\n%s", want, d)
		}
	}
	// An unreachable site shows its error.
	app.Press("id:row-5")
	if d := textsOf(app.Find("id:detail")); !strings.Contains(d, "no such host") {
		t.Errorf("detail of the failed site lacks the error:\n%s", d)
	}
}

// TestSingleScanAtATime starts a scan that waits and asks for another.
func TestSingleScanAtATime(t *testing.T) {
	gate := make(chan struct{})
	var mu sync.Mutex
	calls := 0
	scan := func(_ context.Context, _ []string, _ checker.Options, _ func(int, int, *checker.Result)) []*checker.Result {
		mu.Lock()
		calls++
		mu.Unlock()
		<-gate
		return mockupResults()
	}
	var s *State
	var scope *core.Scope
	deps := Deps{ConfigPath: tempConfig(t), Scan: scan, Now: time.Now}
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		s, scope = NewState(cx, deps), cx
		return core.Dynamic(func(cx *core.Scope) core.Node {
			if s.Page.Get() == pageResults {
				return ResultsScreen{S: s}
			}
			return ImportScreen{S: s}
		})
	}, nsgotest.Size(1100, 720),
		nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: "en-US"}))
	app.Post(func() { s.AddTargets([]string{"a.com", "b.com"}) })
	app.Settle()
	app.Press("id:scan")
	app.WaitFor("id:rescan", 5*time.Second)
	if !app.Find("id:rescan").Props.Disabled {
		t.Error("rescan enabled during the scan")
	}
	app.Post(func() { s.StartScan(scope); s.StartScan(scope) })
	app.Settle()
	app.Post(func() { s.Page.Set(pageImport) })
	app.Settle()
	if !app.Find("id:scan").Props.Disabled {
		t.Error("scan enabled during the scan")
	}
	close(gate)
	app.WaitUntil(5*time.Second, func() bool {
		var done bool
		app.Post(func() { done = !s.Running.GetUntracked() })
		app.Settle()
		return done
	})
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Errorf("scan called %d times, want 1", calls)
	}
}

// TestScanSurvivesNavigation leaves the Results screen during a scan and
// comes back to the progress, then to the results.
func TestScanSurvivesNavigation(t *testing.T) {
	gate := make(chan struct{})
	all := mockupResults()
	scan := func(_ context.Context, _ []string, _ checker.Options, progress func(int, int, *checker.Result)) []*checker.Result {
		for i := range 3 {
			progress(i+1, len(all), all[i])
		}
		<-gate
		for i := 3; i < len(all); i++ {
			progress(i+1, len(all), all[i])
		}
		return all
	}
	app := startScanApp(t, tempConfig(t), scan)
	runScan(app, sixServers)
	app.WaitUntil(5*time.Second, func() bool {
		return app.Exists("id:progress") && strings.Contains(app.Find("id:progress").Text, "Scanning — 3 / 6")
	})
	app.Press("id:nav-config")
	app.Press("id:nav-results")
	if got := app.Find("id:progress").Text; !strings.Contains(got, "Scanning — 3 / 6") {
		t.Errorf("progress after navigating = %q", got)
	}
	close(gate)
	app.WaitUntil(5*time.Second, func() bool {
		return app.Exists("id:progress") && strings.Contains(app.Find("id:progress").Text, "Done — 6 / 6")
	})
	app.Press("id:nav-config")
	app.Press("id:nav-results")
	app.Find("id:row-5")
	if got := app.Find("id:results-average").Text; got != "Average (5 sites) 63" {
		t.Errorf("footer = %q", got)
	}
}

func TestEmptyState(t *testing.T) {
	app := start(t, tempConfig(t))
	app.Press("id:nav-results")
	app.Find("id:results-empty")
	if app.Exists("id:results-table") {
		t.Error("table shown without a scan")
	}
	if !app.Find("id:export-xlsx").Props.Disabled {
		t.Error("export enabled before Task 10")
	}
}

// TestScanUsesSavedConfig edits the form without saving: the scan gets the
// saved options.
func TestScanUsesSavedConfig(t *testing.T) {
	path := tempConfig(t)
	writeConfig(t, path, "workers: 42\nmethod: GET\n")
	var mu sync.Mutex
	var got checker.Options
	scan := func(_ context.Context, _ []string, o checker.Options, _ func(int, int, *checker.Result)) []*checker.Result {
		mu.Lock()
		got = o
		mu.Unlock()
		return nil
	}
	app := startScanApp(t, path, scan)
	app.WaitFor("text:42 workers", 5*time.Second)
	app.Press("id:nav-config")
	app.WaitUntil(5*time.Second, func() bool { return numberText(app, "cfg-workers") == "42" })
	setNumber(app, "cfg-workers", "7")
	app.Find("id:cfg-dirty")
	app.Press("id:nav-import")
	runScan(app, "a.com")
	app.WaitUntil(5*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return got.Workers != 0
	})
	mu.Lock()
	defer mu.Unlock()
	if got.Workers != 42 || got.Method != "GET" {
		t.Errorf("scan got workers=%d method=%s, want the saved 42/GET", got.Workers, got.Method)
	}
}

func TestRealScanAgainstLocalServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	app := startScanApp(t, tempConfig(t), realScan)
	runScan(app, srv.URL)
	app.WaitFor("id:row-0", 10*time.Second)
	app.WaitUntil(10*time.Second, func() bool {
		return strings.Contains(app.Find("id:progress").Text, "Done — 1 / 1")
	})
	if !strings.Contains(textsOf(app.Find("id:results-table")), "200") {
		t.Errorf("no 200 status in the table:\n%s", textsOf(app.Find("id:results-table")))
	}
	app.Press("id:row-0")
	if d := textsOf(app.Find("id:detail")); !strings.Contains(d, "Strict-Transport-Security") {
		t.Errorf("HSTS not among the present headers:\n%s", d)
	}
}

// TestProgressBarFillsWhenDone checks the bar's value, a percentage: full
// once the scan is done.
func TestProgressBarFillsWhenDone(t *testing.T) {
	app := startScanApp(t, tempConfig(t), reporting(mockupResults()))
	runScan(app, sixServers)
	app.WaitUntil(5*time.Second, func() bool {
		return app.Exists("id:progress") && strings.Contains(app.Find("id:progress").Text, "Done — 6 / 6")
	})
	if got := app.Find("id:progress-bar").Props.Value.Now; got != 100 {
		t.Errorf("progress bar = %v, want 100 when done", got)
	}
}

// right is the right edge of v in the window.
func right(v *nsgotest.View) float32 {
	b := v.WindowFrame()
	return float32(b.Origin.X + b.Size.Width)
}

// TestResultsTableFits checks that every column shows in the table, that
// titles and cells align alike, and that the failed site's error is cut to
// its cell, whole in its tooltip.
func TestResultsTableFits(t *testing.T) {
	app := startScanApp(t, tempConfig(t), reporting(mockupResults()))
	runScan(app, sixServers)
	app.WaitFor("id:row-5", 5*time.Second)
	app.Settle()
	table := app.Find("id:results-table")
	edge := right(table)

	missing := app.Find("id:results-table >> text:Missing")
	if r := right(missing); r > edge {
		t.Errorf("the Missing title ends at %v, past the table's edge %v", r, edge)
	}
	score := app.Find("id:results-table >> text:Score")
	// Row 0, mozilla.org: score 85, no header missing.
	if d := right(app.Find("id:cell-0-score")) - right(score); d < -1 || d > 1 {
		t.Errorf("score cell and title end %v apart, want aligned", d)
	}
	if d := right(app.Find("id:cell-0-missing")) - right(missing); d < -1 || d > 1 {
		t.Errorf("missing cell and title end %v apart, want aligned", d)
	}

	// Row 5, down.example: the error in its own Missing cell.
	errCell := app.Find("id:cell-5-missing")
	if errCell.Text != "dial tcp: no such host" {
		t.Errorf("row 5's Missing cell = %q, want the error", errCell.Text)
	}
	if r := right(errCell); r > edge {
		t.Errorf("the error ends at %v, past the table's edge %v", r, edge)
	}
	if errCell.MaxLines != 1 {
		t.Errorf("error cell MaxLines = %d, want 1 (cut with an ellipsis)", errCell.MaxLines)
	}
	cell := errCell.Parent
	for cell != nil && cell.Props.Role != core.RoleCell {
		cell = cell.Parent
	}
	if cell == nil {
		t.Fatal("the error is not in a cell")
	}
	if l, r := errCell.WindowFrame().Origin.X, cell.WindowFrame().Origin.X; l < r {
		t.Errorf("the error starts at %v, before its cell at %v", l, r)
	}
	if cell.Props.Description != "dial tcp: no such host" {
		t.Errorf("error cell tooltip = %q, want the whole error", cell.Props.Description)
	}
}

// TestSiteColumnTakesTheRoom checks that the Site column, not the others,
// grows with the table, so long addresses show whole in a wide window, and
// that the other columns fit their titles beside the sort button.
func TestSiteColumnTakesTheRoom(t *testing.T) {
	const fixed = 350
	for _, width := range []core.Points{300, 1400} {
		site := siteColumnWidth(width, fixed)
		if site < minSiteWidth {
			t.Errorf("width %v: Site = %v, below its minimum %v", width, site, minSiteWidth)
		}
		if width >= minSiteWidth+fixed && site+fixed != width {
			t.Errorf("width %v: columns total %v, want the table's width", width, site+fixed)
		}
	}
	if got, want := fittedWidth(50.4, 64), core.Points(51+sortButtonWidth+2*cellPadding+2); got != want {
		t.Errorf("fittedWidth(50.4) = %v, want %v", got, want)
	}
	if got := fittedWidth(10, 64); got != 64 {
		t.Errorf("fittedWidth of a short title = %v, want the minimum 64", got)
	}
}

// TestColumnTitlesFit checks, in English and French, that every column's
// title shows whole beside its sort button.
func TestColumnTitlesFit(t *testing.T) {
	for _, locale := range []string{"en-US", "fr-FR"} {
		t.Run(locale, func(t *testing.T) {
			deps := Deps{ConfigPath: tempConfig(t), Scan: reporting(mockupResults()), Now: time.Now}
			env := core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: locale}
			app := nsgotest.Start(t, NewRoot(deps), nsgotest.Size(1100, 720), nsgotest.Environment(env))
			// The text a title would need, measured where nothing cuts it.
			var measure func(string) float32
			nsgotest.Start(t, func(cx *core.Scope) core.Node {
				measure = func(s string) float32 { return cx.MeasureText(s, core.Font{Size: tableFontSize}).Width }
				return core.View{}
			}, nsgotest.Environment(env))
			runScan(app, sixServers)
			app.WaitFor("id:row-5", 5*time.Second)
			app.Settle()
			for _, key := range resultKeys {
				button := app.Find("id:sort:" + key)
				title := button.Parent.Children[0]
				if w := float32(title.WindowFrame().Size.Width); w+0.5 < measure(title.Text) {
					t.Errorf("%s: title %q is %v wide, needs %v", key, title.Text, w, measure(title.Text))
				}
				if r, l := right(title), float32(button.WindowFrame().Origin.X); r > l+0.5 {
					t.Errorf("%s: title ends at %v, under its sort button at %v", key, r, l)
				}
			}
		})
	}
}

// TestSiteCellTooltipIsTheAddress checks that a Site cell's tooltip is the
// address the detail panel's link opens: the address the scan ended on, or
// the target as scanned when there is none.
func TestSiteCellTooltipIsTheAddress(t *testing.T) {
	results := mockupResults()
	results[2].EffectiveURL = "" // example.org: the scan did not end anywhere
	app := startScanApp(t, tempConfig(t), reporting(results))
	runScan(app, sixServers)
	app.WaitFor("id:row-5", 5*time.Second)
	app.Settle()
	for row, want := range map[int]string{
		0: "https://www.mozilla.org/",
		2: "https://example.org",
		5: "https://down.example",
	} {
		cell := app.Find("id:row-" + strconv.Itoa(row)).Parent
		for cell != nil && cell.Props.Role != core.RoleCell {
			cell = cell.Parent
		}
		if cell == nil {
			t.Fatalf("row %d: the site is not in a cell", row)
		}
		if got := cell.Props.Description; got != want {
			t.Errorf("row %d: Site cell tooltip = %q, want %q", row, got, want)
		}
	}
}

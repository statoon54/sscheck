package main

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/xuri/excelize/v2"

	"github.com/statoon54/sscheck/internal/checker"
	"github.com/statoon54/sscheck/internal/config"
	"github.com/statoon54/sscheck/internal/export"
)

// scanned runs the app over the six servers of the mockup and waits for
// the scan to end.
func scanned(t *testing.T) *nsgotest.App {
	t.Helper()
	deps := Deps{ConfigPath: tempConfig(t), Scan: reporting(mockupResults()), Now: func() time.Time { return exportTime }}
	app := nsgotest.Start(t, NewRoot(deps), nsgotest.Size(1100, 720),
		nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: "en-US"}))
	runScan(app, sixServers)
	app.WaitUntil(5*time.Second, func() bool {
		return app.Exists("id:progress") && strings.Contains(app.Find("id:progress").Text, "Done")
	})
	return app
}

// exportTime is the clock of the export tests.
var exportTime = time.Date(2026, 12, 11, 9, 30, 0, 0, time.UTC)

func lines(v *nsgotest.View) []string { return strings.Split(textsOf(v), "\n") }

func hasLine(v *nsgotest.View, want string) bool {
	return slices.Contains(lines(v), want)
}

func TestSummaryKPIs(t *testing.T) {
	app := scanned(t)
	app.Press("id:nav-summary")
	if !hasLine(app.Find("id:kpi-total"), "6") || !hasLine(app.Find("id:kpi-total"), "5 succeeded · 1 error") {
		t.Errorf("total:\n%s", textsOf(app.Find("id:kpi-total")))
	}
	avg := app.Find("id:kpi-average")
	if !hasLine(avg, "63") || !hasLine(avg, "C+") || !hasLine(avg, "average of 5 reached sites") {
		t.Errorf("average:\n%s", textsOf(avg))
	}
	// The best site's grade is a badge, as everywhere else.
	best := app.Find("id:kpi-best")
	if !hasLine(best, "github.com") || !hasLine(best, "A+") || !hasLine(best, "100 pts") {
		t.Errorf("best:\n%s", textsOf(best))
	}
	if !hasLine(app.Find("id:kpi-priority"), "2") {
		t.Errorf("priority:\n%s", textsOf(app.Find("id:kpi-priority")))
	}
	if app.Exists("id:summary-empty") {
		t.Error("empty state shown with results")
	}
	grades := textsOf(app.Find("id:grades-chart"))
	for _, want := range []string{"A", "B", "C", "D", "F"} {
		if !strings.Contains(grades, want) {
			t.Errorf("grades chart lacks %s:\n%s", want, grades)
		}
	}
	if m := textsOf(app.Find("id:missing-chart")); !strings.Contains(m, "Permissions-Policy") || !strings.Contains(m, "1 / 5") {
		t.Errorf("missing chart:\n%s", m)
	}
}

func TestSummaryEmpty(t *testing.T) {
	app := startScanApp(t, tempConfig(t), reporting(nil))
	app.Press("id:nav-summary")
	app.Find("id:summary-empty")
	if app.Exists("id:kpi-total") {
		t.Error("KPIs shown without a scan")
	}
}

func TestSummaryAttention(t *testing.T) {
	app := scanned(t)
	app.Press("id:nav-summary")
	list := textsOf(app.Find("id:attention"))
	a, b, c := strings.Index(list, "legacy.net"), strings.Index(list, "old.example"), strings.Index(list, "down.example")
	if a < 0 || a > b || b > c {
		t.Fatalf("attention order wrong:\n%s", list)
	}
	// An unreachable site shows the cause, not Go's whole error chain.
	if !strings.Contains(list, "Unreachable: no such host") {
		t.Errorf("error not shown:\n%s", list)
	}
	if strings.Contains(list, "github.com") {
		t.Errorf("a good site is flagged:\n%s", list)
	}
	app.Press("id:attention-1")
	app.Find("id:results-table")
	if d := textsOf(app.Find("id:detail")); !strings.Contains(d, "old.example") {
		t.Errorf("detail of the pressed site not shown:\n%s", d)
	}
}

func TestExportDisabledWithoutResults(t *testing.T) {
	app := startScanApp(t, tempConfig(t), reporting(nil))
	app.Press("id:nav-summary")
	if !app.Find("id:export-xlsx").Props.Disabled {
		t.Error("summary export enabled without results")
	}
	app.Press("id:nav-results")
	if !app.Find("id:export-xlsx").Props.Disabled {
		t.Error("results export enabled without results")
	}
}

func TestExportEnabledAfterScan(t *testing.T) {
	app := scanned(t)
	if app.Find("id:export-xlsx").Props.Disabled {
		t.Error("results export disabled after the scan")
	}
	app.Press("id:nav-summary")
	if app.Find("id:export-xlsx").Props.Disabled {
		t.Error("summary export disabled after the scan")
	}
}

func TestExportWritesWorkbook(t *testing.T) {
	app := scanned(t)
	dest := filepath.Join(t.TempDir(), "out.xlsx")
	var name string
	app.SaveFile = func(r nsgotest.FileSave) string { name = r.Name; return dest }
	app.Press("id:nav-summary")
	app.Press("id:export-xlsx")
	app.WaitFor("id:toasts >> text:Exported to "+dest, 5*time.Second)
	if want := export.FileName(exportTime); name != want {
		t.Errorf("suggested name %q, want %q", name, want)
	}
	f, err := excelize.OpenFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test
	if got := len(f.GetSheetList()); got != 4 {
		t.Errorf("%d sheets, want 4", got)
	}
	if app.Exists("id:export-error") {
		t.Error("error shown after a success")
	}
}

func TestExportErrorShown(t *testing.T) {
	app := scanned(t)
	dest := filepath.Join(t.TempDir(), "missing-dir", "out.xlsx")
	app.SaveFile = func(nsgotest.FileSave) string { return dest }
	app.Press("id:export-xlsx")
	app.WaitFor("id:export-error", 5*time.Second)
	if !strings.Contains(textsOf(app.Find("id:export-error")), "Export failed") {
		t.Errorf("error banner: %q", textsOf(app.Find("id:export-error")))
	}
	if app.Exists("text:Exported to " + dest) {
		t.Error("success message after a failure")
	}
}

func TestExportCancelledIsSilent(t *testing.T) {
	app := scanned(t)
	app.SaveFile = func(nsgotest.FileSave) string { return "" }
	app.Press("id:export-xlsx")
	app.Settle()
	if app.Exists("id:export-error") {
		t.Error("error after cancelling")
	}
}

func TestWriteExportFailure(t *testing.T) {
	err := writeExport(filepath.Join(t.TempDir(), "no", "x.xlsx"), mockupResults(), config.Default(), time.Now())
	if err == nil {
		t.Fatal("no error writing into a missing directory")
	}
}

// summaryValues reads the Summary sheet of the workbook at path as label →
// value.
func summaryValues(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := excelize.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test
	rows, err := f.GetRows(export.SheetSummary)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range rows {
		if len(r) >= 2 {
			out[r[0]] = r[1]
		}
	}
	return out
}

// TestExportUsesScanConfig saves other options after the scan: the
// workbook still reports those the scan used.
func TestExportUsesScanConfig(t *testing.T) {
	path := tempConfig(t)
	writeConfig(t, path, "workers: 42\nmethod: GET\n")
	load, read := trackedLoad()
	deps := Deps{ConfigPath: path, Scan: reporting(mockupResults()), Now: func() time.Time { return exportTime }, Load: load}
	app := startWith(t, deps)
	app.WaitUntil(5*time.Second, read.Load)
	app.Settle()
	runScan(app, sixServers)
	app.WaitUntil(5*time.Second, func() bool { return strings.Contains(app.Find("id:progress").Text, "Done") })
	app.Press("id:nav-config")
	setNumber(app, "cfg-workers", "7")
	app.Press("id:cfg-method")
	app.Press("role:option POST")
	app.Press("id:cfg-save")
	app.WaitFor("text:Configuration saved", 5*time.Second)

	dest := filepath.Join(t.TempDir(), "out.xlsx")
	app.SaveFile = func(nsgotest.FileSave) string { return dest }
	app.Press("id:nav-summary")
	app.Press("id:export-xlsx")
	app.WaitFor("id:toasts >> text:Exported to "+dest, 5*time.Second)
	v := summaryValues(t, dest)
	if v["Workers"] != "42" || v["Méthode"] != "GET" {
		t.Errorf("workbook reports workers %q, method %q; want the scan's 42/GET", v["Workers"], v["Méthode"])
	}
}

// TestExportDisabledWhileExporting presses Export and looks at the button
// while the save dialog is open.
func TestExportDisabledWhileExporting(t *testing.T) {
	app := scanned(t)
	var disabled bool
	app.SaveFile = func(nsgotest.FileSave) string {
		disabled = app.Find("id:export-xlsx").Props.Disabled
		return ""
	}
	app.Press("id:export-xlsx")
	app.WaitUntil(5*time.Second, func() bool { return len(app.Saves) == 1 })
	if !disabled {
		t.Error("export enabled while an export is under way")
	}
	app.Settle()
	if app.Find("id:export-xlsx").Props.Disabled {
		t.Error("export still disabled after the export ended")
	}
}

// TestRescanClearsExportError fails an export, then scans again: the old
// error goes.
func TestRescanClearsExportError(t *testing.T) {
	app := scanned(t)
	app.SaveFile = func(nsgotest.FileSave) string { return filepath.Join(t.TempDir(), "missing-dir", "out.xlsx") }
	app.Press("id:export-xlsx")
	app.WaitFor("id:export-error", 5*time.Second)
	app.Press("id:rescan")
	app.Settle()
	if app.Exists("id:export-error") {
		t.Error("the last export's error stays after a new scan")
	}
}

func TestSummaryPodium(t *testing.T) {
	app := scanned(t)
	app.Press("id:nav-summary")
	for i, want := range []struct{ rank, site, grade, points string }{
		{"1", "github.com", "A+", "100 pts"},
		{"2", "mozilla.org", "A", "85 pts"},
		{"3", "example.org", "B", "60 pts"},
	} {
		step := app.Find("id:podium-" + strconv.Itoa(i))
		for _, line := range []string{want.rank, want.site, want.grade, want.points} {
			if !hasLine(step, line) {
				t.Errorf("podium %d lacks %q:\n%s", i, line, textsOf(step))
			}
		}
	}
	if app.Exists("id:podium-3") {
		t.Error("more than three sites on the podium")
	}
	// Each step carries its medal, named for assistive technology.
	if l := app.Find("id:podium-medal-0").Props.Label; l != "Gold medal" {
		t.Errorf("first medal label = %q", l)
	}
	app.Press("id:podium-1")
	if d := textsOf(app.Find("id:detail")); !strings.Contains(d, "mozilla.org") {
		t.Errorf("detail of the pressed site not shown:\n%s", d)
	}
}

// TestSummaryAttentionHasNoTooltip checks that a flagged site's problems
// fit on their line, with how many headers it lacks, and no bubble.
func TestSummaryAttentionHasNoTooltip(t *testing.T) {
	missing := func(names ...string) []checker.HeaderInfo {
		var out []checker.HeaderInfo
		for _, n := range names {
			out = append(out, checker.HeaderInfo{Name: n})
		}
		return out
	}
	results := []*checker.Result{{Target: "bad.example", Score: 0, Grade: "F",
		MissingHeaders: missing("Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy")}}
	app := startScanApp(t, tempConfig(t), reporting(results))
	runScan(app, "bad.example")
	app.WaitFor("id:row-0", 5*time.Second)
	app.Press("id:nav-summary")
	p := textsOf(app.Find("id:attention-problems-0"))
	if p != "5 missing: Content-Security-Policy, Strict-Transport-Security, X-Frame-Options …" {
		t.Errorf("problems = %q", p)
	}
	app.Hover("id:attention-problems-0")
	app.Settle()
	if n := len(app.QueryMounted("text:Missing: Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, Referrer-Policy, Permissions-Policy")); n != 0 {
		t.Error("hovering the problems shows the whole list in a tooltip")
	}
}

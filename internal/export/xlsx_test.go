package export

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/xuri/excelize/v2"

	"github.com/statoon54/sscheck/internal/checker"
	"github.com/statoon54/sscheck/internal/config"
)

var at = time.Date(2026, 12, 11, 20, 56, 0, 0, time.UTC)

func sample() []*checker.Result {
	return []*checker.Result{
		{
			Target: "https://a.test", EffectiveURL: "https://a.test/", StatusCode: 200,
			Score: 85, Grade: "B", SafeCount: 2, UnsafeCount: 1,
			PresentHeaders: []checker.HeaderInfo{
				{Name: "X-Frame-Options", Value: "DENY", Status: "ok"},
				{Name: "Referrer-Policy", Value: "no-referrer", Status: "ok"},
			},
			MissingHeaders: []checker.HeaderInfo{{Name: "Content-Security-Policy", Severity: "error"}},
			ScoreRules: []checker.ScoreRule{
				{Description: "CSP missing", Modifier: -25, Applied: true},
				{Description: "bonus", Modifier: 5, Applied: false},
			},
		},
		{Target: "https://b.test", Error: "timeout"},
	}
}

func open(t *testing.T, results []*checker.Result) *excelize.File {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteXLSX(&buf, results, config.Default(), at); err != nil {
		t.Fatal(err)
	}
	f, err := excelize.OpenReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() }) //nolint:errcheck // test cleanup
	return f
}

func rows(t *testing.T, f *excelize.File, sheet string) [][]string {
	t.Helper()
	r, err := f.GetRows(sheet)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestWriteXLSXSheets(t *testing.T) {
	f := open(t, sample())
	want := []string{SheetSummary, SheetResults, SheetHeaders, SheetRules}
	if got := f.GetSheetList(); !slices.Equal(got, want) {
		t.Errorf("sheets = %v, want %v", got, want)
	}
}

func TestWriteXLSXResultsRows(t *testing.T) {
	f := open(t, sample())
	r := rows(t, f, SheetResults)
	wantHead := []string{"Cible", "URL effective", "Statut HTTP", "Score", "Note", "En-têtes sûrs", "En-têtes manquants", "Liste des manquants", "Erreur"}
	if !slices.Equal(r[0], wantHead) {
		t.Errorf("header = %v", r[0])
	}
	if len(r) != 3 {
		t.Fatalf("rows = %d, want 3", len(r))
	}
	typ, err := f.GetCellType(SheetResults, "D2")
	// excelize writes numbers without a t attribute (read back as Unset);
	// anything else (shared/inline string) would be text.
	if err != nil || (typ != excelize.CellTypeNumber && typ != excelize.CellTypeUnset) {
		t.Errorf("score cell type = %v (%v), want numeric", typ, err)
	}
	if v := cell(t, f, SheetResults, "D2"); v != "85" {
		t.Errorf("score = %q", v)
	}
	if v := cell(t, f, SheetResults, "H2"); v != "Content-Security-Policy" {
		t.Errorf("missing list = %q", v)
	}
}

func TestWriteXLSXErrorRow(t *testing.T) {
	f := open(t, sample())
	if v := cell(t, f, SheetResults, "D3"); v != "" {
		t.Errorf("score = %q, want empty", v)
	}
	if v := cell(t, f, SheetResults, "I3"); v != "timeout" {
		t.Errorf("error = %q", v)
	}
}

func TestWriteXLSXHeadersAndRules(t *testing.T) {
	f := open(t, sample())
	if n := len(rows(t, f, SheetHeaders)); n != 4 {
		t.Errorf("headers rows = %d, want 4", n)
	}
	r := rows(t, f, SheetRules)
	if len(r) != 3 {
		t.Fatalf("rules rows = %d, want 3", len(r))
	}
	if r[1][3] != "Oui" || r[2][3] != "Non" {
		t.Errorf("applied column = %q, %q", r[1][3], r[2][3])
	}
}

func TestWriteXLSXSummary(t *testing.T) {
	f := open(t, sample())
	var all []string
	for _, row := range rows(t, f, SheetSummary) {
		all = append(all, row...)
	}
	for _, want := range []string{"2026-12-11 20:56", "GET", "Content-Security-Policy", "B"} {
		if !slices.Contains(all, want) {
			t.Errorf("summary lacks %q: %v", want, all)
		}
	}
	if v := cell(t, f, SheetSummary, "B5"); v == "" {
		t.Errorf("expected values in column B")
	}
}

func TestWriteXLSXEmpty(t *testing.T) {
	f := open(t, nil)
	for _, s := range []string{SheetResults, SheetHeaders, SheetRules} {
		if n := len(rows(t, f, s)); n != 1 {
			t.Errorf("%s rows = %d, want 1", s, n)
		}
	}
}

func TestFileName(t *testing.T) {
	if got := FileName(at); got != "sscheck-2026-12-11-2056.xlsx" {
		t.Errorf("FileName = %q", got)
	}
}

func cell(t *testing.T, f *excelize.File, sheet, ref string) string {
	t.Helper()
	v, err := f.GetCellValue(sheet, ref)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestWriteXLSXSummaryMethodUpperCase(t *testing.T) {
	cfg := config.Default()
	cfg.Method = "get"
	var buf bytes.Buffer
	if err := WriteXLSX(&buf, sample(), cfg, at); err != nil {
		t.Fatal(err)
	}
	f, err := excelize.OpenReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test
	var all []string
	for _, row := range rows(t, f, SheetSummary) {
		all = append(all, row...)
	}
	if !slices.Contains(all, "GET") || slices.Contains(all, "get") {
		t.Errorf("summary method not upper-cased: %v", all)
	}
}

func TestWriteXLSXCertificateError(t *testing.T) {
	rs := sample()
	rs[0].CertificateError = "x509: certificate has expired"
	f := open(t, rs)
	if v := cell(t, f, SheetResults, "I2"); v != "Certificate: x509: certificate has expired" {
		t.Errorf("certificate error cell = %q", v)
	}
	// The redirection check's certificate keeps its "redirect: " marker, as in JSON and the CLI.
	rs[0].CertificateError = "redirect: x509: certificate has expired"
	f = open(t, rs)
	if v := cell(t, f, SheetResults, "I2"); v != "Certificate: redirect: x509: certificate has expired" {
		t.Errorf("redirect certificate error cell = %q", v)
	}
}

// Package export writes scan results to Excel workbooks.
package export

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/xuri/excelize/v2"

	"github.com/statoon54/sscheck/internal/checker"
	"github.com/statoon54/sscheck/internal/config"
	"github.com/statoon54/sscheck/internal/report"
)

// Sheet names, in workbook order.
const (
	SheetSummary = "Récapitulatif"
	SheetResults = "Résultats"
	SheetHeaders = "En-têtes"
	SheetRules   = "Règles"
)

const (
	colTarget = "Cible"
	firstData = "A2"
	yes       = "Oui"
	no        = "Non"
)

type table struct {
	sheet  string
	header []string
	widths []float64
	rows   [][]any
}

// FileName returns the suggested workbook name for a scan finished at at.
func FileName(at time.Time) string {
	return "sscheck-" + at.Format("2006-01-02-1504") + ".xlsx"
}

// WriteXLSX writes the four-sheet workbook for results to w. Nil results are skipped.
func WriteXLSX(w io.Writer, results []*checker.Result, cfg config.Config, at time.Time) error { //nolint:gocritic // signature fixed by the plan
	var rs []*checker.Result
	for _, r := range results {
		if r != nil {
			rs = append(rs, r)
		}
	}

	f := excelize.NewFile()
	defer f.Close() //nolint:errcheck // in-memory workbook, nothing to flush

	if err := f.SetSheetName(f.GetSheetName(0), SheetSummary); err != nil {
		return fmt.Errorf("name summary sheet: %w", err)
	}
	for _, name := range []string{SheetResults, SheetHeaders, SheetRules} {
		if _, err := f.NewSheet(name); err != nil {
			return fmt.Errorf("create sheet %s: %w", name, err)
		}
	}

	bold, err := f.NewStyle(&excelize.Style{Font: &excelize.Font{Bold: true}})
	if err != nil {
		return fmt.Errorf("header style: %w", err)
	}

	if err := writeSummary(f, rs, &cfg, at, bold); err != nil {
		return err
	}
	for _, t := range []*table{resultsTable(rs), headersTable(rs), rulesTable(rs)} {
		if err := writeTable(f, t, bold); err != nil {
			return err
		}
	}
	if err := gradeFormatting(f, len(rs)); err != nil {
		return err
	}
	f.SetActiveSheet(0)

	if err := f.Write(w); err != nil {
		return fmt.Errorf("write workbook: %w", err)
	}
	return nil
}

func writeSummary(f *excelize.File, rs []*checker.Result, cfg *config.Config, at time.Time, bold int) error {
	s := report.Summarize(rs)
	rows := [][]any{
		{"Date de l'analyse", at.Format("2006-01-02 15:04")},
		{"Méthode", strings.ToUpper(cfg.Method)},
		{"Workers", cfg.Workers},
		{"Timeout (s)", cfg.Timeout},
		{"Serveurs analysés", s.Total},
		{"Réussis", s.OK},
		{"Erreurs", s.Errors},
		{"Score moyen", nil},
		{"Note moyenne", s.AverageGrade},
		nil,
		{"Note", "Serveurs"},
	}
	if s.OK > 0 {
		rows[7][1] = s.AverageScore
	}
	boldRows := []int{len(rows)}
	for i, l := range report.FamilyLabels {
		rows = append(rows, []any{l, s.Families[i]})
	}
	rows = append(rows, nil, []any{"En-tête manquant", "Serveurs"})
	boldRows = append(boldRows, len(rows))
	for _, m := range s.TopMissing {
		rows = append(rows, []any{m.Name, m.Sites})
	}

	for i, row := range rows {
		if row == nil {
			continue
		}
		cell, err := excelize.CoordinatesToCellName(1, i+1)
		if err != nil {
			return fmt.Errorf("summary cell: %w", err)
		}
		if err := f.SetSheetRow(SheetSummary, cell, &row); err != nil {
			return fmt.Errorf("write summary: %w", err)
		}
	}
	for _, r := range boldRows {
		if err := f.SetCellStyle(SheetSummary, fmt.Sprintf("A%d", r), fmt.Sprintf("B%d", r), bold); err != nil {
			return fmt.Errorf("summary style: %w", err)
		}
	}
	if err := f.SetColWidth(SheetSummary, "A", "A", 32); err != nil {
		return fmt.Errorf("summary width: %w", err)
	}
	if err := f.SetColWidth(SheetSummary, "B", "B", 20); err != nil {
		return fmt.Errorf("summary width: %w", err)
	}
	return nil
}

func resultsTable(rs []*checker.Result) *table {
	t := &table{
		sheet: SheetResults,
		header: []string{
			colTarget, "URL effective", "Statut HTTP", "Score", "Note",
			"En-têtes sûrs", "En-têtes manquants", "Liste des manquants", "Erreur",
		},
		widths: []float64{34, 40, 12, 8, 8, 14, 18, 50, 40},
	}
	for _, r := range rs {
		if r.Error != "" {
			t.rows = append(t.rows, []any{r.Target, r.EffectiveURL, nil, nil, nil, nil, nil, nil, r.Error})
			continue
		}
		names := make([]string, 0, len(r.MissingHeaders))
		for _, h := range r.MissingHeaders {
			names = append(names, h.Name)
		}
		t.rows = append(t.rows, []any{
			r.Target, r.EffectiveURL, r.StatusCode, r.Score, r.Grade,
			r.SafeCount, r.UnsafeCount, strings.Join(names, ", "), certificateCell(r.CertificateError),
		})
	}
	return t
}

// certificateCell names the certificate error of a scored result, which shares
// the error column with the failures of unscored ones; nil when there is none.
func certificateCell(certErr string) any {
	if certErr == "" {
		return nil
	}
	return "Certificate: " + certErr
}

func headersTable(rs []*checker.Result) *table {
	t := &table{
		sheet:  SheetHeaders,
		header: []string{colTarget, "En-tête", "Présent", "Valeur", "Problèmes", "Sévérité"},
		widths: []float64{34, 32, 10, 60, 60, 14},
	}
	for _, r := range rs {
		for _, h := range r.PresentHeaders {
			t.rows = append(t.rows, []any{r.Target, h.Name, yes, h.Value, strings.Join(h.Issues, "; "), h.Severity})
		}
		for _, h := range r.MissingHeaders {
			t.rows = append(t.rows, []any{r.Target, h.Name, no, h.Value, strings.Join(h.Issues, "; "), h.Severity})
		}
	}
	return t
}

func rulesTable(rs []*checker.Result) *table {
	t := &table{
		sheet:  SheetRules,
		header: []string{colTarget, "Règle", "Modificateur", "Appliquée"},
		widths: []float64{34, 70, 14, 12},
	}
	for _, r := range rs {
		for _, rule := range r.ScoreRules {
			applied := no
			if rule.Applied {
				applied = yes
			}
			t.rows = append(t.rows, []any{r.Target, rule.Description, rule.Modifier, applied})
		}
	}
	return t
}

func writeTable(f *excelize.File, t *table, bold int) error {
	header := make([]any, len(t.header))
	for i, h := range t.header {
		header[i] = h
	}
	if err := f.SetSheetRow(t.sheet, "A1", &header); err != nil {
		return fmt.Errorf("write %s header: %w", t.sheet, err)
	}
	for i, row := range t.rows {
		cell, err := excelize.CoordinatesToCellName(1, i+2)
		if err != nil {
			return fmt.Errorf("%s cell: %w", t.sheet, err)
		}
		if err := f.SetSheetRow(t.sheet, cell, &row); err != nil {
			return fmt.Errorf("write %s row: %w", t.sheet, err)
		}
	}

	last, err := excelize.CoordinatesToCellName(len(t.header), 1)
	if err != nil {
		return fmt.Errorf("%s range: %w", t.sheet, err)
	}
	if err := f.SetCellStyle(t.sheet, "A1", last, bold); err != nil {
		return fmt.Errorf("%s header style: %w", t.sheet, err)
	}
	for i, w := range t.widths {
		col, err := excelize.ColumnNumberToName(i + 1)
		if err != nil {
			return fmt.Errorf("%s column: %w", t.sheet, err)
		}
		if err := f.SetColWidth(t.sheet, col, col, w); err != nil {
			return fmt.Errorf("%s width: %w", t.sheet, err)
		}
	}
	err = f.SetPanes(t.sheet, &excelize.Panes{
		Freeze: true, YSplit: 1, TopLeftCell: firstData, ActivePane: "bottomLeft",
		Selection: []excelize.Selection{{SQRef: firstData, ActiveCell: firstData, Pane: "bottomLeft"}},
	})
	if err != nil {
		return fmt.Errorf("%s freeze: %w", t.sheet, err)
	}
	lastRow, err := excelize.CoordinatesToCellName(len(t.header), len(t.rows)+1)
	if err != nil {
		return fmt.Errorf("%s range: %w", t.sheet, err)
	}
	if err := f.AutoFilter(t.sheet, "A1:"+lastRow, nil); err != nil {
		return fmt.Errorf("%s filter: %w", t.sheet, err)
	}
	return nil
}

// gradeFormatting colors the Note column (E) of the results sheet by grade family.
func gradeFormatting(f *excelize.File, n int) error {
	colors := []struct{ letter, fill string }{
		{"A", "C6EFCE"}, {"B", "BDD7EE"}, {"C", "F4B183"}, {"D", "F4B183"}, {"F", "FFC7CE"},
	}
	area := fmt.Sprintf("E2:E%d", n+2)
	opts := make([]excelize.ConditionalFormatOptions, 0, len(colors))
	for _, c := range colors {
		style, err := f.NewConditionalStyle(&excelize.Style{
			Fill: excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{c.fill}},
		})
		if err != nil {
			return fmt.Errorf("grade style: %w", err)
		}
		opts = append(opts, excelize.ConditionalFormatOptions{
			Type: "text", Criteria: "begins with", Value: c.letter, Format: &style,
		})
	}
	if err := f.SetConditionalFormat(SheetResults, area, opts); err != nil {
		return fmt.Errorf("grade formatting: %w", err)
	}
	return nil
}

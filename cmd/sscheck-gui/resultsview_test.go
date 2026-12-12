package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/nsgo-dev/nsgo/base/datatable"
)

func TestResultView(t *testing.T) {
	rs := mockupResults() // 0 mozilla 85 A, 1 github 100 A+, 2 example.org 60 B, 3 old 45 D, 4 legacy 25 F, 5 down (error)
	tests := []struct {
		name         string
		query, grade string
		sort         datatable.Sort
		want         []int
	}{
		{"all, scan order", "", "", datatable.Sort{}, []int{0, 1, 2, 3, 4, 5}},
		{"score ascending, errors last", "", "", datatable.Sort{Key: colScore}, []int{4, 3, 2, 0, 1, 5}},
		{"score descending, errors last", "", "", datatable.Sort{Key: colScore, Descending: true}, []int{1, 0, 2, 3, 4, 5}},
		{"grade sorts best first", "", "", datatable.Sort{Key: colGrade}, []int{1, 0, 2, 3, 4, 5}},
		{"site", "", "", datatable.Sort{Key: colSite}, []int{2, 1, 4, 0, 3, 5}},
		{"missing", "", "", datatable.Sort{Key: colMissing, Descending: true}, []int{1, 0, 2, 3, 4, 5}},
		{"query in site, any case", "GIT", "", datatable.Sort{}, []int{1}},
		{"query in effective URL", "www.", "", datatable.Sort{}, []int{0}},
		{"grade A includes A+", "", "A", datatable.Sort{}, []int{0, 1}},
		{"grade F", "", "F", datatable.Sort{}, []int{4}},
		{"errors", "", gradeFilterError, datatable.Sort{}, []int{5}},
		{"query and grade", "example", "D", datatable.Sort{}, []int{3}},
		{"nothing matches", "zzz", "", datatable.Sort{}, []int{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resultView(rs, tt.query, tt.grade, tt.sort); !slices.Equal(got, tt.want) {
				t.Errorf("resultView = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSortByColumn(t *testing.T) {
	app := scanned(t)
	app.Press("id:sort:score")
	if got := app.Find("id:row-0").Text; got != "legacy.net" {
		t.Errorf("ascending: first row = %q, want legacy.net", got)
	}
	app.Press("id:sort:score")
	if got := app.Find("id:row-0").Text; got != "github.com" {
		t.Errorf("descending: first row = %q, want github.com", got)
	}
	if got := app.Find("id:row-5").Text; got != "down.example" {
		t.Errorf("descending: last row = %q, want the failed site", got)
	}
}

func TestSelectionFollowsSortedRows(t *testing.T) {
	app := scanned(t)
	app.Press("id:sort:score")
	app.Press("id:row-0")
	if d := textsOf(app.Find("id:detail")); !strings.Contains(d, "legacy.net") {
		t.Errorf("detail after picking row 0 = %q, want legacy.net", d)
	}
	app.Press("id:sort:score") // descending: legacy.net moves to row 4
	if d := textsOf(app.Find("id:detail")); !strings.Contains(d, "legacy.net") {
		t.Errorf("detail after re-sorting = %q, want legacy.net still", d)
	}
	if got := app.Find("id:row-4").Text; got != "legacy.net" {
		t.Errorf("row 4 = %q, want legacy.net", got)
	}
}

func TestFilterBySite(t *testing.T) {
	app := scanned(t)
	app.Type("id:results-filter", "git")
	if got := app.Find("id:row-0").Text; got != "github.com" {
		t.Errorf("first row = %q, want github.com", got)
	}
	if n := len(app.Query("id:row-1")); n != 0 {
		t.Errorf("%d rows past the match, want none", n)
	}
	if got := app.Find("id:results-shown").Text; got != "1 of 6 sites" {
		t.Errorf("shown = %q", got)
	}
	app.Type("id:results-filter", "zzz")
	app.Find("id:results-no-match")
}

func TestFilterByGrade(t *testing.T) {
	app := scanned(t)
	app.Press("id:grade-D")
	if got := app.Find("id:row-0").Text; got != "old.example" {
		t.Errorf("grade D: first row = %q", got)
	}
	app.Press("id:grade-error")
	if got := app.Find("id:row-0").Text; got != "down.example" {
		t.Errorf("errors: first row = %q", got)
	}
	app.Press("id:grade-all")
	app.Find("id:row-5")
	if n := len(app.Query("id:results-shown")); n != 0 {
		t.Errorf("count shown while nothing is filtered")
	}
}

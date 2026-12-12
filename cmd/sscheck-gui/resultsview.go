package main

import (
	"cmp"
	"slices"
	"strings"

	"github.com/nsgo-dev/nsgo/base/datatable"

	"github.com/statoon54/sscheck/internal/checker"
)

// gradeFilterError is the grade filter that keeps the failed sites only;
// "" keeps every site and a letter the sites whose grade starts with it.
const gradeFilterError = "error"

// gradeFilters are the grade filter's values, in the order shown.
var gradeFilters = []string{"", "A", "B", "C", "D", "F", gradeFilterError}

// resultView is the table's rows: the indices in rs of the results that
// match query (in the site or its address, any case) and grade, sorted by
// sort. Failed sites always come last; equal rows keep the scan's order.
func resultView(rs []*checker.Result, query, grade string, sort datatable.Sort) []int {
	query = strings.ToLower(strings.TrimSpace(query))
	out := make([]int, 0, len(rs))
	for i, r := range rs {
		if r != nil && matchesQuery(r, query) && matchesGrade(r, grade) {
			out = append(out, i)
		}
	}
	if sort.Key == "" {
		return out
	}
	slices.SortStableFunc(out, func(a, b int) int {
		ra, rb := rs[a], rs[b]
		if fa, fb := ra.Error != "", rb.Error != ""; fa || fb {
			switch {
			case fa && fb:
				return 0
			case fa:
				return 1
			}
			return -1
		}
		c := compareBy(ra, rb, sort.Key)
		if sort.Descending {
			c = -c
		}
		return c
	})
	return out
}

// compareBy orders two reached sites by the column key. The grade orders
// best first, so by score from the highest.
func compareBy(a, b *checker.Result, key string) int {
	switch key {
	case colSite:
		return cmp.Compare(strings.ToLower(a.Target), strings.ToLower(b.Target))
	case colStatus:
		return cmp.Compare(a.StatusCode, b.StatusCode)
	case colScore:
		return cmp.Compare(a.Score, b.Score)
	case colGrade:
		return cmp.Compare(b.Score, a.Score)
	case colMissing:
		return cmp.Compare(len(a.MissingHeaders), len(b.MissingHeaders))
	}
	return 0
}

// matchesQuery reports whether r's site or address holds query, which is
// in lower case; an empty query matches every site.
func matchesQuery(r *checker.Result, query string) bool {
	return query == "" ||
		strings.Contains(strings.ToLower(r.Target), query) ||
		strings.Contains(strings.ToLower(r.EffectiveURL), query)
}

// matchesGrade reports whether r passes the grade filter.
func matchesGrade(r *checker.Result, grade string) bool {
	switch grade {
	case "":
		return true
	case gradeFilterError:
		return r.Error != ""
	}
	return r.Error == "" && strings.HasPrefix(r.Grade, grade)
}

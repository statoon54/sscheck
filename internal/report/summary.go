// Package report computes aggregates over scan results.
package report

import (
	"sort"
	"strings"

	"github.com/statoon54/sscheck/internal/checker"
)

// FamilyLabels are the grade families, in Summary.Families order.
var FamilyLabels = [5]string{"A", "B", "C", "D", "F"}

// podiumSize is how many sites Summary.Podium holds.
const podiumSize = 3

// HeaderCount is the number of sites missing a given header.
type HeaderCount struct {
	Name  string
	Sites int
}

// Summary holds the aggregates of a scan.
type Summary struct {
	Best *checker.Result
	// Podium is the three best reached sites, best first; ties keep the
	// order of the scan. It is shorter when fewer sites were reached.
	Podium       []*checker.Result
	AverageGrade string
	TopMissing   []HeaderCount
	Attention    []*checker.Result
	Total        int
	OK           int
	Errors       int
	AverageScore int
	// Families counts reachable sites per grade family (A, B, C, D, F).
	Families [5]int
}

// Summarize computes the aggregates of results. Nil entries are ignored.
func Summarize(results []*checker.Result) Summary {
	var s Summary
	var sum int
	missing := map[string]int{}
	var low, failed []*checker.Result

	for _, r := range results {
		if r == nil {
			continue
		}
		s.Total++
		if r.Error != "" {
			s.Errors++
			failed = append(failed, r)
			continue
		}
		s.OK++
		sum += r.Score
		if s.Best == nil || r.Score > s.Best.Score {
			s.Best = r
		}
		if r.Grade != "" {
			if i := familyIndex(r.Grade[:1]); i >= 0 {
				s.Families[i]++
				if i >= 3 {
					low = append(low, r)
				}
			}
		}
		for _, h := range r.MissingHeaders {
			missing[h.Name]++
		}
	}

	for _, r := range results {
		if r != nil && r.Error == "" {
			s.Podium = append(s.Podium, r)
		}
	}
	sort.SliceStable(s.Podium, func(i, j int) bool { return s.Podium[i].Score > s.Podium[j].Score })
	s.Podium = s.Podium[:min(len(s.Podium), podiumSize)]

	if s.OK > 0 {
		s.AverageScore = sum / s.OK
		s.AverageGrade = checker.Grade(s.AverageScore)
	}

	for name, n := range missing {
		s.TopMissing = append(s.TopMissing, HeaderCount{Name: name, Sites: n})
	}
	sort.Slice(s.TopMissing, func(i, j int) bool {
		a, b := s.TopMissing[i], s.TopMissing[j]
		if a.Sites != b.Sites {
			return a.Sites > b.Sites
		}
		return a.Name < b.Name
	})

	sort.SliceStable(low, func(i, j int) bool { return low[i].Score < low[j].Score })
	s.Attention = make([]*checker.Result, 0, len(low)+len(failed))
	s.Attention = append(s.Attention, low...)
	s.Attention = append(s.Attention, failed...)
	return s
}

func familyIndex(letter string) int {
	for i, l := range FamilyLabels {
		if strings.EqualFold(l, letter) {
			return i
		}
	}
	return -1
}

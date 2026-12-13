package report

import (
	"slices"
	"testing"

	"github.com/statoon54/sscheck/internal/checker"
)

func res(target string, score int, missing ...string) *checker.Result {
	r := &checker.Result{Target: target, Score: score, Grade: checker.Grade(score)}
	for _, m := range missing {
		r.MissingHeaders = append(r.MissingHeaders, checker.HeaderInfo{Name: m})
	}
	return r
}

func errRes(target, msg string) *checker.Result {
	return &checker.Result{Target: target, Error: msg}
}

func example() []*checker.Result {
	return []*checker.Result{
		res("https://example.com", 25, "A", "B", "C", "D", "E", "F"),
		res("github.com", 105, "A", "B"),
		res("google.com", 65, "A", "B", "C", "D"),
		res("https://intranet.univ-lille.fr", 90, "A", "B", "C"),
		res("microsoft.com", 30, "A", "B", "C", "D", "E"),
		errRes("mozilla.org", "timeout"),
	}
}

func TestSummarizeExample(t *testing.T) {
	s := Summarize(example())
	if s.Total != 6 || s.OK != 5 || s.Errors != 1 {
		t.Fatalf("counts = %d/%d/%d", s.Total, s.OK, s.Errors)
	}
	if s.AverageScore != 63 || s.AverageGrade != "C+" {
		t.Errorf("average = %d %q", s.AverageScore, s.AverageGrade)
	}
	if s.Best == nil || s.Best.Target != "github.com" {
		t.Errorf("best = %+v", s.Best)
	}
	if s.Families != [5]int{2, 1, 0, 2, 0} {
		t.Errorf("families = %v", s.Families)
	}
}

func TestSummarizeTopMissing(t *testing.T) {
	rs := append(example(), &checker.Result{
		Target:         "broken",
		Error:          "x",
		MissingHeaders: []checker.HeaderInfo{{Name: "Z"}},
	})
	s := Summarize(rs)
	want := []HeaderCount{{"A", 5}, {"B", 5}, {"C", 4}, {"D", 3}, {"E", 2}, {"F", 1}}
	if len(s.TopMissing) != len(want) {
		t.Fatalf("TopMissing = %v", s.TopMissing)
	}
	for i, w := range want {
		if s.TopMissing[i] != w {
			t.Errorf("TopMissing[%d] = %v, want %v", i, s.TopMissing[i], w)
		}
	}
}

func TestSummarizeAttention(t *testing.T) {
	s := Summarize(example())
	want := []string{"https://example.com", "microsoft.com", "mozilla.org"}
	if len(s.Attention) != len(want) {
		t.Fatalf("attention len = %d", len(s.Attention))
	}
	for i, w := range want {
		if s.Attention[i].Target != w {
			t.Errorf("Attention[%d] = %s, want %s", i, s.Attention[i].Target, w)
		}
	}

	s = Summarize([]*checker.Result{
		errRes("e1", "a"), res("f", 10), errRes("e2", "b"), res("d", 40), res("ok", 100),
	})
	got := []string{}
	for _, r := range s.Attention {
		got = append(got, r.Target)
	}
	if want := []string{"f", "d", "e1", "e2"}; len(got) != 4 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] || got[3] != want[3] {
		t.Errorf("attention = %v, want %v", got, want)
	}
}

func TestSummarizeEmpty(t *testing.T) {
	s := Summarize(nil)
	if s.Total != 0 || s.AverageGrade != "" || s.Best != nil {
		t.Errorf("summary = %+v", s)
	}
}

func TestSummarizeAllErrors(t *testing.T) {
	s := Summarize([]*checker.Result{errRes("a", "x"), errRes("b", "y")})
	if s.OK != 0 || s.Errors != 2 || s.AverageScore != 0 || s.AverageGrade != "" {
		t.Errorf("summary = %+v", s)
	}
	if len(s.Attention) != 2 {
		t.Errorf("attention = %d", len(s.Attention))
	}
}

func TestSummarizePodium(t *testing.T) {
	s := Summarize(example())
	var got []string
	for _, r := range s.Podium {
		got = append(got, r.Target)
	}
	want := []string{"github.com", "https://intranet.univ-lille.fr", "google.com"}
	if !slices.Equal(got, want) {
		t.Errorf("podium = %q, want %q", got, want)
	}
	if s.Best != s.Podium[0] {
		t.Error("the best site is not first on the podium")
	}
	// Ties keep the scan order, as Best does; fewer than three sites give a
	// shorter podium.
	tie := Summarize([]*checker.Result{res("a", 80), res("b", 90), res("c", 90)})
	if len(tie.Podium) != 3 || tie.Podium[0].Target != "b" || tie.Podium[1].Target != "c" || tie.Best.Target != "b" {
		t.Errorf("tie podium = %v", tie.Podium)
	}
	if one := Summarize([]*checker.Result{res("a", 80), errRes("b", "x")}); len(one.Podium) != 1 {
		t.Errorf("podium of one site = %v", one.Podium)
	}
}

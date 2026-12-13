package checker

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestScoreTableMatchesObservatory(t *testing.T) {
	raw, err := os.ReadFile("testdata/observatory-score-table.json")
	if err != nil {
		t.Fatal(err)
	}
	var snapshot struct {
		Rules map[string]int `json:"rules"`
	}
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}

	for id, modifier := range snapshot.Rules {
		if _, ignored := ignoredRules[id]; ignored {
			if _, inTable := scoreTable[id]; inTable {
				t.Errorf("%s is both ignored and in scoreTable", id)
			}
			continue
		}
		r, ok := scoreTable[id]
		if !ok {
			t.Errorf("scoreTable misses %s", id)
			continue
		}
		if r.Modifier != modifier {
			t.Errorf("%s: modifier %d, Observatory has %d", id, r.Modifier, modifier)
		}
	}
	for id, r := range scoreTable {
		if _, ok := snapshot.Rules[id]; !ok {
			t.Errorf("scoreTable has %s, absent from Observatory", id)
		}
		if r.Description == "" {
			t.Errorf("%s has no description", id)
		}
	}
}

func TestScorerDefersBonuses(t *testing.T) {
	t.Run("bonus not applied below 90", func(t *testing.T) {
		res := &Result{Score: 100}
		s := &scorer{result: res}
		s.add("csp-not-implemented")
		s.add("hsts-preloaded")
		s.finish()
		if res.Score != 75 {
			t.Errorf("score = %d, want 75", res.Score)
		}
		last := res.ScoreRules[len(res.ScoreRules)-1]
		if last.ID != "hsts-preloaded" || last.Applied {
			t.Errorf("last rule = %+v, want hsts-preloaded not applied", last)
		}
	})
	t.Run("bonus applied on a clean score", func(t *testing.T) {
		res := &Result{Score: 100}
		s := &scorer{result: res}
		s.add("hsts-preloaded")
		s.finish()
		if res.Score != 105 {
			t.Errorf("score = %d, want 105", res.Score)
		}
		if len(res.ScoreRules) != 1 || !res.ScoreRules[0].Applied {
			t.Errorf("rules = %+v, want one applied rule", res.ScoreRules)
		}
	})
	t.Run("zero modifier is ignored", func(t *testing.T) {
		res := &Result{Score: 100}
		s := &scorer{result: res}
		s.add("cookies-not-found")
		s.finish()
		if len(res.ScoreRules) != 0 || res.Score != 100 {
			t.Errorf("score %d rules %+v, want untouched", res.Score, res.ScoreRules)
		}
	})
	t.Run("unknown ID panics", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Error("add of an unknown ID did not panic")
			}
		}()
		(&scorer{result: &Result{}}).add("no-such-rule")
	})
}

func TestReadmeListsEveryRule(t *testing.T) {
	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := string(raw)
	for id, r := range scoreTable {
		if r.Modifier == 0 {
			continue
		}
		row := fmt.Sprintf("| %#q | %+d |", id, r.Modifier)
		if !strings.Contains(readme, row) {
			t.Errorf("README.md has no row %q", row)
		}
	}
}

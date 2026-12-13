package main

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseScoreTableMatchesSnapshot(t *testing.T) {
	got, err := ParseScoreTable(readFixture(t, "testdata/charts.js"), readFixture(t, "testdata/types.js"))
	if err != nil {
		t.Fatal(err)
	}
	var snap struct {
		Rules map[string]int `json:"rules"`
	}
	if err := json.Unmarshal(readFixture(t, "../../internal/checker/testdata/observatory-score-table.json"), &snap); err != nil {
		t.Fatal(err)
	}
	if len(got) != 77 {
		t.Errorf("parsed %d rules, want 77", len(got))
	}
	if !reflect.DeepEqual(got, snap.Rules) {
		t.Errorf("parsed table differs from the snapshot:\n%s", Compare(snap.Rules, got).Markdown("snapshot", "parsed"))
	}
}

func TestParseScoreTableErrors(t *testing.T) {
	types := []byte(`export const Expectation = { A: "a-id", };`)
	cases := map[string]struct{ charts, types string }{
		"empty table":     {`export const SCORE_TABLE = new Map([]);`, string(types)},
		"missing id":      {`export const SCORE_TABLE = new Map([ [ Expectation.B, { modifier: 5, } ], ]);`, string(types)},
		"no table at all": {`nothing`, string(types)},
	}
	for name, c := range cases {
		if _, err := ParseScoreTable([]byte(c.charts), []byte(c.types)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	ok, err := ParseScoreTable([]byte(`export const SCORE_TABLE = new Map([ [ Expectation.A, { modifier: -5, } ], ]);`), types)
	if err != nil || ok["a-id"] != -5 {
		t.Errorf("got %v, %v", ok, err)
	}
}

func TestParseScoreTableStrict(t *testing.T) {
	types := `export const Expectation = { A: "a-id", B: "b-id", };`
	parse := func(charts string) (map[string]int, error) { return ParseScoreTable([]byte(charts), []byte(types)) }

	got, err := parse(`export const SCORE_TABLE = new Map([
  // [ Expectation.B, { modifier: 9, } ],
  /* [ Expectation.B, { modifier: 8, } ], */
  [ Expectation.A, { description: ` + "`see https://x.y // not a comment`" + `, modifier: 5, } ],
]);
export const OTHER = [Expectation.B];`)
	if err != nil || len(got) != 1 || got["a-id"] != 5 {
		t.Errorf("comments / later export: %v, %v", got, err)
	}

	for name, charts := range map[string]string{
		"no modifier borrows next": `export const SCORE_TABLE = new Map([
 [ Expectation.A, { description: "x", } ],
 [ Expectation.B, { modifier: 5, } ],
]);`,
		"quoted modifier":   `export const SCORE_TABLE = new Map([ [ Expectation.A, { modifier: "5", } ], ]);`,
		"computed modifier": `export const SCORE_TABLE = new Map([ [ Expectation.A, { modifier: base + 1, } ], ]);`,
		"unreadable key":    `export const SCORE_TABLE = new Map([ [ Expectation.A, { modifier: 5, } ], [ KEY(Expectation.B), { modifier: 5, } ], ]);`,
	} {
		if _, err := parse(charts); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestCompare(t *testing.T) {
	old := map[string]int{"keep": 1, "gone": -5, "chg": 5}
	cur := map[string]int{"keep": 1, "new": 10, "chg": 0}
	d := Compare(old, cur)
	if d.Empty() {
		t.Fatal("diff should not be empty")
	}
	if !reflect.DeepEqual(d.Added, map[string]int{"new": 10}) ||
		!reflect.DeepEqual(d.Removed, map[string]int{"gone": -5}) ||
		!reflect.DeepEqual(d.Changed, map[string][2]int{"chg": {5, 0}}) {
		t.Errorf("unexpected diff %+v", d)
	}
	md := d.Markdown("v1.0.0", "v1.1.0")
	for _, want := range []string{"new", "gone", "chg", "v1.0.0", "v1.1.0", "Added", "Removed", "Changed", "not changed automatically"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown misses %q:\n%s", want, md)
		}
	}
}

func TestCompareEqual(t *testing.T) {
	m := map[string]int{"a": 1}
	if !Compare(m, map[string]int{"a": 1}).Empty() {
		t.Error("equal maps must give an empty diff")
	}
}

package main

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	// typeIDRe matches `Name: "id"` entries of the Expectation enum, which
	// may be split over two lines by the formatter.
	typeIDRe = regexp.MustCompile(`(\w+):\s*"([a-z0-9-]+)"`)
	// entryRe matches one SCORE_TABLE entry: its Expectation key and the
	// first modifier that follows (descriptions never contain "modifier:").
	entryRe = regexp.MustCompile(`Expectation\.(\w+),\s*\{[\s\S]*?\bmodifier:\s*(-?\d+)`)
)

// ParseScoreTable extracts SCORE_TABLE from Observatory's charts.js and maps
// each Expectation to its string ID from types.js. It returns id -> modifier.
func ParseScoreTable(charts, types []byte) (map[string]int, error) {
	_, table, found := strings.Cut(string(charts), "export const SCORE_TABLE")
	if !found {
		return nil, errors.New("SCORE_TABLE not found in charts.js")
	}
	_, enum, found := strings.Cut(string(types), "export const Expectation")
	if !found {
		return nil, errors.New("the Expectation enum not found in types.js")
	}
	if end := strings.Index(enum, "\n};"); end >= 0 {
		enum = enum[:end]
	}
	ids := map[string]string{}
	for _, m := range typeIDRe.FindAllStringSubmatch(enum, -1) {
		ids[m[1]] = m[2]
	}

	rules := map[string]int{}
	for _, m := range entryRe.FindAllStringSubmatch(table, -1) {
		id, ok := ids[m[1]]
		if !ok {
			return nil, fmt.Errorf("the key Expectation.%s has no ID in types.js", m[1])
		}
		var modifier int
		if _, err := fmt.Sscanf(m[2], "%d", &modifier); err != nil {
			return nil, fmt.Errorf("modifier of %s: %w", id, err)
		}
		rules[id] = modifier
	}
	if len(rules) == 0 {
		return nil, errors.New("SCORE_TABLE is empty")
	}
	return rules, nil
}

// Diff is the difference between two score tables.
type Diff struct {
	Added, Removed map[string]int
	Changed        map[string][2]int // id -> {old, new}
}

// Compare returns what changed from old to cur.
func Compare(old, cur map[string]int) Diff {
	d := Diff{Added: map[string]int{}, Removed: map[string]int{}, Changed: map[string][2]int{}}
	for id, m := range cur {
		o, ok := old[id]
		switch {
		case !ok:
			d.Added[id] = m
		case o != m:
			d.Changed[id] = [2]int{o, m}
		}
	}
	for id, m := range old {
		if _, ok := cur[id]; !ok {
			d.Removed[id] = m
		}
	}
	return d
}

// Empty reports whether the two tables are identical.
func (d Diff) Empty() bool {
	return len(d.Added) == 0 && len(d.Removed) == 0 && len(d.Changed) == 0
}

// Markdown renders the diff as a report.
func (d Diff) Markdown(oldVersion, newVersion string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Mozilla Observatory's score table changed between %s and %s.\n", oldVersion, newVersion)
	section := func(title, header string, ids []string, row func(string) string) {
		if len(ids) == 0 {
			return
		}
		sort.Strings(ids)
		fmt.Fprintf(&b, "\n### %s\n\n| id | %s |\n| --- | --- |\n", title, header)
		for _, id := range ids {
			fmt.Fprintf(&b, "| `%s` | %s |\n", id, row(id))
		}
	}
	section("Added", "modifier", keys(d.Added), func(id string) string { return fmt.Sprintf("%+d", d.Added[id]) })
	section("Removed", "modifier", keys(d.Removed), func(id string) string { return fmt.Sprintf("%+d", d.Removed[id]) })
	section("Changed", "modifiers (old -> new)", keys(d.Changed), func(id string) string {
		return fmt.Sprintf("%+d -> %+d", d.Changed[id][0], d.Changed[id][1])
	})
	b.WriteString("\nsscheck's code is not changed automatically: review these rules, update internal/checker, then refresh internal/checker/testdata/observatory-score-table.json.\n")
	return b.String()
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

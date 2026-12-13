package main

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	// typeIDRe matches `Name: "id"` entries of the Expectation enum, which
	// may be split over two lines by the formatter.
	typeIDRe = regexp.MustCompile(`(\w+):\s*"([a-z0-9-]+)"`)
	// keyRe matches any Expectation key; entryRe only the start of an entry.
	keyRe      = regexp.MustCompile(`Expectation\.\w+`)
	entryRe    = regexp.MustCompile(`\[\s*Expectation\.(\w+)\s*,`)
	modifierRe = regexp.MustCompile(`\bmodifier:\s*(-?\d+)\s*,`)
)

// stripComments removes // and /* */ comments that are outside string and
// template literals.
func stripComments(src string) string {
	var b strings.Builder
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '"' || c == '\'' || c == '`':
			j := i + 1
			for j < len(src) && src[j] != c {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			j = min(j+1, len(src))
			b.WriteString(src[i:j])
			i = j - 1
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
			b.WriteByte('\n')
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return b.String()
			}
			i += end + 3
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// ParseScoreTable extracts SCORE_TABLE from Observatory's charts.js and maps
// each Expectation to its string ID from types.js. It returns id -> modifier.
// It fails rather than guess when an entry cannot be read.
func ParseScoreTable(charts, types []byte) (map[string]int, error) {
	_, table, found := strings.Cut(stripComments(string(charts)), "export const SCORE_TABLE")
	if !found {
		return nil, errors.New("SCORE_TABLE not found in charts.js")
	}
	// The table ends at the first closing "]);" at the start of a line.
	if end := strings.Index(table, "\n]);"); end >= 0 {
		table = table[:end]
	}
	_, enum, found := strings.Cut(stripComments(string(types)), "export const Expectation")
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

	starts := entryRe.FindAllStringSubmatchIndex(table, -1)
	if keys := len(keyRe.FindAllString(table, -1)); keys != len(starts) {
		return nil, fmt.Errorf("SCORE_TABLE has %d Expectation keys but %d readable entries", keys, len(starts))
	}
	rules := map[string]int{}
	for i, s := range starts {
		name := table[s[2]:s[3]]
		id, ok := ids[name]
		if !ok {
			return nil, fmt.Errorf("the key Expectation.%s has no ID in types.js", name)
		}
		body := table[s[1]:]
		if i+1 < len(starts) {
			body = table[s[1]:starts[i+1][0]]
		}
		m := modifierRe.FindStringSubmatch(body)
		if m == nil {
			return nil, fmt.Errorf("%s: no integer modifier", id)
		}
		modifier, err := strconv.Atoi(m[1])
		if err != nil {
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

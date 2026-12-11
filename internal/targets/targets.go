// Package targets parses and normalises lists of scan targets.
package targets

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// Parse reads one target per line from r. Blank lines and lines starting
// with '#' are ignored, surrounding whitespace and a leading UTF-8 BOM are
// removed. The result is never nil.
func Parse(r io.Reader) ([]string, error) {
	out := []string{}
	scanner := bufio.NewScanner(r)
	first := true
	for scanner.Scan() {
		text := scanner.Text()
		if first {
			text = strings.TrimPrefix(text, "\ufeff")
			first = false
		}
		line := strings.TrimSpace(text)
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan targets: %w", err)
	}
	return out, nil
}

// Dedupe removes duplicate targets, comparing case-insensitively and
// ignoring trailing slashes (the scheme is significant). It keeps the first
// occurrence, preserves order and reports how many entries were removed.
func Dedupe(in []string) (out []string, removed int) {
	seen := make(map[string]struct{}, len(in))
	out = make([]string, 0, len(in))
	for _, t := range in {
		key := strings.ToLower(strings.TrimRight(t, "/"))
		if _, ok := seen[key]; ok {
			removed++
			continue
		}
		seen[key] = struct{}{}
		out = append(out, t)
	}
	return out, removed
}

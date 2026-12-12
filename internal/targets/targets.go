// Package targets parses and normalises lists of scan targets.
package targets

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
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

// Errors reported by Normalize.
var (
	// ErrScheme reports a scheme other than http or https, or a malformed
	// one such as "https//host" or "https:/host".
	ErrScheme = errors.New("scheme must be http:// or https://")
	// ErrHost reports a missing or malformed host name.
	ErrHost = errors.New("invalid host name")
)

// malformedScheme matches a target that starts like a scheme but lacks
// "://", such as "https//host" or "https:/host".
var malformedScheme = regexp.MustCompile(`(?i)^(?:[a-z][a-z0-9+.-]*:/|https?//)`)

// hostChars are the characters a host name may hold.
var hostChars = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Normalize checks that target is a host name, an IP address or an http(s)
// URL and returns it with its scheme in lower case ("Https://x" →
// "https://x"). A target without a scheme is returned unchanged: the checker
// picks https, or http for an IP address.
func Normalize(target string) (string, error) {
	target = strings.TrimSpace(target)
	scheme, rest, hasScheme := strings.Cut(target, "://")
	if hasScheme {
		scheme = strings.ToLower(scheme)
		if scheme != "http" && scheme != "https" {
			return "", fmt.Errorf("%q: %w", target, ErrScheme)
		}
	} else {
		if malformedScheme.MatchString(target) {
			return "", fmt.Errorf("%q: %w", target, ErrScheme)
		}
		rest = target
	}
	if strings.ContainsAny(rest, " \t") {
		return "", fmt.Errorf("%q: %w", target, ErrHost)
	}
	u, err := url.Parse("http://" + rest)
	if err != nil {
		return "", fmt.Errorf("%q: %w", target, ErrHost)
	}
	host := u.Hostname()
	if host == "" || (net.ParseIP(host) == nil && !hostChars.MatchString(host)) {
		return "", fmt.Errorf("%q: %w", target, ErrHost)
	}
	if hasScheme {
		return scheme + "://" + rest, nil
	}
	return rest, nil
}

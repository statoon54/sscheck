// Command observatory-watch compares the score table in a snapshot with the
// one published by Mozilla's HTTP Observatory, and prints a Markdown report.
//
// Exit status: 0 when equal, 3 when different, 1 on error.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const (
	repo        = "mdn/mdn-http-observatory"
	latestURL   = "https://api.github.com/repos/" + repo + "/releases/latest"
	rawURL      = "https://raw.githubusercontent.com/" + repo + "/%s/%s"
	maxFileSize = 4 << 20

	exitEqual     = 0
	exitError     = 1
	exitDifferent = 3
)

// fetcher returns the body of a URL. It is injected so tests never use the network.
type fetcher func(ctx context.Context, url string) ([]byte, error)

type snapshot struct {
	Version string         `json:"version"`
	Rules   map[string]int `json:"rules"`
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, httpFetcher(os.Getenv("GITHUB_TOKEN"), nil)))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, fetch fetcher) int {
	fs := flag.NewFlagSet("observatory-watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	snapPath := fs.String("snapshot", "internal/checker/testdata/observatory-score-table.json", "path of the score table snapshot")
	tag := fs.String("tag", "", "Observatory release tag (default: latest release)")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if err := compareWith(ctx, *snapPath, *tag, stdout, fetch); err != nil {
		if errors.Is(err, errDifferent) {
			return exitDifferent
		}
		fmt.Fprintln(stderr, "observatory-watch:", err) //nolint:errcheck // nowhere to report a stderr failure
		return exitError
	}
	return exitEqual
}

var errDifferent = errors.New("score table differs")

func compareWith(ctx context.Context, snapPath, tag string, stdout io.Writer, fetch fetcher) error {
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		return fmt.Errorf("read snapshot: %w", err)
	}
	var snap snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("%s: %w", snapPath, err)
	}

	if tag == "" {
		body, err := fetch(ctx, latestURL)
		if err != nil {
			return err
		}
		var rel struct {
			TagName string `json:"tag_name"`
		}
		if err := json.Unmarshal(body, &rel); err != nil || rel.TagName == "" {
			return errors.New("latest release: no tag_name in the GitHub response")
		}
		tag = rel.TagName
	}

	charts, err := fetch(ctx, fmt.Sprintf(rawURL, tag, "src/grader/charts.js"))
	if err != nil {
		return err
	}
	types, err := fetch(ctx, fmt.Sprintf(rawURL, tag, "src/types.js"))
	if err != nil {
		return err
	}
	cur, err := ParseScoreTable(charts, types)
	if err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}

	diff := Compare(snap.Rules, cur)
	if diff.Empty() {
		return nil
	}
	if _, err := io.WriteString(stdout, diff.Markdown(snap.Version, tag)); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return errDifferent
}

// httpFetcher fetches over HTTPS, sending token as a bearer when it is set,
// to api.github.com only. rt is the transport (nil: the default one).
func httpFetcher(token string, rt http.RoundTripper) fetcher {
	client := &http.Client{Timeout: 30 * time.Second, Transport: rt}
	return func(ctx context.Context, url string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
		if err != nil {
			return nil, fmt.Errorf("build request: %w", err)
		}
		if token != "" && req.URL.Host == "api.github.com" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetch: %w", err)
		}
		defer resp.Body.Close() //nolint:errcheck // read-only body
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, maxFileSize))
	}
}

package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

const snapshotPath = "../../internal/checker/testdata/observatory-score-table.json"

func fixtureFetcher(t *testing.T, latest string, charts func([]byte) []byte) (fn fetcher, seen *[]string) {
	t.Helper()
	var urls []string
	chartsJS, typesJS := readFixture(t, "testdata/charts.js"), readFixture(t, "testdata/types.js")
	return func(_ context.Context, url string) ([]byte, error) {
		urls = append(urls, url)
		switch {
		case strings.HasSuffix(url, "/releases/latest"):
			return []byte(`{"tag_name":"` + latest + `"}`), nil
		case strings.HasSuffix(url, "charts.js"):
			return charts(chartsJS), nil
		case strings.HasSuffix(url, "types.js"):
			return typesJS, nil
		}
		return nil, errors.New("unexpected URL " + url)
	}, &urls
}

func identity(b []byte) []byte { return b }

func TestRunEqual(t *testing.T) {
	f, urls := fixtureFetcher(t, "v1.7.2", identity)
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"-snapshot", snapshotPath}, &out, &errb, f); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if out.Len() != 0 {
		t.Errorf("unexpected output %q", out.String())
	}
	if len(*urls) != 3 || !strings.Contains((*urls)[1], "/v1.7.2/src/grader/charts.js") {
		t.Errorf("urls %v", *urls)
	}
}

func TestRunDifferent(t *testing.T) {
	f, _ := fixtureFetcher(t, "v9.9.9", func(b []byte) []byte {
		return bytes.Replace(b, []byte("modifier: 10,"), []byte("modifier: 7,"), 1)
	})
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"-snapshot", snapshotPath, "-tag", "v1.7.2"}, &out, &errb, f); code != 3 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "csp-implemented-with-no-unsafe-default-src-none") || !strings.Contains(out.String(), "Changed") {
		t.Errorf("report: %s", out.String())
	}
}

func TestRunErrors(t *testing.T) {
	fail := func(context.Context, string) ([]byte, error) { return nil, errors.New("offline") }
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"-snapshot", snapshotPath}, &out, &errb, fail); code != 1 {
		t.Errorf("fetch failure: exit %d", code)
	}
	f, _ := fixtureFetcher(t, "v1.7.2", identity)
	if code := run(context.Background(), []string{"-snapshot", "missing.json"}, &out, &errb, f); code != 1 {
		t.Errorf("missing snapshot: exit %d", code)
	}
	if code := run(context.Background(), []string{"-bogus"}, &out, &errb, f); code != 1 {
		t.Errorf("bad flag: exit %d", code)
	}
}

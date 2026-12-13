package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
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

type recordingTransport struct{ auth map[string]string }

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.auth[req.URL.Host] = req.Header.Get("Authorization")
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
}

func TestTokenOnlySentToGitHubAPI(t *testing.T) {
	rt := &recordingTransport{auth: map[string]string{}}
	f := httpFetcher("secret", rt)
	for _, u := range []string{latestURL, "https://raw.githubusercontent.com/mdn/x/v1/src/types.js"} {
		if _, err := f(context.Background(), u); err != nil {
			t.Fatal(err)
		}
	}
	if rt.auth["api.github.com"] != "Bearer secret" {
		t.Errorf("api.github.com: %q", rt.auth["api.github.com"])
	}
	if rt.auth["raw.githubusercontent.com"] != "" {
		t.Errorf("token leaked to raw.githubusercontent.com: %q", rt.auth["raw.githubusercontent.com"])
	}
}

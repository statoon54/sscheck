package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"

	"github.com/statoon54/sscheck/internal/checker"
)

func TestSiteURL(t *testing.T) {
	for _, tt := range []struct {
		r    *checker.Result
		want string
	}{
		{&checker.Result{Target: "a.com", EffectiveURL: "https://www.a.com/x"}, "https://www.a.com/x"},
		{&checker.Result{Target: "a.com"}, "https://a.com"},
		{&checker.Result{Target: "10.0.0.1"}, "http://10.0.0.1"},
		{&checker.Result{Target: "HTTP://a.com"}, "http://a.com"},
	} {
		if got := siteURL(tt.r); got != tt.want {
			t.Errorf("siteURL(%+v) = %q, want %q", tt.r, got, tt.want)
		}
	}
}

func TestAttentionLinkOpensTheSite(t *testing.T) {
	app := scanned(t)
	app.Press("id:nav-summary")
	app.Press("id:attention-link-1")
	app.Press("id:attention-link-2")
	if want := []string{"http://old.example/", "https://down.example"}; !slices.Equal(app.OpenedURLs, want) {
		t.Errorf("opened %v, want %v", app.OpenedURLs, want)
	}
	// The link does not also select the site.
	if app.Exists("id:results-table") {
		t.Error("pressing the link went to Results")
	}
	if got := app.CursorAt("id:attention-link-1").Cursor; got != core.CursorPointer {
		t.Errorf("link cursor = %v", got)
	}
}

func TestAttentionRowStillOpensTheResults(t *testing.T) {
	app := scanned(t)
	app.Press("id:nav-summary")
	app.Press("id:attention-problems-1")
	app.Find("id:results-table")
	if len(app.OpenedURLs) != 0 {
		t.Errorf("opened %v", app.OpenedURLs)
	}
}

func TestAttentionTooltips(t *testing.T) {
	app := scanned(t)
	app.Press("id:nav-summary")
	app.Hover("id:attention-link-1")
	app.WaitFor("text:http://old.example/", time.Second)
}

func TestAttentionProblemsTooltipListsAll(t *testing.T) {
	var missing []checker.HeaderInfo
	for _, n := range []string{"A", "B", "C", "D", "E"} {
		missing = append(missing, checker.HeaderInfo{Name: n})
	}
	app := startScanApp(t, tempConfig(t), reporting([]*checker.Result{
		{Target: "bad.example", Grade: "F", Score: 5, StatusCode: 200, MissingHeaders: missing}}))
	runScan(app, "bad.example")
	app.WaitUntil(5*time.Second, func() bool { return strings.Contains(app.Find("id:progress").Text, "Done") })
	app.Press("id:nav-summary")
	if got := textsOf(app.Find("id:attention-problems-0")); strings.Contains(got, "D") {
		t.Errorf("the row names every header: %q", got)
	}
	app.Hover("id:attention-problems-0")
	app.WaitFor("text:Missing: A, B, C, D, E", time.Second)
}

func TestLinkFailureIsToasted(t *testing.T) {
	app := scanned(t)
	app.OpenURL = func(string) bool { return false }
	app.Press("id:nav-summary")
	app.Press("id:attention-link-1")
	app.WaitFor("id:toasts >> text:Could not open http://old.example/ in the browser.", 5*time.Second)
}

func TestDetailLinkOpensTheSite(t *testing.T) {
	app := scanned(t)
	app.Press("id:row-1")
	d := textsOf(app.Find("id:detail"))
	if !strings.Contains(d, "https://github.com/") || !strings.Contains(d, "200") {
		t.Errorf("detail:\n%s", d)
	}
	app.Press("id:detail-link")
	if want := []string{"https://github.com/"}; !slices.Equal(app.OpenedURLs, want) {
		t.Errorf("opened %v, want %v", app.OpenedURLs, want)
	}
}

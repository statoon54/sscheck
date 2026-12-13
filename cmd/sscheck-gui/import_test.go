package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"

	"github.com/statoon54/sscheck/internal/checker"
)

func paste(app *nsgotest.App, text string) {
	app.Type("id:paste-input", text)
	app.Press("id:paste-add")
}

func count(app *nsgotest.App) string { return app.Find("id:target-count").Text }

func TestPasteAddsAndDedupes(t *testing.T) {
	app := start(t, tempConfig(t))
	paste(app, "a.com\n# x\nb.com\na.com")
	app.Find("text:a.com")
	app.Find("text:b.com")
	if got := len(app.Query("text:# x")); got != 0 {
		t.Errorf("comment listed")
	}
	if got := count(app); got != "2 servers · 1 duplicate ignored" {
		t.Errorf("count = %q", got)
	}
}

func TestRemoveAndClear(t *testing.T) {
	app := start(t, tempConfig(t))
	paste(app, "a.com\nb.com\nc.com")
	app.Press("id:remove-0")
	if got := len(app.Query("text:a.com")); got != 0 {
		t.Errorf("a.com still listed")
	}
	app.Find("text:b.com")
	if got := count(app); got != "2 servers · 0 duplicates ignored" {
		t.Errorf("count = %q", got)
	}
	paste(app, "b.com")
	app.Press("id:clear")
	if got := len(app.Query("text:b.com")); got != 0 {
		t.Errorf("b.com still listed after clear")
	}
	if got := count(app); got != "0 servers · 0 duplicates ignored" {
		t.Errorf("count after clear = %q", got)
	}
}

func TestScanDisabledWhenEmpty(t *testing.T) {
	app := start(t, tempConfig(t))
	if !app.Find("id:scan").Props.Disabled {
		t.Error("scan enabled with an empty list")
	}
	paste(app, "a.com")
	if app.Find("id:scan").Props.Disabled {
		t.Error("scan disabled with a server listed")
	}
	app.Press("id:scan")
	if got := app.Find("id:page-title").Text; got != "Results" {
		t.Errorf("after scan the title is %q, want Results", got)
	}
}

func TestOpenFileReadsTargets(t *testing.T) {
	app := start(t, tempConfig(t))
	f := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(f, []byte("a.com\r\n# c\r\nb.com\r\na.com\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	app.PickFiles = func(nsgotest.FilePick) []core.File { return []core.File{{Path: f}} }
	app.Press("id:open-file")
	app.WaitFor("text:b.com", 5*time.Second)
	app.WaitFor("id:target-count", time.Second)
	if got := count(app); got != "2 servers · 1 duplicate ignored" {
		t.Errorf("count = %q", got)
	}
	if r := app.FilePicks[0]; !slices.Equal(r.Types, []string{".txt"}) || r.Limit != core.MaxPicked {
		t.Errorf("pick = %+v", r)
	}
	app.Find("text:a.com") // no trailing \r: matches exactly
}

func TestOpenFileErrorKeepsList(t *testing.T) {
	app := start(t, tempConfig(t))
	paste(app, "a.com")
	app.PickFiles = func(nsgotest.FilePick) []core.File {
		return []core.File{{Name: "gone.txt", Path: filepath.Join(t.TempDir(), "gone.txt")}}
	}
	app.Press("id:open-file")
	app.WaitFor("id:import-error", 5*time.Second)
	if got := app.Find("id:import-error").Children[0].Text; !strings.Contains(got, "gone.txt") {
		t.Errorf("error = %q", got)
	}
	app.Find("text:a.com")
	if got := count(app); got != "1 server · 0 duplicates ignored" {
		t.Errorf("count = %q", got)
	}
}

func TestReadTargetFiles(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.txt"), filepath.Join(dir, "b.txt")
	for path, body := range map[string]string{a: "x.com\r\ny.com\r\n", b: "z.com\n"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := readTargetFiles([]core.File{{Path: a}, {Path: b}})
	if err != nil || !slices.Equal(got, []string{"x.com", "y.com", "z.com"}) {
		t.Errorf("got %v, %v", got, err)
	}
	got, err = readTargetFiles([]core.File{{Path: a}, {Name: "m.txt", Path: filepath.Join(dir, "m.txt")}})
	if err == nil || !strings.Contains(err.Error(), "m.txt") || got != nil {
		t.Errorf("missing file: got %v, %v", got, err)
	}
}

func TestPasteNormalizesAndRejectsInvalid(t *testing.T) {
	app := start(t, tempConfig(t))
	paste(app, "Https://www.univ-lille.fr\nhttps//bad.example\nftp://x.org\nb.com")
	// The list shows the scheme as a badge; the whole target is the tooltip.
	app.Hover("id:host-0")
	app.WaitFor("text:https://www.univ-lille.fr", time.Second)
	if got := len(app.Query("text:Https://www.univ-lille.fr")); got != 0 {
		t.Errorf("scheme not lower-cased")
	}
	if got := count(app); got != "2 servers · 0 duplicates ignored" {
		t.Errorf("count = %q", got)
	}
	msg := app.Find("id:import-error").Children[0].Text
	for _, want := range []string{"2 invalid", "https//bad.example", "ftp://x.org"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q lacks %q", msg, want)
		}
	}
	// The invalid lines stay in the paste box to be corrected.
	if got := app.Find("id:paste-input").Text; got != "https//bad.example\nftp://x.org" {
		t.Errorf("paste box = %q", got)
	}
}

func TestOpenFileRejectsInvalid(t *testing.T) {
	app := start(t, tempConfig(t))
	f := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(f, []byte("a.com\nhttps:/broken.fr\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	app.PickFiles = func(nsgotest.FilePick) []core.File { return []core.File{{Path: f}} }
	app.Press("id:open-file")
	app.WaitFor("id:import-error", 5*time.Second)
	if msg := app.Find("id:import-error").Children[0].Text; !strings.Contains(msg, "https:/broken.fr") {
		t.Errorf("error = %q", msg)
	}
	if got := count(app); got != "1 server · 0 duplicates ignored" {
		t.Errorf("count = %q", got)
	}
}

func TestSplitTarget(t *testing.T) {
	for _, tt := range []struct {
		in                 string
		scheme, host, rest string
		explicit           bool
	}{
		{"example.com", "https", "example.com", "", false},
		{"HTTP://example.com/a?b=1", "http", "example.com", "/a?b=1", true},
		{"https://example.com:8443/x", "https", "example.com", ":8443/x", true},
		{"10.0.0.1", "http", "10.0.0.1", "", false},
		{"10.0.0.1:8080", "https", "10.0.0.1", ":8080", false},
		{"[::1]:80/p", "https", "[::1]", ":80/p", false},
		{"example.com/path", "https", "example.com", "/path", false},
	} {
		scheme, host, rest, explicit := splitTarget(tt.in)
		if scheme != tt.scheme || host != tt.host || rest != tt.rest || explicit != tt.explicit {
			t.Errorf("splitTarget(%q) = %q %q %q %v, want %q %q %q %v", tt.in, scheme, host, rest, explicit,
				tt.scheme, tt.host, tt.rest, tt.explicit)
		}
	}
}

func TestTargetRowsShowSchemeAndHost(t *testing.T) {
	app := start(t, tempConfig(t))
	if !app.Exists("id:target-empty") {
		t.Fatal("no empty state")
	}
	paste(app, "a.com\nhttp://b.com\nhttps://c.com:8443/x\n10.0.0.1")
	if app.Exists("id:target-empty") {
		t.Error("empty state with servers")
	}
	for i, want := range []string{"HTTPS", "HTTP", "HTTPS", "HTTP"} {
		if got := textsOf(app.Find("id:scheme-" + string(rune('0'+i)))); got != want {
			t.Errorf("scheme-%d = %q, want %q", i, got, want)
		}
	}
	if got := app.Find("id:host-2").Text; got != "c.com" {
		t.Errorf("host-2 = %q", got)
	}
	if got := app.Find("id:rest-2").Text; got != ":8443/x" {
		t.Errorf("rest-2 = %q", got)
	}
	if got := textsOf(app.Find("id:target-badge")); got != "4" {
		t.Errorf("badge = %q", got)
	}
	// A scheme the user did not type says which one is used.
	if got := app.Find("id:scheme-0").Props.Label; got != "HTTPS: no scheme given, https is used" {
		t.Errorf("implicit label = %q", got)
	}
	if got := app.Find("id:scheme-1").Props.Label; got != "HTTP" {
		t.Errorf("explicit label = %q", got)
	}
	app.Press("id:remove-1")
	if got := textsOf(app.Find("id:target-badge")); got != "3" {
		t.Errorf("badge after remove = %q", got)
	}
	app.Press("id:clear")
	app.Find("id:target-empty")
}

func TestTargetRowTooltipShowsTheWholeTarget(t *testing.T) {
	app := start(t, tempConfig(t))
	paste(app, "https://c.com:8443/x")
	app.Hover("id:host-0")
	app.WaitFor("text:https://c.com:8443/x", time.Second)
}

// TestLongPathKeepsHostWhole checks that a long path is cut before the
// host is.
func TestLongPathKeepsHostWhole(t *testing.T) {
	app := start(t, tempConfig(t))
	paste(app, "https://www.laposte.fr\nhttps://www.laposte.fr/espace-client/connexion/un/chemin/tres/long/qui/deborde/de/la/ligne")
	app.Settle()
	short := app.Find("id:host-0").WindowFrame().Size.Width
	long := app.Find("id:host-1").WindowFrame().Size.Width
	if d := short - long; d > 1 || d < -1 {
		t.Errorf("host is %v wide beside a long path, %v alone: want the same", long, short)
	}
}

// TestTargetRowMasksCredentials checks that a target's user and password
// show neither in its row nor in its tooltip.
func TestTargetRowMasksCredentials(t *testing.T) {
	app := start(t, tempConfig(t))
	paste(app, "https://alice:secret@c.com/x")
	app.Settle()
	row := textsOf(app.Find("id:host-0")) + textsOf(app.Find("id:rest-0"))
	if strings.Contains(row, "alice") || strings.Contains(row, "secret") || !strings.Contains(row, "***@c.com") {
		t.Errorf("row = %q, want the credentials masked", row)
	}
	app.Hover("id:host-0")
	app.WaitFor("text:https://***@c.com/x", time.Second)
}

// TestSiteURLHasNoCredentials checks that the address a link opens carries
// no user and password, masked or not.
func TestSiteURLHasNoCredentials(t *testing.T) {
	for _, r := range []*checker.Result{
		{Target: "https://***@c.com/x", EffectiveURL: "https://***@c.com/x"},
		{Target: "https://***@c.com/x"},
	} {
		if got := siteURL(r); got != "https://c.com/x" {
			t.Errorf("siteURL = %q, want https://c.com/x", got)
		}
	}
}

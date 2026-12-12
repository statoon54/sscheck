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
	app.Find("text:https://www.univ-lille.fr")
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

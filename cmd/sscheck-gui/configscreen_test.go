package main

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"

	"github.com/statoon54/sscheck/internal/config"
)

// openConfig starts the app on the Configuration screen.
func openConfig(t *testing.T, path string) *nsgotest.App {
	t.Helper()
	app := start(t, path)
	app.Press("id:nav-config")
	return app
}

func setNumber(app *nsgotest.App, id, v string) {
	app.Clear("id:" + id)
	app.Type("id:"+id, v)
	app.Submit("id:" + id)
}

// numberText is what the number input id shows.
func numberText(app *nsgotest.App, id string) string {
	return app.Find("id:" + id + " >> role:spinbutton").Text
}

func mustLoad(t *testing.T, path string) config.Config {
	t.Helper()
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSaveWritesConfig(t *testing.T) {
	path := tempConfig(t)
	app := openConfig(t, path)
	setNumber(app, "cfg-workers", "20")
	app.Press("id:cfg-method")
	app.Press("role:option GET")
	app.Press("id:cfg-save")
	app.WaitFor("text:Configuration saved", 5*time.Second)
	if c := mustLoad(t, path); c.Workers != 20 || c.Method != "GET" {
		t.Errorf("saved %d/%s, want 20/GET", c.Workers, c.Method)
	}
	if app.Exists("id:cfg-dirty") {
		t.Error("still dirty after saving")
	}
	app.Find("id:cfg-path")
}

func TestDirtyIndicator(t *testing.T) {
	app := openConfig(t, tempConfig(t))
	if app.Exists("id:cfg-dirty") || app.Exists("id:nav-config-dirty") {
		t.Fatal("dirty before any edit")
	}
	setNumber(app, "cfg-workers", "20")
	app.Find("id:cfg-dirty")
	app.Find("id:nav-config-dirty")
	// The edit survives a visit to another screen.
	app.Press("id:nav-import")
	app.Find("id:nav-config-dirty")
	app.Press("id:nav-config")
	app.Find("id:cfg-dirty")
	if got := numberText(app, "cfg-workers"); got != "20" {
		t.Errorf("workers = %q after coming back", got)
	}
}

func TestValidationBlocksSave(t *testing.T) {
	path := tempConfig(t)
	writeConfig(t, path, "workers: 5\nmethod: HEAD\ntimeout: 10\ntheme: system\n")
	app := openConfig(t, path)
	app.WaitFor("text:/Workers/", time.Second)
	setNumber(app, "cfg-workers", "0")
	app.Press("id:cfg-save")
	if got := app.Find("id:cfg-error-workers").Text; got != "Must be between 1 and 100" {
		t.Errorf("error = %q", got)
	}
	if c := mustLoad(t, path); c.Workers != 5 {
		t.Errorf("workers = %d, file must be unchanged", c.Workers)
	}
	if app.Exists("text:Configuration saved") {
		t.Error("saved message after a refused save")
	}
}

func TestDefaultsFillsFormOnly(t *testing.T) {
	path := tempConfig(t)
	writeConfig(t, path, "workers: 5\nmethod: POST\ntimeout: 30\ntheme: system\n")
	app := openConfig(t, path)
	app.WaitUntil(5*time.Second, func() bool { return numberText(app, "cfg-workers") == "5" })
	if app.Exists("id:cfg-dirty") {
		t.Fatal("dirty before any edit")
	}
	app.Press("id:cfg-defaults")
	if got := numberText(app, "cfg-workers"); got != "10" {
		t.Errorf("workers = %q, want the default 10", got)
	}
	if got := numberText(app, "cfg-timeout"); got != "10" {
		t.Errorf("timeout = %q, want the default 10", got)
	}
	app.Find("id:cfg-dirty")
	if c := mustLoad(t, path); c.Workers != 5 || c.Method != "POST" {
		t.Errorf("file changed: %+v", c)
	}
}

func TestSaveErrorShown(t *testing.T) {
	dir := t.TempDir()
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })     //nolint:errcheck // cleanup
	if f, err := os.CreateTemp(ro, "x"); err == nil { // running as root: cannot test
		_ = f.Close() //nolint:errcheck // probe
		t.Skip("directory is writable despite its mode")
	}
	app := openConfig(t, filepath.Join(ro, "sub", "config.yaml"))
	setNumber(app, "cfg-workers", "20")
	app.Press("id:cfg-save")
	app.WaitFor("id:cfg-save-error", 5*time.Second)
	if app.Exists("text:Configuration saved") {
		t.Error("saved message after a failed write")
	}
	app.Find("id:cfg-dirty") // the saved configuration is unchanged
	if got := app.Find("id:config-summary").Text; got != "10 workers · GET · 10 s" {
		t.Errorf("sidebar summary = %q, saved configuration changed", got)
	}
}

func TestRedirectCheckToggleSaves(t *testing.T) {
	path := tempConfig(t)
	app := openConfig(t, path)
	app.Press("id:cfg-redirect-check")
	app.Press("id:cfg-save")
	app.WaitFor("text:Configuration saved", 5*time.Second)
	if mustLoad(t, path).RedirectCheck {
		t.Error("redirect_check still true after switching it off")
	}
}

func TestHSTSPreloadToggleSaves(t *testing.T) {
	path := tempConfig(t)
	app := openConfig(t, path)
	app.Find("text:Off by default. When on, each scanned domain is sent to hstspreload.org, a third party.")
	app.Press("id:cfg-hsts-preload")
	app.Press("id:cfg-save")
	app.WaitFor("text:Configuration saved", 5*time.Second)
	if !mustLoad(t, path).HSTSPreloadCheck {
		t.Error("hsts_preload_check still false after switching it on")
	}
}

func TestHeadersEditable(t *testing.T) {
	path := tempConfig(t)
	app := openConfig(t, path)
	app.Press("id:cfg-header-add")
	app.Type("id:cfg-header-name-0", "X-Test")
	app.Type("id:cfg-header-value-0", "1")
	app.Press("id:cfg-save")
	app.WaitFor("text:Configuration saved", 5*time.Second)
	if h := mustLoad(t, path).Headers; h["X-Test"] != "1" || len(h) != 1 {
		t.Errorf("headers = %v", h)
	}
	app.Press("id:cfg-header-remove-0")
	if app.Exists("id:cfg-header-name-0") {
		t.Error("row still shown after removal")
	}
	app.Press("id:cfg-save")
	app.WaitFor("text:Configuration saved", 5*time.Second)
	if h := mustLoad(t, path).Headers; len(h) != 0 {
		t.Errorf("headers = %v, want none", h)
	}
}

func TestEmptyHeaderNameRefused(t *testing.T) {
	path := tempConfig(t)
	app := openConfig(t, path)
	app.Press("id:cfg-header-add")
	app.Type("id:cfg-header-value-0", "1")
	app.Press("id:cfg-save")
	app.Find("id:cfg-error-headers")
}

func TestThemeSelectorSavesThemeOnly(t *testing.T) {
	path := tempConfig(t)
	app := openConfig(t, path)
	setNumber(app, "cfg-workers", "20")
	app.Press("id:cfg-theme-dark")
	app.WaitUntil(5*time.Second, func() bool { return mustLoad(t, path).Theme == "dark" })
	if c := mustLoad(t, path); c.Workers != 10 {
		t.Errorf("workers = %d, the unsaved edit was written", c.Workers)
	}
	app.Find("id:cfg-dirty")
	if got := numberText(app, "cfg-workers"); got != "20" {
		t.Errorf("edit lost: workers = %q", got)
	}
	app.Press("id:cfg-save")
	app.WaitFor("text:Configuration saved", 5*time.Second)
	if c := mustLoad(t, path); c.Workers != 20 || c.Theme != "dark" {
		t.Errorf("saved %d/%s, want 20/dark", c.Workers, c.Theme)
	}
}

func TestSavesAreSerialized(t *testing.T) {
	path := tempConfig(t)
	var s *State
	deps := Deps{ConfigPath: path, Scan: fakeScan, Now: time.Now}
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		s = NewState(cx, deps)
		return core.View{}
	})
	var done atomic.Int32
	app.Post(func() {
		s.LoadErr.Set("stale")
		for w := 1; w <= 8; w++ {
			c := config.Default()
			c.Workers = w
			s.SaveConfig(c, func(error) { done.Add(1) })
		}
	})
	app.WaitUntil(5*time.Second, func() bool { return done.Load() == 8 })
	if c := mustLoad(t, path); c.Workers != 8 {
		t.Errorf("file holds %d workers, want the last asked, 8", c.Workers)
	}
	app.Post(func() {
		if got := s.Saved.GetUntracked().Workers; got != 8 {
			t.Errorf("Saved holds %d workers, want 8", got)
		}
		if got := s.LoadErr.GetUntracked(); got != "" {
			t.Errorf("LoadErr = %q after a save, want it cleared", got)
		}
	})
	app.Settle()
}

// rawState runs NewState alone, to drive it from the engine's goroutine.
func rawState(t *testing.T, path string) (*nsgotest.App, *State) {
	t.Helper()
	var s *State
	load, read := trackedLoad()
	deps := Deps{ConfigPath: path, Scan: fakeScan, Now: time.Now, Load: load}
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		s = NewState(cx, deps)
		return core.View{}
	})
	// The file read, as a user would wait for the window to show it.
	app.WaitUntil(5*time.Second, read.Load)
	app.Settle()
	return app, s
}

// TestFormSaveAndThemeKeepBoth fires a form save and a theme change back to
// back, in both orders: the file and Saved end with the form's edits and
// the new theme.
func TestFormSaveAndThemeKeepBoth(t *testing.T) {
	for _, tc := range []struct {
		name string
		do   func(s *State)
	}{
		{"save then theme", func(s *State) { s.Form.Save(); s.SetTheme("dark") }},
		{"theme then save", func(s *State) { s.SetTheme("dark"); s.Form.Save() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := tempConfig(t)
			app, s := rawState(t, path)
			app.Post(func() {
				s.Form.edit(func(c *config.Config) { c.Workers = 20 })
				tc.do(s)
			})
			app.WaitUntil(5*time.Second, func() bool {
				c, err := config.Load(path)
				return err == nil && c.Workers == 20 && c.Theme == "dark"
			})
			// The file is written before the write's answer reaches the
			// engine: wait for the queue to drain too.
			app.WaitUntil(5*time.Second, func() bool {
				var idle bool
				app.Post(func() { idle = !s.writing && len(s.queue) == 0 })
				app.Settle()
				return idle
			})
			app.Post(func() {
				if c := s.Saved.GetUntracked(); c.Workers != 20 || c.Theme != "dark" {
					t.Errorf("Saved = %d/%s, want 20/dark", c.Workers, c.Theme)
				}
				if s.Form.Dirty.Get() {
					t.Error("form dirty after both saves")
				}
				if got := s.Form.cfg.GetUntracked().Workers; got != 20 {
					t.Errorf("form workers = %d, the edit was lost", got)
				}
			})
			app.Settle()
		})
	}
}

func TestValidationMessageInFrench(t *testing.T) {
	deps := Deps{ConfigPath: tempConfig(t), Scan: fakeScan, Now: time.Now}
	app := nsgotest.Start(t, NewRoot(deps), nsgotest.Size(1100, 720),
		nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: "fr-FR"}))
	app.Press("id:nav-config")
	setNumber(app, "cfg-workers", "0")
	app.Press("id:cfg-save")
	if got := app.Find("id:cfg-error-workers").Text; got != "Entre 1 et 100" {
		t.Errorf("error = %q", got)
	}
}

// TestSaveErrorKeepsExistingFile fails to write over a valid file: it stays
// as it was.
func TestSaveErrorKeepsExistingFile(t *testing.T) {
	ro := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(ro, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(ro, "config.yaml")
	const body = "workers: 5\nmethod: HEAD\ntimeout: 10\ntheme: system\n"
	writeConfig(t, path, body)
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) }) //nolint:errcheck // cleanup
	if f, err := os.CreateTemp(ro, "x"); err == nil {
		_ = f.Close() //nolint:errcheck // probe
		t.Skip("directory is writable despite its mode (root or Windows)")
	}
	app := openConfig(t, path)
	app.WaitUntil(5*time.Second, func() bool { return numberText(app, "cfg-workers") == "5" })
	setNumber(app, "cfg-workers", "20")
	app.Press("id:cfg-save")
	app.WaitFor("id:cfg-save-error", 5*time.Second)
	got, err := os.ReadFile(path)
	if err != nil || string(got) != body {
		t.Errorf("file = %q, %v; want it unchanged", got, err)
	}
}

// TestEditDuringSaveStaysDirty keeps an edit made while the save is written.
func TestEditDuringSaveStaysDirty(t *testing.T) {
	path := tempConfig(t)
	app, s := rawState(t, path)
	app.Post(func() {
		s.Form.edit(func(c *config.Config) { c.Workers = 20 })
		s.Form.Save()
		s.Form.edit(func(c *config.Config) { c.Workers = 30 })
	})
	app.WaitUntil(5*time.Second, func() bool { return mustLoad(t, path).Workers == 20 })
	app.Settle()
	app.Post(func() {
		if !s.Form.Dirty.Get() || s.Form.cfg.GetUntracked().Workers != 30 {
			t.Errorf("dirty = %v, workers = %d: the later edit was lost", s.Form.Dirty.Get(), s.Form.cfg.GetUntracked().Workers)
		}
	})
	app.Settle()
}

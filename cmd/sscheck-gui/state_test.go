package main

import (
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"

	"github.com/statoon54/sscheck/internal/config"
)

// startWith runs the app on a desktop in English over deps.
func startWith(t *testing.T, deps Deps) *nsgotest.App {
	t.Helper()
	return nsgotest.Start(t, NewRoot(deps), nsgotest.Size(1100, 720),
		nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: "en-US"}))
}

// trackedLoad is config.Load and what says it has answered.
func trackedLoad() (func(string) (config.Config, error), *atomic.Bool) {
	var read atomic.Bool
	return func(p string) (config.Config, error) {
		defer read.Store(true)
		return config.Load(p)
	}, &read
}

// gatedSave is config.Save whose first call waits for release to be closed.
func gatedSave(release <-chan struct{}) func(string, config.Config) error {
	var calls atomic.Int32
	return func(path string, c config.Config) error {
		if calls.Add(1) == 1 {
			<-release
		}
		return config.Save(path, c)
	}
}

// TestSaveSurvivesLeavingScreen leaves the Configuration screen while its
// save is being written: the save still lands in Saved, and later saves are
// written.
func TestSaveSurvivesLeavingScreen(t *testing.T) {
	path := tempConfig(t)
	release := make(chan struct{})
	load, read := trackedLoad()
	app := startWith(t, Deps{ConfigPath: path, Scan: fakeScan, Now: time.Now, Load: load, Save: gatedSave(release)})
	app.WaitUntil(5*time.Second, read.Load)
	app.Settle()
	app.Press("id:nav-config")
	setNumber(app, "cfg-workers", "20")
	app.Press("id:cfg-save")
	app.Press("id:nav-import")
	close(release)
	app.WaitUntil(5*time.Second, func() bool { return app.Find("id:config-summary").Text == "20 workers · HEAD · 10 s" })

	app.Press("id:nav-config")
	setNumber(app, "cfg-workers", "30")
	app.Press("id:cfg-save")
	app.WaitFor("text:Configuration saved", 5*time.Second)
	if c := mustLoad(t, path); c.Workers != 30 {
		t.Errorf("file holds %d workers, want 30", c.Workers)
	}
	app.WaitUntil(time.Second, func() bool { return app.Find("id:config-summary").Text == "30 workers · HEAD · 10 s" })
}

// TestThemeSaveSurvivesLeavingScreen chooses a theme on the Configuration
// screen and leaves it before the write returns.
func TestThemeSaveSurvivesLeavingScreen(t *testing.T) {
	path := tempConfig(t)
	release := make(chan struct{})
	load, read := trackedLoad()
	app := startWith(t, Deps{ConfigPath: path, Scan: fakeScan, Now: time.Now, Load: load, Save: gatedSave(release)})
	app.WaitUntil(5*time.Second, read.Load)
	app.Settle()
	app.Press("id:nav-config")
	app.Press("id:cfg-theme-dark")
	app.Press("id:nav-import")
	close(release)
	app.WaitUntil(5*time.Second, func() bool { return mustLoad(t, path).Theme == "dark" })
	app.Press("id:theme-light")
	app.WaitUntil(5*time.Second, func() bool { return mustLoad(t, path).Theme == "light" })
	app.Settle()
	if app.Appearance != core.AppearanceLight {
		t.Errorf("appearance = %v, want light", app.Appearance)
	}
}

// TestImportReadSurvivesLeavingScreen leaves the Import screen while the
// picked file is read: its servers are still added.
func TestImportReadSurvivesLeavingScreen(t *testing.T) {
	app := start(t, tempConfig(t))
	release := make(chan struct{})
	app.PickFiles = func(nsgotest.FilePick) []core.File {
		return []core.File{{Name: "list.txt", Opener: func() (io.ReadCloser, error) {
			<-release
			return io.NopCloser(strings.NewReader("a.com\nb.com\n")), nil
		}}}
	}
	app.Press("id:open-file")
	app.Press("id:nav-config")
	close(release)
	app.Press("id:nav-import")
	app.WaitFor("text:b.com", 5*time.Second)
	if got := count(app); got != "2 servers · 0 duplicates ignored" {
		t.Errorf("count = %q", got)
	}
}

// TestThemeKeepsBrokenConfigFile chooses a theme while the config file
// could not be read: the theme shows but the file is not overwritten and
// the error stays; an explicit save on the Configuration screen may still
// replace the file.
func TestThemeKeepsBrokenConfigFile(t *testing.T) {
	path := tempConfig(t)
	const body = "cookie: secret\nworkers: [\n"
	writeConfig(t, path, body)
	app := start(t, path)
	app.WaitFor("id:config-error", 5*time.Second)
	app.Press("id:theme-dark")
	app.Settle()
	if app.Appearance != core.AppearanceDark {
		t.Errorf("appearance = %v, want dark", app.Appearance)
	}
	time.Sleep(100 * time.Millisecond)
	app.Settle()
	if got, _ := os.ReadFile(path); string(got) != body { //nolint:errcheck // compared below
		t.Errorf("file = %q, want it untouched", got)
	}
	app.Find("id:config-error")

	app.Press("id:nav-config")
	app.Press("id:cfg-save")
	app.WaitFor("text:Configuration saved", 5*time.Second)
	if c := mustLoad(t, path); c.Theme != "dark" {
		t.Errorf("explicit save wrote theme %q, want the one shown, dark", c.Theme)
	}
	if app.Exists("id:config-error") {
		t.Error("load error still shown after an explicit save")
	}
}

// TestThemeBeforeLoadIsNotSaved chooses a theme before the config file is
// read: nothing is written over it.
func TestThemeBeforeLoadIsNotSaved(t *testing.T) {
	path := tempConfig(t)
	const body = "cookie: secret\nworkers: 7\n"
	writeConfig(t, path, body)
	release := make(chan struct{})
	var read atomic.Bool
	var s *State
	deps := Deps{ConfigPath: path, Scan: fakeScan, Now: time.Now,
		Load: func(p string) (config.Config, error) {
			<-release
			defer read.Store(true)
			return config.Load(p)
		}}
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		s = NewState(cx, deps)
		return core.View{}
	})
	app.Post(func() {
		s.SetTheme("dark")
		if s.writing || len(s.queue) > 0 {
			t.Error("theme saved before the config file was read")
		}
		if got := s.Theme.GetUntracked(); got != "dark" {
			t.Errorf("Theme = %q, want dark shown", got)
		}
	})
	app.Settle()
	close(release)
	app.WaitUntil(5*time.Second, read.Load)
	app.Settle()
	app.Post(func() {
		if w := s.Saved.GetUntracked().Workers; w != 7 {
			t.Errorf("Saved holds %d workers, want the file's 7", w)
		}
	})
	app.Settle()
	if got, _ := os.ReadFile(path); string(got) != body { //nolint:errcheck // compared here
		t.Errorf("file = %q, want it untouched", got)
	}
	// Once read, the theme is saved over the file's other fields.
	app.Post(func() { s.SetTheme("light") })
	app.WaitUntil(5*time.Second, func() bool { return mustLoad(t, path).Theme == "light" })
	if c := mustLoad(t, path); c.Cookie != "secret" || c.Workers != 7 {
		t.Errorf("file = %+v, other fields lost", c)
	}
}

// TestInvalidConfigFileIsReported reads a file that parses but holds an
// invalid value: the error shows and the defaults are used.
func TestInvalidConfigFileIsReported(t *testing.T) {
	path := tempConfig(t)
	writeConfig(t, path, "workers: 0\n")
	app := start(t, path)
	app.WaitFor("id:config-error", 5*time.Second)
	if got := app.Find("id:config-error").Children[0].Text; !strings.Contains(got, "workers") {
		t.Errorf("error = %q, want it to name workers", got)
	}
	if got := app.Find("id:config-summary").Text; got != "10 workers · HEAD · 10 s" {
		t.Errorf("summary = %q, want the defaults", got)
	}
}

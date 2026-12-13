package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/nsgo-dev/nsgo" // runs the test host under nsgo test -target
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"

	"github.com/statoon54/sscheck/internal/checker"
	"github.com/statoon54/sscheck/internal/config"
)

// TestMain hands the main thread to the platform under nsgo test -target.
func TestMain(m *testing.M) { nsgotest.Main(m) }

// fakeScan stands in for the network scan: it answers nothing.
func fakeScan(context.Context, []string, checker.Options, func(int, int, *checker.Result)) []*checker.Result {
	return nil
}

// start runs the app on a desktop in English with its config file at path,
// once the file was read.
func start(t *testing.T, path string) *nsgotest.App {
	t.Helper()
	load, read := trackedLoad()
	app := startWith(t, Deps{ConfigPath: path, Scan: fakeScan, Now: time.Now, Load: load})
	app.WaitUntil(5*time.Second, read.Load)
	app.Settle()
	return app
}

func tempConfig(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "config.yaml")
}

func writeConfig(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSidebarNavigates(t *testing.T) {
	app := start(t, tempConfig(t))
	for _, tc := range []struct{ nav, title string }{
		{"nav-config", "Configuration"},
		{"nav-results", "Results"},
		{"nav-summary", "Summary"},
		{"nav-import", "Import servers"},
	} {
		app.Press("id:" + tc.nav)
		if got := app.Find("id:page-title").Text; got != tc.title {
			t.Errorf("after %s the title is %q, want %q", tc.nav, got, tc.title)
		}
	}
}

func TestThemeToggleSavesConfig(t *testing.T) {
	path := tempConfig(t)
	app := start(t, path)
	app.Press("id:theme-dark")
	app.WaitUntil(5*time.Second, func() bool {
		c, err := config.Load(path)
		return err == nil && c.Theme == "dark"
	})
	app.Settle()
	if app.Appearance != core.AppearanceDark {
		t.Errorf("appearance after Dark = %v, want dark", app.Appearance)
	}
	app.Press("id:theme-light")
	app.WaitUntil(5*time.Second, func() bool {
		c, err := config.Load(path)
		return err == nil && c.Theme == "light"
	})
	app.Settle()
	if app.Appearance != core.AppearanceLight {
		t.Errorf("appearance after Light = %v, want light", app.Appearance)
	}
}

func TestThemeSaveErrorIsShown(t *testing.T) {
	// The file reads, but writing it fails.
	load, read := trackedLoad()
	app := startWith(t, Deps{ConfigPath: tempConfig(t), Scan: fakeScan, Now: time.Now, Load: load,
		Save: func(string, config.Config) error { return errors.New("disk full") }})
	app.WaitUntil(5*time.Second, read.Load)
	app.Settle()
	app.Press("id:theme-dark")
	app.WaitFor("id:save-error", 5*time.Second)
	if app.Appearance == core.AppearanceDark {
		t.Error("the dark theme stays applied though it was not saved")
	}
}

func TestStartsWithSavedConfig(t *testing.T) {
	path := tempConfig(t)
	writeConfig(t, path, "workers: 42\n")
	app := start(t, path)
	app.WaitFor("text:42 workers", 5*time.Second)
}

func TestBrokenConfigShowsError(t *testing.T) {
	path := tempConfig(t)
	writeConfig(t, path, "workers: [\n")
	app := start(t, path)
	app.WaitFor("id:config-error", 5*time.Second)
	def := config.Default()
	app.WaitFor(fmt.Sprintf("text:%d workers", def.Workers), time.Second)
	// The app stays usable: navigation works.
	app.Press("id:nav-config")
	if got := app.Find("id:page-title").Text; got != "Configuration" {
		t.Errorf("title = %q, want Configuration", got)
	}
}

// TestThemeContrast checks that text stays readable (at least 4.5:1) on the
// surfaces it is drawn on, in both embedded themes.
func TestThemeContrast(t *testing.T) {
	th := appTheme()
	for name, p := range map[string]core.Palette{"light": th.Light, "dark": th.Dark} {
		pairs := []struct{ fg, bg string }{
			{"text", "background"}, {"textMuted", "background"},
			{"text", "inset"}, {"textMuted", "inset"},
			{"accentText", "accent"}, {"selfg", "sel"},
			{"okfg", "okbg"}, {"warnfg", "warnbg"}, {"midfg", "midbg"},
			{"danger", "background"}, {"bg", "err"},
		}
		for _, pair := range pairs {
			fg, ok1 := p.Color(pair.fg)
			bg, ok2 := p.Color(pair.bg)
			if !ok1 || !ok2 {
				t.Errorf("%s: missing %s or %s", name, pair.fg, pair.bg)
				continue
			}
			if r := contrast(fg, bg); r < 4.5 {
				t.Errorf("%s: %s on %s contrast %.2f < 4.5", name, pair.fg, pair.bg, r)
			}
		}
	}
}

func contrast(a, b core.Color) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

func luminance(c core.Color) float64 {
	ch := func(shift uint) float64 {
		v := float64((uint32(c)>>shift)&0xff) / 255
		if v <= 0.03928 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(24) + 0.7152*ch(16) + 0.0722*ch(8)
}

func TestVersionText(t *testing.T) {
	for _, tc := range []struct {
		info core.AppInfo
		want string
	}{
		{core.AppInfo{Version: "1.10.0"}, "v1.10.0"},
		{core.AppInfo{Version: "0.0.0"}, "dev"},
		{core.AppInfo{}, "dev"},
	} {
		if got := versionText(tc.info, "dev"); got != tc.want {
			t.Errorf("versionText(%q) = %q, want %q", tc.info.Version, got, tc.want)
		}
	}
}

// TestSidebarShowsVersion checks that the brand names the app's version.
func TestSidebarShowsVersion(t *testing.T) {
	app := start(t, tempConfig(t))
	v := app.Find("id:brand >> id:app-version")
	if v.Text != versionText(core.App(), "dev") {
		t.Errorf("version = %q", v.Text)
	}
}

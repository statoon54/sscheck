package main

import (
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func cursorOf(app *nsgotest.App, sel string) core.Cursor {
	app.Hover(sel)
	return app.ActiveCursor().Cursor
}

func TestPressablesShowThePointer(t *testing.T) {
	app := scanned(t)
	check := func(ids ...string) {
		t.Helper()
		for _, id := range ids {
			if got := cursorOf(app, "id:"+id); got != core.CursorPointer {
				t.Errorf("%s: cursor = %v, want pointer", id, got)
			}
		}
	}
	// The sidebar and its theme switch.
	check("nav-import", "nav-config", "nav-results", "nav-summary", "theme-light", "theme-dark")
	app.Press("id:nav-import")
	check("open-file", "clear", "paste-add", "scan", "remove-0")
	app.Press("id:nav-summary")
	check("to-results", "export-xlsx", "attention-0")
	app.Press("id:nav-results")
	check("rescan", "grade-all")
	app.Press("id:nav-config")
	check("cfg-defaults", "cfg-theme-dark", "cfg-header-add")
}

func TestDisabledButtonKeepsTheDefaultCursor(t *testing.T) {
	app := start(t, tempConfig(t))
	if !app.Find("id:scan").Props.Disabled {
		t.Fatal("scan enabled")
	}
	if got := cursorOf(app, "id:scan"); got != core.CursorDefault {
		t.Errorf("disabled scan: cursor = %v, want default", got)
	}
	if got := app.Find("id:scan").Style.Opacity; got >= 1 {
		t.Errorf("disabled scan opacity = %v, want dimmed", got)
	}
	paste(app, "a.com")
	if got := cursorOf(app, "id:scan"); got != core.CursorPointer {
		t.Errorf("enabled scan: cursor = %v, want pointer", got)
	}
}

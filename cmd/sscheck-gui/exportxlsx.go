package main

import (
	"fmt"
	"os"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/statoon54/sscheck/cmd/sscheck-gui/locales"
	"github.com/statoon54/sscheck/internal/checker"
	"github.com/statoon54/sscheck/internal/config"
	"github.com/statoon54/sscheck/internal/export"
)

// canExport says whether there is a finished scan to export and no
// export under way.
func (s *State) canExport() bool {
	return !s.Running.Get() && !s.exporting.Get() && len(s.Results.Get()) > 0
}

// writeExport writes the workbook of results to the file at path, which it
// removes if the write fails.
func writeExport(path string, results []*checker.Result, cfg config.Config, at time.Time) (err error) { //nolint:gocritic // Config is passed by value as export takes it
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create workbook file: %w", err)
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			removeQuietly(path)
		}
	}()
	if err := export.WriteXLSX(f, results, cfg, at); err != nil {
		return fmt.Errorf("write workbook: %w", err)
	}
	return nil
}

// removeQuietly deletes a temporary file; one that stays is the system's
// temporary folder's to clean.
func removeQuietly(path string) { _ = os.Remove(path) } //nolint:errcheck // best effort

// ExportXLSX writes the last scan's workbook to a temporary file off the
// engine, then has the user choose where to save it. Success shows a toast
// and failure a banner; cancelling says nothing. It does nothing without a
// finished scan or while an export is under way.
func (s *State) ExportXLSX(*core.Scope) {
	if s.Running.GetUntracked() || s.exporting.GetUntracked() {
		return
	}
	results := s.Results.GetUntracked()
	if len(results) == 0 {
		return
	}
	// The configuration the scan used, the scan's time in the workbook and
	// now in the suggested name.
	cfg, at, name := s.scanCfg, s.ScanAt.GetUntracked(), export.FileName(s.Deps.Now())
	cx := s.root
	s.exporting.Set(true)
	s.ExportErr.Set("")

	fail := func(err error) {
		s.ExportErr.Set(err.Error())
		s.exporting.Set(false)
	}
	go func() {
		tmp, err := os.CreateTemp("", "sscheck-*.xlsx")
		if err == nil {
			err = tmp.Close()
		}
		if err == nil {
			err = writeExport(tmp.Name(), results, cfg, at)
		}
		cx.Post(func() {
			if err != nil {
				if tmp != nil {
					removeQuietly(tmp.Name())
				}
				fail(err)
				return
			}
			cx.SaveFile(core.SaveOptions{Name: name, Path: tmp.Name()}, func(saved bool, path string, err error) {
				removeQuietly(tmp.Name())
				switch {
				case err != nil:
					fail(err)
				case saved:
					s.exporting.Set(false)
					s.Toaster.Show(ui.ToastContent{Type: ui.ToastSuccess, Title: locales.ExportDone(cx, path)})
				default:
					s.exporting.Set(false)
				}
			})
		})
	}()
}

// exportButton is the button that exports the last scan, the same on the
// Results and the Summary screens.
func exportButton(cx *core.Scope, s *State) core.Node {
	return ui.Button{Style: pointer, TestID: "export-xlsx", Variant: ui.ButtonSecondary, Icon: lucide.Download,
		TextFunc: func() string { return locales.ResExport(cx) },
		Disabled: func() bool { return !s.canExport() },
		OnPress:  func() { s.ExportXLSX(cx) }}
}

// exportErrorBanner shows why the last export failed.
func exportErrorBanner(cx *core.Scope, s *State) core.Node {
	return core.Show{When: func() bool { return s.ExportErr.Get() != "" }, Then: func(cx *core.Scope) core.Node {
		return banner(cx, "export-error", func() string { return locales.ExportError(cx, s.ExportErr.Get()) })
	}}
}

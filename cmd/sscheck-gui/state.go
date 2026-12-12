package main

import (
	"context"
	"reflect"
	"slices"
	"time"

	"github.com/nsgo-dev/nsgo/base/datatable"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/statoon54/sscheck/internal/checker"
	"github.com/statoon54/sscheck/internal/config"
	"github.com/statoon54/sscheck/internal/targets"
)

// ScanFunc scans targets with opts, calling progress as each target is
// done. It runs off the engine's goroutine.
type ScanFunc func(ctx context.Context, targets []string, opts checker.Options, progress func(done, total int, r *checker.Result)) []*checker.Result

// Deps are what the app takes from outside: where its config file is, how
// it scans and what time it is. Tests replace them.
type Deps struct {
	ConfigPath string
	Scan       ScanFunc
	Now        func() time.Time
	// Load and Save read and write the config file, off the engine; nil
	// means config.Load and config.Save.
	Load func(path string) (config.Config, error)
	Save func(path string, c config.Config) error
}

// Pages of the sidebar, as State.Page names them.
const (
	pageImport  = "import"
	pageConfig  = "config"
	pageResults = "results"
	pageSummary = "summary"
)

// State is what the app's screens share, kept at the root.
type State struct {
	Deps Deps

	// Targets are the servers to scan, keyed by themselves.
	Targets *core.Collection[string, string]
	// Duplicates counts the duplicates ignored while filling the current
	// list; Clear resets it.
	Duplicates *core.Signal[int]
	// Saved is the configuration as written in the config file; scans use it.
	Saved *core.Signal[config.Config]
	// LoadErr is why the config file could not be read at start, or "".
	LoadErr *core.Signal[string]
	// SaveErr is why the last quick save (the theme selector) failed, or "".
	SaveErr *core.Signal[string]

	Results *core.Signal[[]*checker.Result]
	Running *core.Signal[bool]
	Done    *core.Signal[int]
	Total   *core.Signal[int]
	Failed  *core.Signal[int]
	// ScanAt is when the last scan started.
	ScanAt *core.Signal[time.Time]
	// scanCfg is the configuration the last scan used, which its export
	// reports.
	scanCfg config.Config

	// Page is the screen shown: import, config, results or summary.
	Page *core.Signal[string]
	// Row is the index in Results of the site selected on the Results
	// screen, -1 for none.
	Row *core.Signal[int]
	// Query, Grade and Sort are how the Results table is filtered and
	// sorted: text to find in the site, a grade filter (see gradeFilters)
	// and the column sorted by. They last while the app runs.
	Query *core.Signal[string]
	Grade *core.Signal[string]
	Sort  *core.Signal[datatable.Sort]

	// ImportErr is why the last import failed, or "". It lives here so
	// that a file read that ends after the Import screen was left still
	// says so on return.
	ImportErr *core.Signal[string]

	// ExportErr is why the last Excel export failed, or "".
	ExportErr *core.Signal[string]
	// Toaster shows the toasts, such as a finished export's.
	Toaster *ui.Toaster

	// Theme is the theme the selectors show: the saved one, or the one just
	// pressed while it is being saved.
	Theme *core.Signal[string]
	// Form is the configuration screen's edited copy of Saved.
	Form *ConfigForm

	// root is the app's scope, which outlives the screens: scans report
	// to it, so leaving the Results screen does not lose them.
	root *core.Scope
	// cancel ends the running scan's context; NewState has the app's
	// disposal call it.
	cancel context.CancelFunc

	// exporting says an Excel export is under way, during which the
	// export buttons are disabled.
	exporting *core.Signal[bool]

	// saved records a SaveConfig success, after which the initial load's
	// answer, if it comes later, is stale.
	saved bool
	// loaded says Saved is what the config file holds: the file was read
	// and valid, or a save wrote it. Until then a theme choice is shown but
	// not saved, so as not to write defaults over the user's file.
	loaded bool
	// queue holds the saves waiting for the one being written, in the order
	// they were asked; writing says one is being written.
	queue   []saveRequest
	writing bool
	// requested is the last configuration asked to be saved, which the
	// writes in flight will leave as Saved.
	requested config.Config
}

// saveRequest is a SaveConfig call waiting its turn.
type saveRequest struct {
	c    config.Config
	done func(error)
}

// NewState makes the shared state under cx and starts reading the config
// file off the engine; until it answers, Saved holds config.Default().
func NewState(cx *core.Scope, d Deps) *State {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Load == nil {
		d.Load = config.Load
	}
	if d.Save == nil {
		d.Save = config.Save
	}
	s := &State{
		Deps:       d,
		root:       cx,
		Targets:    core.NewCollection(cx, func(t string) string { return t }, nil),
		Duplicates: core.NewSignal(cx, 0),
		Saved:      core.NewSignalFunc(cx, config.Default(), configEqual),
		LoadErr:    core.NewSignal(cx, ""),
		SaveErr:    core.NewSignal(cx, ""),
		Results:    core.NewSignalFunc[[]*checker.Result](cx, nil, nil),
		Running:    core.NewSignal(cx, false),
		Done:       core.NewSignal(cx, 0),
		Total:      core.NewSignal(cx, 0),
		Failed:     core.NewSignal(cx, 0),
		ScanAt:     core.NewSignal(cx, time.Time{}),
		Page:       core.NewSignal(cx, pageImport),
		Row:        core.NewSignal(cx, -1),
		Query:      core.NewSignal(cx, ""),
		Grade:      core.NewSignal(cx, ""),
		Sort:       core.NewSignal(cx, datatable.Sort{}),
		ImportErr:  core.NewSignal(cx, ""),
		ExportErr:  core.NewSignal(cx, ""),
		exporting:  core.NewSignal(cx, false),
		Toaster:    ui.NewToaster(cx),
		Theme:      core.NewSignal(cx, config.Default().Theme),
	}
	cx.Cleanup(func() {
		if s.cancel != nil {
			s.cancel()
		}
	})
	s.Form = newConfigForm(cx, s)
	path := d.ConfigPath
	go func() {
		c, err := d.Load(path)
		if err == nil {
			err = c.Validate()
		}
		cx.Post(func() {
			if s.saved {
				return
			}
			if err != nil {
				// Saved keeps the defaults, which are not the file's.
				s.LoadErr.Set(err.Error())
				return
			}
			s.loaded = true
			s.Saved.Set(c)
		})
	}()
	return s
}

// SaveConfig writes c to the config file off the engine, then, on the
// engine, makes it Saved if the write succeeded and calls done (which may
// be nil) with the write's error. Saves are written one after the other in
// the order they were asked, so the last one asked is what ends up on disk
// and in Saved. The answer comes through the app's scope, so leaving the
// screen that asked does not lose it.
func (s *State) SaveConfig(c config.Config, done func(error)) { //nolint:gocritic // Config is passed by value as config.Save takes it
	s.requested = c
	s.queue = append(s.queue, saveRequest{c: c, done: done})
	if !s.writing {
		s.writeNext()
	}
}

// Latest is the configuration the saved one is about to become: the last
// one asked to be saved while saves are waiting or being written, else
// Saved. Changes made on top of the configuration start from it, so that
// two saves in a row do not undo each other.
func (s *State) Latest() config.Config {
	if s.writing || len(s.queue) > 0 {
		return s.requested
	}
	return s.Saved.GetUntracked()
}

// writeNext starts writing the oldest waiting save, if any.
func (s *State) writeNext() {
	if len(s.queue) == 0 {
		s.writing = false
		return
	}
	s.writing = true
	req := s.queue[0]
	s.queue = s.queue[1:]
	path, save, cx := s.Deps.ConfigPath, s.Deps.Save, s.root
	go func() {
		err := save(path, req.c)
		cx.Post(func() {
			if err == nil {
				s.saved, s.loaded = true, true
				s.LoadErr.Set("")
				s.Saved.Set(req.c)
			}
			if req.done != nil {
				req.done(err)
			}
			s.writeNext()
		})
	}()
}

// SetTheme shows theme t at once and saves it, leaving the other fields of
// the saved configuration as they are; if the save fails the saved theme
// comes back and SaveErr says why. While the config file is not read, or
// could not be, the theme is shown but not saved: saving it would write
// the defaults over the file. An explicit save of the configuration
// screen writes it then.
func (s *State) SetTheme(t string) {
	cx := s.root
	if !s.loaded || s.LoadErr.GetUntracked() != "" {
		if s.Theme.GetUntracked() != t {
			s.Theme.Set(t)
			applyTheme(cx, t)
		}
		return
	}
	c := s.Latest()
	if c.Theme == t {
		return
	}
	c.Theme = t
	s.Theme.Set(t)
	applyTheme(cx, t)
	s.SaveConfig(c, func(err error) {
		if err != nil {
			s.SaveErr.Set(err.Error())
			// Not saved, so not applied: back to the saved theme.
			saved := s.Saved.GetUntracked().Theme
			s.Theme.Set(saved)
			applyTheme(cx, saved)
			return
		}
		s.SaveErr.Set("")
	})
}

// configEqual compares configurations field by field, headers included.
func configEqual(a, b config.Config) bool { //nolint:gocritic // the signal's equal takes values
	return reflect.DeepEqual(a, b)
}

// AddTargets adds in to the list, keeping its order and ignoring what the
// list already holds, and says how many were added and how many were
// duplicates (of the list or of each other).
func (s *State) AddTargets(in []string) (added, duplicates int) {
	before := s.Targets.Items()
	out, removed := targets.Dedupe(append(slices.Clone(before), in...))
	s.Targets.Replace(out)
	s.Duplicates.Update(func(n int) int { return n + removed })
	return len(out) - len(before), removed
}

// ClearTargets empties the list and forgets the duplicates counted.
func (s *State) ClearTargets() {
	s.Targets.Replace(nil)
	s.Duplicates.Set(0)
}

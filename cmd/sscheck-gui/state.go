package main

import (
	"context"
	"reflect"
	"slices"
	"time"

	"github.com/nsgo-dev/nsgo/core"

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

	// Page is the screen shown: import, config, results or summary.
	Page *core.Signal[string]

	// saved records a SaveConfig success, after which the initial load's
	// answer, if it comes later, is stale.
	saved bool
}

// NewState makes the shared state under cx and starts reading the config
// file off the engine; until it answers, Saved holds config.Default().
func NewState(cx *core.Scope, d Deps) *State {
	if d.Now == nil {
		d.Now = time.Now
	}
	s := &State{
		Deps:       d,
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
	}
	path := d.ConfigPath
	go func() {
		c, err := config.Load(path)
		cx.Post(func() {
			if s.saved {
				return
			}
			if err != nil {
				s.LoadErr.Set(err.Error())
				return
			}
			s.Saved.Set(c)
		})
	}()
	return s
}

// SaveConfig writes c to the config file off the engine, then, on the
// engine, makes it Saved if the write succeeded and calls done (which may
// be nil) with the write's error.
func (s *State) SaveConfig(cx *core.Scope, c config.Config, done func(error)) { //nolint:gocritic // Config is passed by value as config.Save takes it
	path := s.Deps.ConfigPath
	go func() {
		err := config.Save(path, c)
		cx.Post(func() {
			if err == nil {
				s.saved = true
				s.Saved.Set(c)
			}
			if done != nil {
				done(err)
			}
		})
	}()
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

// StartScan starts the scan of the listed targets and shows the results.
// This is a stub until the scan task fills it.
func (s *State) StartScan(*core.Scope) {
	s.Page.Set(pageResults)
}

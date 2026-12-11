package main

import (
	"context"
	"slices"

	"github.com/nsgo-dev/nsgo/core"

	"github.com/statoon54/sscheck/internal/checker"
)

// StartScan scans the listed targets with the saved configuration, off the
// engine, and shows the Results screen. It does nothing while a scan runs.
// Progress and the outcome reach the signals through the app's scope, not
// the caller's, so they survive the caller's screen being left; the scan's
// context ends with the app.
func (s *State) StartScan(*core.Scope) {
	if s.Running.GetUntracked() {
		return
	}
	targets := s.Targets.Items()
	if len(targets) == 0 {
		return
	}
	// The saved or about-to-be-saved configuration, never the form's edits.
	opts := s.Latest().Options()
	cx := s.root

	s.Results.Set(nil)
	s.Row.Set(-1)
	s.Done.Set(0)
	s.Failed.Set(0)
	s.Total.Set(len(targets))
	s.ScanAt.Set(s.Deps.Now())
	s.Running.Set(true)
	s.Page.Set(pageResults)

	ctx, cancel := context.WithCancel(context.Background())
	// Registered on the app's scope whatever scope the caller runs in.
	cx.Run(func() { cx.Cleanup(cancel) })
	scan := s.Deps.Scan
	go func() {
		defer cancel()
		results := scan(ctx, targets, opts, func(_, _ int, r *checker.Result) {
			cx.Post(func() {
				s.Done.Update(func(n int) int { return n + 1 })
				if r != nil && r.Error != "" {
					s.Failed.Update(func(n int) int { return n + 1 })
				}
			})
		})
		cx.Post(func() {
			results = slices.DeleteFunc(slices.Clone(results), func(r *checker.Result) bool { return r == nil })
			failed := 0
			for _, r := range results {
				if r.Error != "" {
					failed++
				}
			}
			// The outcome is what counts, whether or not progress was reported.
			s.Done.Set(s.Total.GetUntracked())
			s.Failed.Set(failed)
			s.Results.Set(results)
			s.Running.Set(false)
		})
	}()
}

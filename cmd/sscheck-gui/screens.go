package main

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/statoon54/sscheck/cmd/sscheck-gui/locales"
)

// The four screens, placeholders showing their title until their own
// tasks fill them.

// ImportScreen imports the servers to scan.
type ImportScreen struct{ S *State }

// Render shows the screen.
func (ImportScreen) Render(cx *core.Scope) core.Node {
	return screenFrame(cx, func() string { return locales.NavImport(cx) })
}

// ConfigScreen edits and saves the scan options.
type ConfigScreen struct{ S *State }

// Render shows the screen.
func (ConfigScreen) Render(cx *core.Scope) core.Node {
	return screenFrame(cx, func() string { return locales.NavConfig(cx) })
}

// ResultsScreen lists the last scan's results.
type ResultsScreen struct{ S *State }

// Render shows the screen.
func (ResultsScreen) Render(cx *core.Scope) core.Node {
	return screenFrame(cx, func() string { return locales.NavResults(cx) })
}

// SummaryScreen sums up the last scan.
type SummaryScreen struct{ S *State }

// Render shows the screen.
func (SummaryScreen) Render(cx *core.Scope) core.Node {
	return screenFrame(cx, func() string { return locales.NavSummary(cx) })
}

// screenFrame is a screen's page: its title (test ID page-title) above
// children, filling the content.
func screenFrame(cx *core.Scope, title func() string, children ...core.Node) core.Node {
	colors := ui.ColorsOf(cx)
	head := core.Text{TestID: "page-title", Role: core.RoleHeader, ContentFunc: title,
		StyleFunc: func() core.Style { return ui.TypeHeading.Merge(core.Style{Color: colors.Text()}) }}
	return core.View{Style: core.Style{FlexGrow: 1, Gap: 16, Padding: core.All(24)},
		Children: append([]core.Node{head}, children...)}
}

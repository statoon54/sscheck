package main

import (
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/statoon54/sscheck/assets/logo"
	"github.com/statoon54/sscheck/cmd/sscheck-gui/locales"
	"github.com/statoon54/sscheck/internal/config"
)

// NewRoot returns the app's main view over d: a sidebar of the four
// screens beside the one chosen.
func NewRoot(d Deps) func(*core.Scope) core.Node {
	return func(cx *core.Scope) core.Node {
		s := NewState(cx, d)
		// The theme shows from the first frame, then follows the saved choice.
		applyTheme(cx, config.Default().Theme)
		// theme is the selector's choice: the saved one, or the one just
		// pressed while it is being saved.
		theme := core.NewSignal(cx, config.Default().Theme)
		cx.Effect(func() {
			t := s.Saved.Get().Theme
			applyTheme(cx, t)
			theme.Set(t)
		})
		setTheme := func(t string) {
			c := s.Saved.GetUntracked()
			if c.Theme == t {
				return
			}
			c.Theme = t
			theme.Set(t)
			applyTheme(cx, t)
			s.SaveConfig(cx, c, func(err error) {
				if err != nil {
					s.SaveErr.Set(err.Error())
					// Not saved, so not applied: back to the saved theme.
					saved := s.Saved.GetUntracked().Theme
					theme.Set(saved)
					applyTheme(cx, saved)
					return
				}
				s.SaveErr.Set("")
			})
		}
		open := core.NewSignal(cx, true)
		return ui.SidebarShell{
			TestID: "shell",
			Open:   open.Get, OnOpenChange: open.Set,
			ToggleLabel: locales.ToggleSidebar(cx), ResizeLabel: locales.ResizeSidebar(cx),
			Sidebar:       []core.Node{brand(cx), navigation(cx, s)},
			SidebarFooter: []core.Node{sidebarFooter(cx, s, theme, setTheme)},
			Content: []core.Node{core.View{Style: core.Style{FlexGrow: 1}, Children: []core.Node{
				problems(cx, s),
				core.Dynamic(func(cx *core.Scope) core.Node { return screenFor(s, s.Page.Get()) }),
			}}},
		}
	}
}

// screenFor is the screen of page.
func screenFor(s *State, page string) core.Node {
	switch page {
	case pageConfig:
		return ConfigScreen{S: s}
	case pageResults:
		return ResultsScreen{S: s}
	case pageSummary:
		return SummaryScreen{S: s}
	default:
		return ImportScreen{S: s}
	}
}

// brand is the sidebar's top: the logo, the app's name and what it does.
func brand(cx *core.Scope) core.Node {
	colors := ui.ColorsOf(cx)
	return core.View{TestID: "brand", Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10,
		Padding: core.Edges{Left: 16, Right: 16, Top: 4, Bottom: 12}, FlexShrink: core.NoShrink},
		Children: []core.Node{
			core.Icon{SVG: core.MustParseSVG(logo.Mark), Style: core.Style{Width: core.Pt(30), Height: core.Pt(30)}},
			core.View{Style: core.Style{FlexShrink: core.Shrink(1)}, Children: []core.Node{
				core.Text{ContentFunc: func() string { return locales.AppName(cx) }, Style: ui.TypeTitle},
				core.Text{ContentFunc: func() string { return locales.AppTagline(cx) }, MaxLines: 1,
					StyleFunc: func() core.Style { return ui.TypeCaption.Merge(core.Style{Color: colors.Muted()}) }},
			}},
		}}
}

// navigation lists the four screens.
func navigation(cx *core.Scope, s *State) core.Node {
	items := []ui.SidebarItem{
		{ID: pageImport, Text: locales.NavImport(cx), Icon: lucide.Download, TestID: "nav-import"},
		{ID: pageConfig, Text: locales.NavConfig(cx), Icon: lucide.Settings, TestID: "nav-config"},
		{ID: pageResults, Text: locales.NavResults(cx), Icon: lucide.ListChecks, TestID: "nav-results"},
		{ID: pageSummary, Text: locales.NavSummary(cx), Icon: lucide.ChartColumn, TestID: "nav-summary"},
	}
	return core.View{Style: core.Style{FlexGrow: 1}, Children: []core.Node{
		ui.Sidebar{TestID: "sidebar", Sections: []ui.SidebarSection{{Items: items}},
			Selected: s.Page.Get, OnSelect: s.Page.Set},
	}}
}

// sidebarFooter shows the saved configuration in short and the light/dark
// selector; "system" selects neither.
func sidebarFooter(cx *core.Scope, s *State, theme *core.Signal[string], setTheme func(string)) core.Node {
	colors := ui.ColorsOf(cx)
	return core.View{Style: core.Style{FlexGrow: 1, Gap: 8, Padding: core.Edges{Left: 12, Right: 12, Top: 8, Bottom: 12}}, Children: []core.Node{
		core.Text{TestID: "config-summary", MaxLines: 1,
			ContentFunc: func() string {
				c := s.Saved.Get()
				return locales.ConfigSummary(cx, c.Workers, strings.ToUpper(c.Method), c.Timeout)
			},
			StyleFunc: func() core.Style { return ui.TypeCaption.Merge(core.Style{Color: colors.Muted()}) }},
		ui.Tabs[string]{TestID: "theme", Variant: ui.TabsSegmented, Equal: true, Size: ui.SizeSmall,
			LabelFunc: func() string { return locales.ThemeLabel(cx) },
			Options: []ui.Option[string]{
				{Value: themeLight, LabelFunc: func() string { return locales.ThemeLight(cx) }, TestID: "theme-light"},
				{Value: themeDark, LabelFunc: func() string { return locales.ThemeDark(cx) }, TestID: "theme-dark"},
			},
			Value: func() string {
				if t := theme.Get(); t == themeLight || t == themeDark {
					return t
				}
				return ""
			},
			OnChange: setTheme},
	}}
}

// problems shows why the config could not be read or the theme saved.
func problems(cx *core.Scope, s *State) core.Node {
	return core.View{Children: []core.Node{
		core.Show{When: func() bool { return s.LoadErr.Get() != "" }, Then: func(cx *core.Scope) core.Node {
			return banner(cx, "config-error", func() string { return locales.ConfigLoadError(cx, s.Deps.ConfigPath, s.LoadErr.Get()) })
		}},
		core.Show{When: func() bool { return s.SaveErr.Get() != "" }, Then: func(cx *core.Scope) core.Node {
			return banner(cx, "save-error", func() string { return locales.ThemeSaveError(cx, s.SaveErr.Get()) })
		}},
	}}
}

// banner is a warning across the content's top.
func banner(cx *core.Scope, testID string, text func() string) core.Node {
	return core.View{TestID: testID, Role: core.RoleAlert,
		StyleFunc: func() core.Style {
			return core.Style{Margin: core.Edges{Left: 24, Right: 24, Top: 12}, Padding: core.All(10),
				CornerRadius: 6, Background: themeColor(cx, "warnbg")}
		},
		Children: []core.Node{core.Text{ContentFunc: text,
			StyleFunc: func() core.Style { return ui.TypeBody.Merge(core.Style{Color: themeColor(cx, "warnfg")}) }}},
	}
}

// themeColor is the theme's color named name (themes/*.yaml) where cx is;
// read in a StyleFunc it follows theme and appearance changes.
func themeColor(cx *core.Scope, name string) core.Color {
	p := cx.Palette()
	c, _ := p.Color(name)
	return c
}

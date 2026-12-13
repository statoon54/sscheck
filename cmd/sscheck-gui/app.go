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
		theme := s.Theme
		cx.Effect(func() {
			t := s.Saved.Get().Theme
			applyTheme(cx, t)
			theme.Set(t)
		})
		setTheme := s.SetTheme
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
			}}, ui.Toasts{Toaster: s.Toaster, CloseLabel: locales.ToastClose(cx), TestID: "toasts"}},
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
				core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6}, Children: []core.Node{
					core.Text{ContentFunc: func() string { return locales.AppName(cx) }, Style: ui.TypeTitle},
					core.Text{TestID: "app-version", MaxLines: 1,
						ContentFunc: func() string { return versionText(core.App(), locales.AppVersionDev(cx)) },
						LabelFunc:   func() string { return locales.AppVersionLabel(cx, versionText(core.App(), locales.AppVersionDev(cx))) },
						StyleFunc: func() core.Style {
							return ui.TypeCaption.Merge(core.Style{Color: colors.Muted(), FontFamily: core.FontMonospace,
								Padding: core.Symmetric(1, 6), CornerRadius: 4, Background: themeColor(cx, "midbg")})
						}},
				}},
				core.Text{ContentFunc: func() string { return locales.AppTagline(cx) }, MaxLines: 1,
					StyleFunc: func() core.Style { return ui.TypeCaption.Merge(core.Style{Color: colors.Muted()}) }},
			}},
		}}
}

// versionText is the app's version as the brand shows it, "v1.10.0", or dev
// for a build that names no release (nsgo dev, a plain nsgo build).
func versionText(info core.AppInfo, dev string) string {
	if info.Version == "" || info.Version == "0.0.0" {
		return dev
	}
	return "v" + info.Version
}

// navigation lists the four screens.
func navigation(cx *core.Scope, s *State) core.Node {
	items := []ui.SidebarItem{
		{ID: pageImport, Text: locales.NavImport(cx), Icon: lucide.Download, TestID: "nav-import",
			Content: navContent(cx, lucide.Download, func() string { return locales.NavImport(cx) })},
		{ID: pageConfig, Text: locales.NavConfig(cx), Icon: lucide.Settings, TestID: "nav-config",
			Content: navContent(cx, lucide.Settings, func() string { return locales.NavConfig(cx) }, dirtyDot(cx, s))},
		{ID: pageResults, Text: locales.NavResults(cx), Icon: lucide.ListChecks, TestID: "nav-results",
			Content: navContent(cx, lucide.ListChecks, func() string { return locales.NavResults(cx) })},
		{ID: pageSummary, Text: locales.NavSummary(cx), Icon: lucide.ChartColumn, TestID: "nav-summary",
			Content: navContent(cx, lucide.ChartColumn, func() string { return locales.NavSummary(cx) })},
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
		ui.Tabs[string]{TestID: "theme", TabStyle: pointer, Variant: ui.TabsSegmented, Equal: true, Size: ui.SizeSmall,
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
		exportErrorBanner(cx, s),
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

// navContent is a sidebar entry's face, as ui's own (the icon in the accent,
// the name) but with the hand over it: ui keeps the arrow on the row itself.
// It reaches over the row's padding so the hand shows over the whole row.
func navContent(cx *core.Scope, icon func() *core.SVG, name func() string, extra ...core.Node) core.Node {
	colors := ui.ColorsOf(cx)
	label := ui.Text("", 13, ui.Regular, colors.Text)
	label.ContentFunc = name
	label.MaxLines, label.Style.FlexGrow, label.Style.FlexShrink = 1, 1, core.Shrink(1)
	kids := append([]core.Node{ui.Icon(icon, 16, colors.Accent), label}, extra...)
	return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8, FlexGrow: 1,
		Height: core.Pt(navRowHeight), Padding: core.Symmetric(0, 8), Margin: core.Symmetric(0, -8)}.Merge(pointer),
		Children: kids}
}

// navRowHeight is the height of a sidebar entry in ui.Sidebar.
const navRowHeight = 32

// dirtyDot is a dot shown while the configuration form holds unsaved changes.
func dirtyDot(cx *core.Scope, s *State) core.Node {
	colors := ui.ColorsOf(cx)
	return core.Show{When: s.Form.Dirty.Get, Then: func(cx *core.Scope) core.Node {
		return core.View{TestID: "nav-config-dirty", LabelFunc: func() string { return locales.CfgDirty(cx) },
			Style:     core.Style{Width: core.Pt(8), Height: core.Pt(8), CornerRadius: 4, FlexShrink: core.NoShrink},
			StyleFunc: func() core.Style { return core.Style{Background: colors.Accent()} }}
	}}
}

package main

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/statoon54/sscheck/cmd/sscheck-gui/locales"
	"github.com/statoon54/sscheck/internal/checker"
)

// siteURL is the address of a site to open: the one the scan ended on, or
// else the target as the checker would have scanned it (scheme added),
// without the user and password the result masks.
func siteURL(r *checker.Result) string {
	if r.EffectiveURL != "" {
		return checker.StripURLCredentials(r.EffectiveURL)
	}
	return checker.StripURLCredentials(checker.NormalizeURL(r.Target))
}

// siteLink is text, in the accent, with an arrow out of the window after it:
// pressing it opens url in the browser, and a toast says if that failed.
// The full address is its tooltip.
func siteLink(cx *core.Scope, s *State, testID, text, url string) core.Node {
	colors := ui.ColorsOf(cx)
	open := func(core.PressEvent) {
		cx.OpenURL(url, func(opened bool) {
			if !opened {
				s.Toaster.Show(ui.ToastContent{Type: ui.ToastError, Title: locales.OpenError(cx, url)})
			}
		})
	}
	return core.View{TestID: testID, Role: core.RoleLink, Focusable: func() bool { return true },
		LabelFunc: func() string { return locales.OpenSite(cx, url) },
		Tooltip:   tooltip(cx, func() string { return url }),
		OnPress:   open,
		Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 4, MinWidth: core.Pt(0), CornerRadius: 4}.
			Merge(pointer),
		Children: []core.Node{
			core.Text{Content: text, MaxLines: 1, Style: core.Style{FlexShrink: core.Shrink(1)},
				StyleFunc: func() core.Style {
					return ui.TypeBody.Merge(core.Style{Color: colors.Accent(), FontFamily: core.FontMonospace})
				}},
			ui.Icon(lucide.ExternalLink, 12, colors.Accent),
		}}
}

package main

import (
	"fmt"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/statoon54/sscheck/cmd/sscheck-gui/locales"
)

// valuePart is a part of a header's value as the value window lists it: a
// CSP directive's name and its sources, or a Permissions-Policy feature and
// its allowlist.
type valuePart struct {
	Key, Rest string
}

// valueParts splits a header's value into the parts the value window lists
// one per row: a Content-Security-Policy (or its Report-Only twin) at ';',
// a Permissions-Policy at ','. Other headers give nil: their value shows
// whole.
func valueParts(name, value string) []valuePart {
	var sep, keySep string
	switch strings.ToLower(name) {
	case "content-security-policy", "content-security-policy-report-only":
		sep, keySep = ";", " "
	case "permissions-policy":
		sep, keySep = ",", "="
	default:
		return nil
	}
	var parts []valuePart
	for p := range strings.SplitSeq(value, sep) {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		key, rest, _ := strings.Cut(p, keySep)
		parts = append(parts, valuePart{Key: strings.TrimSpace(key), Rest: strings.Join(strings.Fields(rest), " ")})
	}
	return parts
}

// valueDialog is the window that shows the i-th header's value whole: its
// parts one per row when valueParts splits it, else the value as it came,
// then its issues; Copy puts the value on the clipboard.
func valueDialog(cx *core.Scope, i int, name, value string, issues []string, open *core.Signal[bool]) core.Node {
	colors := ui.ColorsOf(cx)
	id := fmt.Sprintf("detail-dialog-%d", i)
	copied := core.NewSignal(cx, false)
	mono := func(color func() core.Color, weight core.FontWeight) func() core.Style {
		return func() core.Style {
			return ui.TypeCaption.Merge(core.Style{Color: color(), FontFamily: core.FontMonospace, FontWeight: weight})
		}
	}
	var rows []core.Node
	// A CSP's sources go one per line, the way they are read; a
	// Permissions-Policy allowlist stays on its line.
	csp := strings.HasPrefix(strings.ToLower(name), "content-security-policy")
	if parts := valueParts(name, value); len(parts) > 0 {
		for j, p := range parts {
			rest := p.Rest
			if csp {
				rest = strings.ReplaceAll(rest, " ", "\n")
			}
			rows = append(rows, core.View{StyleFunc: func() core.Style {
				st := core.Style{Direction: core.Row, Gap: 12, Padding: core.Symmetric(7, 12), BorderColor: themeColor(cx, "line")}
				if j > 0 {
					st.Borders = core.Edges{Top: 1}
				}
				return st
			}, Children: []core.Node{
				core.Text{TestID: fmt.Sprintf("%s-key-%d", id, j), Content: p.Key, Selectable: core.SelectableOn,
					Style: core.Style{Width: core.Pt(180), FlexShrink: core.NoShrink}, StyleFunc: mono(colors.Accent, ui.Semibold)},
				core.Text{TestID: fmt.Sprintf("%s-rest-%d", id, j), Content: rest, Selectable: core.SelectableOn,
					Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)}, StyleFunc: mono(colors.Text, ui.Regular)},
			}})
		}
	} else {
		rows = append(rows, core.View{Style: core.Style{Padding: core.Symmetric(8, 12)}, Children: []core.Node{
			core.Text{TestID: id + "-value", Content: value, Selectable: core.SelectableOn, StyleFunc: mono(colors.Text, ui.Regular)},
		}})
	}
	box := core.View{StyleFunc: func() core.Style {
		return core.Style{CornerRadius: 6, Overflow: core.Hidden, Background: themeColor(cx, "bg"),
			Borders: core.Edges{Top: 1, Right: 1, Bottom: 1, Left: 1}, BorderColor: themeColor(cx, "line")}
	}, Children: rows}
	body := []core.Node{box}
	for _, issue := range issues {
		body = append(body, core.View{Style: core.Style{Direction: core.Row, Gap: 6}, Children: []core.Node{
			core.View{Style: core.Style{FlexShrink: core.NoShrink, Padding: core.Edges{Top: 2}},
				Children: []core.Node{ui.Icon(lucide.TriangleAlert, 12, func() core.Color { return themeColor(cx, "warn") })}},
			core.Text{Content: issue, Style: core.Style{FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)},
				StyleFunc: func() core.Style { return ui.TypeCaption.Merge(core.Style{Color: themeColor(cx, "warn")}) }},
		}})
	}
	dismiss := func() { open.Set(false); copied.Set(false) }
	return ui.Dialog{
		Open:         open.Get,
		OnOpenChange: func(o bool, _ base.Reason) { open.Set(o); copied.Set(false) },
		Title:        name,
		Label:        name,
		TestID:       id,
		Style:        core.Style{Width: core.Pt(680), MaxWidth: core.Pct(92)},
		Children: []core.Node{
			core.Scroll{TestID: id + "-scroll", Style: core.Style{MaxHeight: core.Pt(440)}, Children: []core.Node{
				core.View{Style: core.Style{Gap: 8}, Children: body},
			}},
		},
		Footer: []core.Node{
			ui.Button{Style: pointer, TestID: id + "-copy", Variant: ui.ButtonSecondary,
				Icon: func() *core.SVG {
					if copied.Get() {
						return lucide.Check()
					}
					return lucide.Copy()
				},
				TextFunc: func() string {
					if copied.Get() {
						return locales.ResValueCopied(cx)
					}
					return locales.ResValueCopy(cx)
				},
				OnPress: func() { cx.SetClipboard(value); copied.Set(true) }},
			ui.Spacer{},
			ui.Button{Style: pointer, TestID: id + "-close", TextFunc: func() string { return locales.ResValueClose(cx) }, OnPress: dismiss},
		},
	}
}

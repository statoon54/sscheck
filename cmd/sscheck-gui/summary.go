package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/statoon54/sscheck/cmd/sscheck-gui/locales"
	"github.com/statoon54/sscheck/internal/checker"
	"github.com/statoon54/sscheck/internal/report"
)

const (
	// chartHeight is the height of the tallest bar of the grades chart.
	chartHeight = 120
	// topMissingShown is how many missing headers the panel lists.
	topMissingShown = 8
	// problemsShown is how many missing headers a flagged site names.
	problemsShown = 3
	// priorityFrom is the index in report.FamilyLabels of the first family
	// to deal with first: D.
	priorityFrom = 3
)

// SummaryScreen sums up the last scan.
type SummaryScreen struct{ S *State }

// Render shows the screen.
func (sc SummaryScreen) Render(cx *core.Scope) core.Node {
	s := sc.S
	colors := ui.ColorsOf(cx)
	// Summarized once per change of the results, whoever reads it.
	sum := core.NewMemoFunc(cx, func() report.Summary { return report.Summarize(s.Results.Get()) },
		func(a, b report.Summary) bool { return false })

	head := core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8, FlexShrink: core.NoShrink}, Children: []core.Node{
		core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1)}, Children: []core.Node{
			core.Text{TestID: idPageTitle, Role: core.RoleHeader, ContentFunc: func() string { return locales.NavSummary(cx) },
				StyleFunc: func() core.Style { return ui.TypeHeading.Merge(core.Style{Color: colors.Text()}) }},
			core.Text{TestID: "summary-subtitle",
				ContentFunc: func() string {
					at := s.ScanAt.Get()
					if at.IsZero() {
						return locales.SumSubtitleNone(cx)
					}
					return locales.SumSubtitle(cx, at.Format("2006-01-02 15:04"))
				},
				StyleFunc: func() core.Style { return ui.TypeBody.Merge(core.Style{Color: colors.Muted()}) }},
		}},
		exportButton(cx, s),
		ui.Button{Style: pointer, TestID: "to-results", Icon: lucide.ListChecks, TextFunc: func() string { return locales.SumDetail(cx) },
			OnPress: func() { s.Page.Set(pageResults) }},
	}}

	empty := core.Show{When: func() bool { return len(s.Results.Get()) == 0 }, Then: func(cx *core.Scope) core.Node {
		text := func() string { return locales.SumEmpty(cx) }
		if s.Running.Get() {
			text = func() string { return locales.SumRunning(cx) }
		}
		return core.Text{TestID: "summary-empty", ContentFunc: text,
			StyleFunc: func() core.Style {
				return ui.TypeBody.Merge(core.Style{Color: colors.Muted(), Padding: core.All(12)})
			}}
	}}

	content := core.Show{When: func() bool { return len(s.Results.Get()) > 0 }, Then: func(cx *core.Scope) core.Node {
		return core.Scroll{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1)}, Children: []core.Node{
			core.View{Style: core.Style{Gap: 16}, Children: []core.Node{
				kpis(cx, sum),
				core.View{Style: core.Style{Direction: core.Row, Gap: 16}, Children: []core.Node{
					gradesPanel(cx, sum), missingPanel(cx, sum),
				}},
				podiumPanel(cx, s, sum),
				attentionPanel(cx, s, sum),
			}},
		}}
	}}

	return core.View{Style: core.Style{FlexGrow: 1, Gap: 16, Padding: core.All(24)}, Children: []core.Node{head, empty, content}}
}

// kpis are the four indicator tiles.
func kpis(cx *core.Scope, sum *core.Memo[report.Summary]) core.Node {
	of := func(f func(v *report.Summary) string) func() string {
		return func() string { v := sum.Get(); return f(&v) }
	}
	return core.View{Style: core.Style{Direction: core.Row, Gap: 12, FlexShrink: core.NoShrink}, Children: []core.Node{
		&kpi{id: "kpi-total", label: locales.SumKpiTotal(cx),
			value: of(func(v *report.Summary) string { return strconv.Itoa(v.Total) }),
			sub:   of(func(v *report.Summary) string { return locales.SumKpiTotalSub(cx, v.OK, v.Errors) })},
		&kpi{id: "kpi-average", label: locales.SumKpiAverage(cx), value: of(avgText),
			grade: of(func(v *report.Summary) string { return v.AverageGrade }),
			sub:   of(func(v *report.Summary) string { return locales.SumKpiAverageSub(cx, v.OK) })},
		&kpi{id: "kpi-best", label: locales.SumKpiBest(cx), mono: true,
			value: of(func(v *report.Summary) string {
				if v.Best == nil {
					return "–"
				}
				return hostOf(v.Best.Target)
			}),
			sub: of(func(v *report.Summary) string {
				if v.Best == nil {
					return ""
				}
				return locales.SumKpiBestSub(cx, v.Best.Score)
			}),
			subGrade: of(func(v *report.Summary) string {
				if v.Best == nil {
					return ""
				}
				return v.Best.Grade
			})},
		// The priority tile's number takes the warning color.
		&kpi{id: "kpi-priority", label: locales.SumKpiPriority(cx),
			value: of(func(v *report.Summary) string { return strconv.Itoa(priorityCount(v)) }),
			sub:   of(func(v *report.Summary) string { return locales.SumKpiPrioritySub(cx, priorityCount(v)) }),
			color: func() core.Color { return themeColor(cx, "warn") }},
	}}
}

// avgText is the average score, or a dash when no site was reached.
func avgText(v *report.Summary) string {
	if v.OK == 0 {
		return "–"
	}
	return strconv.Itoa(v.AverageScore)
}

// priorityCount is how many reached sites are graded D or lower.
func priorityCount(v *report.Summary) int {
	n := 0
	for _, c := range v.Families[priorityFrom:] {
		n += c
	}
	return n
}

// kpi is one indicator tile, its lines centered: a label, a big value with
// an optional grade badge, and a line under it with an optional badge too.
type kpi struct {
	id, label       string
	value, sub      func() string
	grade, subGrade func() string
	mono            bool
	color           func() core.Color
}

// gradeChip is the badge of the grade grade returns, rebuilt when it
// changes, or nothing while it is empty.
func gradeChip(grade func() string) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		g := grade()
		if g == "" {
			return core.View{}
		}
		return chip(cx, g, g)
	})
}

// Render implements core.Node.
func (k *kpi) Render(cx *core.Scope) core.Node {
	colors := ui.ColorsOf(cx)
	valueColor := colors.Text
	if k.color != nil {
		valueColor = k.color
	}
	big := func() core.Style {
		st := ui.TypeHeading.Merge(core.Style{Color: valueColor(), FontWeight: ui.Bold})
		if k.mono {
			st.FontFamily = core.FontMonospace
		}
		return st
	}
	value := []core.Node{core.Text{ContentFunc: k.value, MaxLines: 1, Style: core.Style{FlexShrink: core.Shrink(1)}, StyleFunc: big}}
	if k.grade != nil {
		value = append(value, gradeChip(k.grade))
	}
	line := core.Style{Direction: core.Row, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, Gap: 8, MaxWidth: core.Pct(100)}
	kids := []core.Node{
		core.Text{Content: k.label, MaxLines: 1, StyleFunc: func() core.Style {
			return ui.TypeCaption.Merge(core.Style{Color: colors.Muted(), FontWeight: ui.Bold, TextAlign: core.TextAlignCenter})
		}},
		core.View{Style: line, Children: value},
	}
	if k.sub != nil {
		sub := []core.Node{}
		if k.subGrade != nil {
			sub = append(sub, gradeChip(k.subGrade))
		}
		sub = append(sub, core.Text{ContentFunc: k.sub, MaxLines: 1, StyleFunc: func() core.Style {
			return ui.TypeCaption.Merge(core.Style{Color: colors.Muted(), TextAlign: core.TextAlignCenter})
		}})
		kids = append(kids, core.View{Style: line.Merge(core.Style{Gap: 6}), Children: sub})
	}
	return core.View{TestID: k.id,
		Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), FlexShrink: core.Shrink(1), Gap: 6, Padding: core.All(14), CornerRadius: 8,
			AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter},
		StyleFunc: func() core.Style {
			return core.Style{Background: themeColor(cx, "inset")}
		},
		Children: kids}
}

// panelOf is a titled box of the summary.
func panelOf(cx *core.Scope, testID, title string, kids ...core.Node) core.View {
	colors := ui.ColorsOf(cx)
	head := core.Text{Content: title, Role: core.RoleHeader, StyleFunc: func() core.Style {
		return ui.TypeTitle.Merge(core.Style{Color: colors.Text()})
	}}
	return core.View{TestID: testID,
		Style:     core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), FlexShrink: core.Shrink(1), Gap: 12, Padding: core.All(14), CornerRadius: 8},
		StyleFunc: func() core.Style { return core.Style{Background: themeColor(cx, "inset")} },
		Children:  append([]core.Node{head}, kids...)}
}

// gradesPanel is the distribution of the grades: one bar per family, all
// of one color, its value above and its details in a tooltip.
func gradesPanel(cx *core.Scope, sum *core.Memo[report.Summary]) core.Node {
	colors := ui.ColorsOf(cx)
	bars := make([]core.Node, len(report.FamilyLabels))
	for i, grade := range report.FamilyLabels {
		count := func() int { return sum.Get().Families[i] }
		height := func() core.Points {
			f := sum.Get().Families
			most := slices.Max(f[:])
			if most == 0 {
				return 0
			}
			return core.Points(chartHeight*count()) / core.Points(most)
		}
		bars[i] = core.View{TestID: "grade-" + grade, Accessible: true,
			LabelFunc: func() string { return locales.SumGradeTip(cx, grade, count()) },
			Tooltip:   tooltip(cx, func() string { return locales.SumGradeTip(cx, grade, count()) }),
			Style:     core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), AlignItems: core.AlignCenter, JustifyContent: core.JustifyEnd, Gap: 4, Height: core.Pt(chartHeight + 44)},
			Children: []core.Node{
				core.Text{ContentFunc: func() string { return strconv.Itoa(count()) }, StyleFunc: func() core.Style {
					return ui.TypeBody.Merge(core.Style{Color: colors.Text(), FontWeight: ui.Bold})
				}},
				core.View{StyleFunc: func() core.Style {
					return core.Style{Width: core.Pt(36), Height: core.Pt(height()), CornerRadius: 4, Background: themeColor(cx, "bar")}
				}},
				core.Text{Content: grade, StyleFunc: func() core.Style {
					return ui.TypeBody.Merge(core.Style{Color: colors.Muted()})
				}},
			}}
	}
	chart := core.View{TestID: "grades-chart", LabelFunc: func() string { return locales.SumGradesTitle(cx) },
		Style: core.Style{Direction: core.Row, Gap: 8}, Children: bars}
	return panelOf(cx, "grades-panel", locales.SumGradesTitle(cx), chart)
}

// tooltip is a small bubble saying text.
func tooltip(cx *core.Scope, text func() string) core.Node {
	colors := ui.ColorsOf(cx)
	return core.View{Style: core.Style{CornerRadius: 4, Padding: core.Symmetric(4, 8)},
		StyleFunc: func() core.Style { return core.Style{Background: colors.Text()} },
		Children: []core.Node{core.Text{ContentFunc: text, StyleFunc: func() core.Style {
			return ui.TypeCaption.Merge(core.Style{Color: colors.Background()})
		}}}}
}

// missingPanel lists the headers most sites lack, each with a bar of the
// share of the reached sites that lack it.
func missingPanel(cx *core.Scope, sum *core.Memo[report.Summary]) core.Node {
	colors := ui.ColorsOf(cx)
	list := core.Dynamic(func(cx *core.Scope) core.Node {
		v := sum.Get()
		rows := make([]core.Node, 0, topMissingShown)
		for _, h := range v.TopMissing[:min(len(v.TopMissing), topMissingShown)] {
			share := float32(h.Sites) * 100 / float32(max(v.OK, 1))
			rows = append(rows, core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10}, Children: []core.Node{
				core.Text{Content: h.Name, MaxLines: 1, Style: core.Style{Width: core.Pt(190), FlexShrink: core.NoShrink},
					StyleFunc: func() core.Style {
						return ui.TypeBody.Merge(core.Style{Color: colors.Text(), FontFamily: core.FontMonospace})
					}},
				core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), Height: core.Pt(8), CornerRadius: 4, Overflow: core.Hidden},
					StyleFunc: func() core.Style { return core.Style{Background: themeColor(cx, "track")} },
					Children: []core.Node{core.View{Style: core.Style{Width: core.Pct(share), Height: core.Pt(8)},
						StyleFunc: func() core.Style { return core.Style{Background: themeColor(cx, "bar")} }}}},
				core.Text{Content: locales.SumMissingCount(cx, h.Sites, v.OK), Style: core.Style{Width: core.Pt(52), FlexShrink: core.NoShrink},
					StyleFunc: func() core.Style { return ui.TypeBody.Merge(core.Style{Color: colors.Muted()}) }},
			}})
		}
		if len(rows) == 0 {
			rows = append(rows, core.Text{Content: locales.ResNone(cx), StyleFunc: func() core.Style {
				return ui.TypeBody.Merge(core.Style{Color: colors.Muted()})
			}})
		}
		return core.View{TestID: "missing-chart", LabelFunc: func() string { return locales.SumMissingTitle(cx) },
			Style: core.Style{Gap: 8}, Children: rows}
	})
	return panelOf(cx, "missing-panel", locales.SumMissingTitle(cx), list)
}

// attentionPanel lists the sites graded D or lower and the sites that
// could not be reached, with their main problems; pressing one opens its
// detail in the Results screen.
func attentionPanel(cx *core.Scope, s *State, sum *core.Memo[report.Summary]) core.Node {
	colors := ui.ColorsOf(cx)
	list := core.Dynamic(func(cx *core.Scope) core.Node {
		v := sum.Get()
		rows := make([]core.Node, 0, len(v.Attention))
		for i, r := range v.Attention {
			rows = append(rows, attentionRow(cx, s, i, r))
		}
		if len(rows) == 0 {
			rows = append(rows, core.Text{Content: locales.SumAttentionNone(cx), StyleFunc: func() core.Style {
				return ui.TypeBody.Merge(core.Style{Color: colors.Muted()})
			}})
		}
		return core.View{TestID: "attention", LabelFunc: func() string { return locales.SumAttentionTitle(cx) },
			Style: core.Style{Gap: 4}, Children: rows}
	})
	return panelOf(cx, "attention-panel", locales.SumAttentionTitle(cx), list)
}

// attentionRow is one flagged site.
func attentionRow(cx *core.Scope, s *State, i int, r *checker.Result) core.Node {
	colors := ui.ColorsOf(cx)
	var badge core.Node
	var problems core.Node
	if r.Error != "" {
		badge = chip(cx, "–", "")
		problems = core.Text{Content: locales.SumUnreachable(cx, errorCause(r.Error)), MaxLines: 1, StyleFunc: func() core.Style {
			return ui.TypeBody.Merge(core.Style{Color: themeColor(cx, "err")})
		}}
	} else {
		badge = chip(cx, r.Grade, r.Grade)
		problems = core.Text{Content: problemsOf(cx, r), MaxLines: 1, StyleFunc: func() core.Style {
			return ui.TypeBody.Merge(core.Style{Color: colors.Muted()})
		}}
	}
	open := func(core.PressEvent) {
		if at := slices.Index(s.Results.GetUntracked(), r); at >= 0 {
			s.Row.Set(at)
			s.Page.Set(pageResults)
		}
	}
	return core.View{TestID: fmt.Sprintf("attention-%d", i), Role: core.RoleButton, Focusable: func() bool { return true },
		LabelFunc: func() string { return locales.SumAttentionOpen(cx, r.Target) },
		OnPress:   open,
		Style:     core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12, Padding: core.Symmetric(6, 8), CornerRadius: 6}.Merge(pointer),
		Children: []core.Node{
			// The badges share a column, so D+ and F line up.
			core.View{Style: core.Style{Width: core.Pt(44), FlexShrink: core.NoShrink, AlignItems: core.AlignCenter}, Children: []core.Node{badge}},
			// The sites share a column wide enough for most addresses, so the
			// problems line up; the link is only as wide as its address.
			core.View{Style: core.Style{Direction: core.Row, Width: core.Pct(28), FlexShrink: core.Shrink(2), MinWidth: core.Pt(0)},
				Children: []core.Node{
					siteLink(cx, s, fmt.Sprintf("attention-link-%d", i), r.Target, siteURL(r)),
				}},
			core.View{TestID: fmt.Sprintf("attention-problems-%d", i),
				Style:    core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), FlexBasis: core.Pt(0), MinWidth: core.Pt(0)},
				Children: []core.Node{problems}},
		}}
}

// problemsOf names a site's main problems: the first headers it lacks.
func problemsOf(cx *core.Scope, r *checker.Result) string {
	names := missingNames(r)
	if len(names) == 0 {
		return locales.SumPoints(cx, r.Score)
	}
	shown := names[:min(len(names), problemsShown)]
	out := strings.Join(shown, ", ")
	if more := len(names) - len(shown); more > 0 {
		out += " …"
	}
	return locales.SumProblems(cx, len(names), out)
}

// hostOf is a target without its scheme, short enough for a tile: the
// whole address is in the podium and the site's detail.
func hostOf(target string) string {
	if _, rest, ok := strings.Cut(target, "://"); ok {
		return strings.TrimSuffix(rest, "/")
	}
	return target
}

// errorCause is the last part of a scan error, what went wrong in the end:
// "no such host" of `Request failed: … Get "https://x": dial tcp: lookup x:
// no such host`. The whole error stays in the site's detail.
func errorCause(err string) string {
	if i := strings.LastIndex(err, ": "); i >= 0 && i+2 < len(err) {
		return err[i+2:]
	}
	return err
}

// medals are the theme colors and names of the podium's three steps.
var medals = [3]struct {
	color string
	name  func(*core.Scope) string
}{
	{"gold", locales.SumMedalGold},
	{"silver", locales.SumMedalSilver},
	{"bronze", locales.SumMedalBronze},
}

// podiumPanel shows the three best sites side by side, each with its
// medal; pressing one opens its detail in the Results screen.
func podiumPanel(cx *core.Scope, s *State, sum *core.Memo[report.Summary]) core.Node {
	steps := core.Dynamic(func(cx *core.Scope) core.Node {
		podium := sum.Get().Podium
		kids := make([]core.Node, 0, len(medals))
		for i := range medals {
			if i < len(podium) {
				kids = append(kids, podiumStep(cx, s, i, podium[i]))
			} else { // an empty place keeps the others at their width
				kids = append(kids, core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0)}})
			}
		}
		return core.View{TestID: "podium", Style: core.Style{Direction: core.Row, Gap: 12}, Children: kids}
	})
	return core.Show{When: func() bool { return len(sum.Get().Podium) > 0 }, Then: func(cx *core.Scope) core.Node {
		// In the screen's column the panel keeps the height of its steps.
		panel := panelOf(cx, "podium-panel", locales.SumPodiumTitle(cx), steps)
		panel.Style.FlexGrow, panel.Style.FlexBasis = 0, core.Length{}
		return panel
	}}
}

// podiumStep is one of the three best sites: its medal with its rank, its
// address, its grade badge and its score.
func podiumStep(cx *core.Scope, s *State, i int, r *checker.Result) core.Node {
	colors := ui.ColorsOf(cx)
	m := medals[i]
	medal := core.View{TestID: fmt.Sprintf("podium-medal-%d", i), Accessible: true, Label: m.name(cx),
		Style: core.Style{Width: core.Pt(36), Height: core.Pt(36), CornerRadius: 18, FlexShrink: core.NoShrink,
			AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, BorderWidth: 2},
		StyleFunc: func() core.Style {
			return core.Style{Background: themeColor(cx, m.color), BorderColor: colors.Background()}
		},
		Children: []core.Node{core.Text{Content: strconv.Itoa(i + 1), StyleFunc: func() core.Style {
			return ui.TypeTitle.Merge(core.Style{Color: themeColor(cx, "medalfg"), FontWeight: ui.Bold})
		}}}}
	open := func(core.PressEvent) {
		if at := slices.Index(s.Results.GetUntracked(), r); at >= 0 {
			s.Row.Set(at)
			s.Page.Set(pageResults)
		}
	}
	return core.View{TestID: fmt.Sprintf("podium-%d", i), Role: core.RoleButton, Focusable: func() bool { return true },
		LabelFunc: func() string { return locales.SumAttentionOpen(cx, r.Target) },
		OnPress:   open,
		Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), Direction: core.Row,
			AlignItems: core.AlignCenter, Gap: 12, Padding: core.Symmetric(10, 12), CornerRadius: 8, BorderWidth: 1}.Merge(pointer),
		StyleFunc: func() core.Style { return core.Style{Background: colors.Background(), BorderColor: colors.Border()} },
		Children: []core.Node{
			medal,
			core.View{Style: core.Style{Gap: 6, FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)}, Children: []core.Node{
				core.View{Style: core.Style{Direction: core.Row, MinWidth: core.Pt(0)}, Children: []core.Node{
					siteLink(cx, s, fmt.Sprintf("podium-link-%d", i), r.Target, siteURL(r)),
				}},
				core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8}, Children: []core.Node{
					chip(cx, r.Grade, r.Grade),
					core.Text{Content: locales.SumPoints(cx, r.Score), StyleFunc: func() core.Style {
						return ui.TypeBody.Merge(core.Style{Color: colors.Muted()})
					}},
				}},
			}},
		}}
}

// missingNames are the names of the headers a site lacks.
func missingNames(r *checker.Result) []string {
	names := make([]string, 0, len(r.MissingHeaders))
	for _, h := range r.MissingHeaders {
		names = append(names, h.Name)
	}
	return names
}

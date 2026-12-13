package main

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/base/datatable"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/statoon54/sscheck/cmd/sscheck-gui/locales"
	"github.com/statoon54/sscheck/internal/checker"
	"github.com/statoon54/sscheck/internal/report"
)

// detailWidth is the detail panel's width.
const detailWidth = 330

// Widths of the results table's columns. Status, Score, Grade and Missing
// fit their titles beside their sort buttons, at least their minimum here;
// the Site column, the first, takes the room they leave, at least
// minSiteWidth, so that long addresses show whole in a wide window and every
// column shows in the table without scrolling sideways. Missing holds a count
// or a failed site's error, cut with an ellipsis and whole in its tooltip.
const (
	minSiteWidth    = 110
	minStatusWidth  = 64
	minScoreWidth   = 60
	minGradeWidth   = 64
	minMissingWidth = 100
)

// cellPadding is a cell's and a title's padding on each side.
const cellPadding = 8

// fittedWidth is the width of a column whose title is titleWidth wide: room
// for the title, its sort button and the padding, at least minWidth.
func fittedWidth(titleWidth float32, minWidth core.Points) core.Points {
	return max(minWidth, core.Points(math.Ceil(float64(titleWidth)))+sortButtonWidth+2*cellPadding+2)
}

// siteColumnWidth is the Site column's width in a table width wide whose
// other columns take fixed.
func siteColumnWidth(width, fixed core.Points) core.Points {
	return max(core.Points(minSiteWidth), width-fixed)
}

// tableFontSize is the results table's font size, which its titles use:
// datatable's default.
const tableFontSize = 14

// sortButtonWidth is the room a sortable column's title gives its sort
// button.
const sortButtonWidth = 20

// Keys of the results table's columns.
const (
	colSite    = "site"
	colStatus  = "status"
	colScore   = "score"
	colGrade   = "grade"
	colMissing = "missing"
)

// ResultsScreen lists the last scan's results, with the selected site's
// detail beside them.
type ResultsScreen struct{ S *State }

// resultAt is the result of row i, or nil.
func resultAt(s *State, i int) *checker.Result {
	rs := s.Results.Get()
	if i < 0 || i >= len(rs) {
		return nil
	}
	return rs[i]
}

// gradeTones are the theme colors of a grade's chip: A green, B blue, C and
// D amber, anything else red.
func gradeTones(grade string) (bg, fg string) {
	switch {
	case strings.HasPrefix(grade, "A"):
		return "okbg", "okfg"
	case strings.HasPrefix(grade, "B"):
		return "midbg", "midfg"
	case strings.HasPrefix(grade, "C"), strings.HasPrefix(grade, "D"):
		return "warnbg", "warnfg"
	}
	return "err", "bg"
}

// cellText is what row r shows in the column key.
func cellText(cx *core.Scope, r *checker.Result, key string) string {
	if r == nil {
		return ""
	}
	failed := r.Error != ""
	switch key {
	case colSite:
		return r.Target
	case colStatus:
		if failed {
			return locales.ResStatusError(cx)
		}
		return strconv.Itoa(r.StatusCode)
	case colScore:
		if failed {
			return "–"
		}
		return strconv.Itoa(r.Score)
	case colGrade:
		if failed {
			return "–"
		}
		return r.Grade
	case colMissing:
		if failed {
			return r.Error
		}
		return strconv.Itoa(len(r.MissingHeaders))
	}
	return ""
}

// Render shows the screen.
func (sc ResultsScreen) Render(cx *core.Scope) core.Node {
	s := sc.S
	colors := ui.ColorsOf(cx)

	head := core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8}, Children: []core.Node{
		core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1)}, Children: []core.Node{
			core.Text{TestID: idPageTitle, Role: core.RoleHeader, ContentFunc: func() string { return locales.NavResults(cx) },
				StyleFunc: func() core.Style { return ui.TypeHeading.Merge(core.Style{Color: colors.Text()}) }},
			core.Text{ContentFunc: func() string { return locales.ResSubtitle(cx) },
				StyleFunc: func() core.Style { return ui.TypeBody.Merge(core.Style{Color: colors.Muted()}) }},
		}},
		exportButton(cx, s),
		ui.Button{Style: pointer, TestID: "rescan", Icon: lucide.Play, TextFunc: func() string { return locales.ResRescan(cx) },
			Disabled: func() bool { return s.Running.Get() || s.Targets.Len() == 0 },
			OnPress:  func() { s.StartScan(cx) }},
	}}

	progress := core.Show{When: func() bool { return s.Total.Get() > 0 }, Then: func(cx *core.Scope) core.Node {
		return core.View{Style: core.Style{Gap: 6, FlexShrink: core.NoShrink}, Children: []core.Node{
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12}, Children: []core.Node{
				core.Text{TestID: "progress", Style: core.Style{FlexGrow: 1},
					ContentFunc: func() string {
						if s.Running.Get() {
							return locales.ResProgressRunning(cx, s.Done.Get(), s.Total.Get())
						}
						return locales.ResProgressDone(cx, s.Done.Get(), s.Total.Get())
					},
					StyleFunc: func() core.Style { return ui.TypeBody.Merge(core.Style{Color: colors.Text()}) }},
				core.Text{TestID: "progress-counts",
					ContentFunc: func() string {
						return locales.ResCounts(cx, s.Done.Get()-s.Failed.Get(), s.Failed.Get())
					},
					StyleFunc: func() core.Style { return ui.TypeBody.Merge(core.Style{Color: colors.Muted()}) }},
			}},
			ui.Progress{TestID: "progress-bar", LabelFunc: func() string { return locales.ResProgressLabel(cx) },
				Value: func() float32 {
					// A percentage, as ui.Progress takes it.
					if t := s.Total.Get(); t > 0 {
						return 100 * float32(s.Done.Get()) / float32(t)
					}
					return 0
				}},
		}}
	}}

	empty := core.Show{When: func() bool { return len(s.Results.Get()) == 0 && !s.Running.Get() },
		Then: func(cx *core.Scope) core.Node {
			return core.Text{TestID: "results-empty", ContentFunc: func() string { return locales.ResEmpty(cx) },
				StyleFunc: func() core.Style {
					return ui.TypeBody.Merge(core.Style{Color: colors.Muted(), Padding: core.All(12)})
				}}
		}}

	// The rows shown: the results that pass the filter, in the order asked.
	view := core.NewMemoFunc(cx, func() []int {
		return resultView(s.Results.Get(), s.Query.Get(), s.Grade.Get(), s.Sort.Get())
	}, slices.Equal)
	hasResults := func() bool { return len(s.Results.Get()) > 0 }
	filters := core.Show{When: hasResults, Then: func(cx *core.Scope) core.Node { return filterBar(cx, s, view) }}
	table := core.Show{When: func() bool { return len(view.Get()) > 0 }, Then: func(cx *core.Scope) core.Node {
		return resultsTable(cx, s, view)
	}}
	noMatch := core.Show{When: func() bool { return hasResults() && len(view.Get()) == 0 },
		Then: func(cx *core.Scope) core.Node {
			return core.Text{TestID: "results-no-match", ContentFunc: func() string { return locales.ResNoMatch(cx) },
				StyleFunc: func() core.Style {
					return ui.TypeBody.Merge(core.Style{Color: colors.Muted(), Padding: core.All(12)})
				}}
		}}

	left := core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), FlexShrink: core.Shrink(1), Gap: 8},
		Children: []core.Node{empty, filters, table, noMatch, average(cx, s)}}
	detail := core.View{TestID: "detail", LabelFunc: func() string { return locales.ResDetailLabel(cx) },
		StyleFunc: func() core.Style {
			return core.Style{Width: core.Pt(detailWidth), FlexShrink: core.NoShrink, CornerRadius: 6,
				Background: themeColor(cx, "inset"), Overflow: core.Hidden}
		},
		Children: []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
			if r := resultAt(s, s.Row.Get()); r != nil {
				return detailOf(cx, s, r)
			}
			return core.Text{ContentFunc: func() string { return locales.ResNoSelection(cx) },
				StyleFunc: func() core.Style {
					return ui.TypeBody.Merge(core.Style{Color: colors.Muted(), Padding: core.All(16)})
				}}
		})}}

	return core.View{Style: core.Style{FlexGrow: 1, Gap: 16, Padding: core.All(24)}, Children: []core.Node{
		head,
		progress,
		core.View{Style: core.Style{Direction: core.Row, Gap: 16, FlexGrow: 1, FlexShrink: core.Shrink(1)},
			Children: []core.Node{left, detail}},
	}}
}

// filterBar narrows the table: text to find in the sites, a grade, and
// how many sites are shown when some are left out.
func filterBar(cx *core.Scope, s *State, view *core.Memo[[]int]) core.Node {
	colors := ui.ColorsOf(cx)
	grades := make([]ui.Option[string], 0, len(gradeFilters))
	for _, g := range gradeFilters {
		opt := ui.Option[string]{Value: g, Label: g, TestID: "grade-" + g}
		switch g {
		case "":
			opt.Label, opt.LabelFunc, opt.TestID = "", func() string { return locales.ResFilterAll(cx) }, "grade-all"
		case gradeFilterError:
			opt.Label, opt.LabelFunc = "", func() string { return locales.ResFilterErrors(cx) }
		}
		grades = append(grades, opt)
	}
	return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12, FlexShrink: core.NoShrink},
		Children: []core.Node{
			ui.Input{TestID: "results-filter", Value: s.Query.Get, OnChange: s.Query.Set,
				LabelFunc:       func() string { return locales.ResFilterLabel(cx) },
				PlaceholderFunc: func() string { return locales.ResFilterPlaceholder(cx) },
				Style:           core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MaxWidth: core.Pt(280)}},
			ui.Tabs[string]{TestID: "results-grade", TabStyle: pointer, Variant: ui.TabsSegmented, Size: ui.SizeSmall,
				LabelFunc: func() string { return locales.ResFilterGrade(cx) },
				Options:   grades, Value: s.Grade.Get, OnChange: s.Grade.Set},
			core.View{Style: core.Style{FlexGrow: 1}},
			core.Show{When: func() bool { return len(view.Get()) < len(s.Results.Get()) }, Then: func(cx *core.Scope) core.Node {
				return core.Text{TestID: "results-shown",
					ContentFunc: func() string { return locales.ResShown(cx, len(view.Get()), len(s.Results.Get())) },
					StyleFunc:   func() core.Style { return ui.TypeBody.Merge(core.Style{Color: colors.Muted()}) }}
			}},
		}}
}

// average is the table's foot: the mean score of the sites reached.
func average(cx *core.Scope, s *State) core.Node {
	colors := ui.ColorsOf(cx)
	// Summarized once per change of the results, whoever reads it.
	sum := core.NewMemoFunc(cx, func() report.Summary { return report.Summarize(s.Results.Get()) },
		func(a, b report.Summary) bool { return false })
	return core.Show{When: func() bool { return sum.Get().OK > 0 }, Then: func(cx *core.Scope) core.Node {
		return core.Text{TestID: "results-average", MaxLines: 1,
			ContentFunc: func() string {
				v := sum.Get()
				return locales.ResAverage(cx, v.OK, v.AverageScore)
			},
			StyleFunc: func() core.Style {
				return ui.TypeBody.Merge(core.Style{Color: colors.Text(), Padding: core.Symmetric(0, 8), FontWeight: ui.Bold})
			}}
	}}
}

// resultsTable is the table of results, one row per site that passes the
// filter, in the order asked.
func resultsTable(cx *core.Scope, s *State, view *core.Memo[[]int]) core.Node {
	width := core.NewSignal[core.Points](cx, 0)
	// rowResult is the result a table row shows, or nil.
	rowResult := func(row int) *checker.Result {
		v := view.Get()
		if row < 0 || row >= len(v) {
			return nil
		}
		return resultAt(s, v[row])
	}
	return datatable.DataTable{
		TestID:         "results-table",
		LabelFunc:      func() string { return locales.ResTableLabel(cx) },
		Style:          core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1)},
		OnLayout:       func(b core.Bounds) { width.Set(b.Size.Width) },
		RowCount:       func() int { return len(view.Get()) },
		Text:           func(row, col int) string { return cellText(cx, rowResult(row), resultKeys[col]) },
		NoColumnSelect: true,
		// The widths follow the table's so that every column shows; a
		// resize handle would also shift the titles off their cells.
		NoResizeColumns: true,
		Columns:         func() []datatable.Column { return resultColumns(cx, width.Get()) },
		// The error is cut to its cell; the tooltip and the detail panel
		// show it whole. A site's tooltip is its address, as its link opens.
		CellTooltip: func(row, col int) string {
			r := rowResult(row)
			if r == nil {
				return ""
			}
			switch resultKeys[col] {
			case colSite:
				return siteURL(r)
			case colMissing:
				return r.Error
			}
			return ""
		},
		// The selection is a site, which keeps it through sorting and
		// filtering; a site filtered out selects no row.
		Selection: func() datatable.Selection {
			return datatable.Selection{Row: slices.Index(view.Get(), s.Row.Get()), Column: -1}
		},
		OnSelectionChange: func(sel datatable.Selection) {
			if v := view.GetUntracked(); sel.Row >= 0 && sel.Row < len(v) {
				s.Row.Set(v[sel.Row])
			}
		},
		Sort:         s.Sort.Get,
		OnSortChange: s.Sort.Set,
		StylesFunc:   ui.Themed(cx, func() datatable.Styles { return tableStyles(cx) }),
		RenderCell: func(cx *core.Scope, cell func() datatable.Cell) core.Node {
			return renderCell(cx, rowResult, cell)
		},
	}
}

// resultColumns are the table's columns in a table width wide, the first
// taking the room the others leave.
func resultColumns(cx *core.Scope, width core.Points) []datatable.Column {
	fit := func(key, title string, minWidth core.Points) datatable.Column {
		w := fittedWidth(cx.MeasureText(title, core.Font{Size: tableFontSize}).Width, minWidth)
		return datatable.Column{Key: key, Title: title, Width: w, Align: columnAlign(key), Sortable: true}
	}
	cols := []datatable.Column{
		{Key: colSite, Title: locales.ResColSite(cx), Align: columnAlign(colSite), Sortable: true},
		fit(colStatus, locales.ResColStatus(cx), minStatusWidth),
		fit(colScore, locales.ResColScore(cx), minScoreWidth),
		fit(colGrade, locales.ResColGrade(cx), minGradeWidth),
		fit(colMissing, locales.ResColMissing(cx), minMissingWidth),
	}
	var fixed core.Points
	for i := 1; i < len(cols); i++ {
		fixed += cols[i].Width
	}
	cols[0].Width = siteColumnWidth(width, fixed)
	return cols
}

// columnAlign is where the column key puts its title and its cells: the
// numbers at the end, the grade in the middle, the rest at the start.
func columnAlign(key string) datatable.Align {
	switch key {
	case colScore, colMissing:
		return datatable.AlignEndColumn
	case colGrade:
		return datatable.AlignCenterColumn
	}
	return datatable.AlignStartColumn
}

// resultKeys are the columns' keys in order, for Text.
var resultKeys = [...]string{colSite, colStatus, colScore, colGrade, colMissing}

// tableStyles is the table's look, from the theme.
func tableStyles(cx *core.Scope) datatable.Styles {
	colors := ui.ColorsOf(cx).Now()
	return datatable.Styles{
		Header:      core.Style{Background: colors.Inset, Color: colors.Muted, Borders: core.Edges{Bottom: 1}, BorderColor: colors.Border},
		HeaderCell:  core.Style{Padding: core.Symmetric(0, cellPadding)},
		Row:         core.Style{Borders: core.Edges{Bottom: 1}, BorderColor: colors.Line},
		RowSelected: core.Style{Background: themeColor(cx, "sel")},
		Cell:        core.Style{Padding: core.Symmetric(0, cellPadding)},
		FixedEdge:   core.Style{Background: colors.Border},
		CellTooltip: ui.TypeCaption.Merge(core.Style{Padding: core.Symmetric(4, 8), CornerRadius: 4, MaxWidth: core.Pt(320),
			Background: colors.Text, Color: colors.Background}),
	}
}

// renderCell draws a cell: the site in monospace, the grade as a chip, the
// rest as text, placed as the column's title; the selected row's text
// takes the selection's color. A text too long for its cell, such as an
// error, is cut with an ellipsis.
func renderCell(cx *core.Scope, rowResult func(int) *checker.Result, cell func() datatable.Cell) core.Node {
	colors := ui.ColorsOf(cx)
	return core.Dynamic(func(cx *core.Scope) core.Node {
		c := cell()
		r := rowResult(c.Row)
		text := cellText(cx, r, c.Key)
		color := func() core.Color {
			if c.Selected {
				return themeColor(cx, "selfg")
			}
			return colors.Text()
		}
		var content core.Node
		switch {
		case c.Key == colGrade && r != nil && r.Error == "":
			content = chip(cx, text, r.Grade)
		case c.Key == colGrade:
			content = cellLabel(c, text, colors.Muted, nil)
		case c.Key == colSite:
			content = cellLabel(c, text, color, &core.Style{FontFamily: core.FontMonospace})
		default:
			if c.Key == colMissing && r != nil && r.Error != "" && !c.Selected {
				// The error stands where the count would.
				color = func() core.Color { return themeColor(cx, "err") }
			}
			content = cellLabel(c, text, color, nil)
		}
		// A title shares its cell with the sort button after it, so the
		// cells of the end and center columns keep that room free too.
		var justify core.Justify
		var end core.Points
		switch columnAlign(c.Key) {
		case datatable.AlignEndColumn:
			justify, end = core.JustifyEnd, sortButtonWidth
		case datatable.AlignCenterColumn:
			justify, end = core.JustifyCenter, sortButtonWidth
		}
		return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, JustifyContent: justify,
			FlexGrow: 1, MinWidth: core.Pt(0), Padding: core.Edges{Right: end}}, Children: []core.Node{content}}
	})
}

// cellLabel is a cell's one line of text, which shrinks to its cell and
// ends with an ellipsis when cut.
func cellLabel(c datatable.Cell, text string, color func() core.Color, extra *core.Style) core.Node {
	st := core.Style{FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)}
	if extra != nil {
		st = st.Merge(*extra)
	}
	id := fmt.Sprintf("cell-%d-%s", c.Row, c.Key)
	if c.Key == colSite {
		id = fmt.Sprintf("row-%d", c.Row) // the row's handle
	}
	return core.Text{TestID: id, Content: text, MaxLines: 1,
		StyleFunc: func() core.Style { return ui.TypeBody.Merge(st).Merge(core.Style{Color: color()}) }}
}

// chip is the grade's colored label.
func chip(cx *core.Scope, text, grade string) core.Node {
	bg, fg := gradeTones(grade)
	return core.View{
		StyleFunc: func() core.Style {
			return core.Style{Padding: core.Symmetric(2, 10), CornerRadius: 10, Background: themeColor(cx, bg)}
		},
		Children: []core.Node{core.Text{Content: text,
			StyleFunc: func() core.Style {
				return ui.TypeBody.Merge(core.Style{Color: themeColor(cx, fg), FontWeight: ui.Bold})
			}}},
	}
}

// detailOf is the panel of one site: who it is, its grade and what the
// scan found, each family of findings in its section.
func detailOf(cx *core.Scope, s *State, r *checker.Result) core.Node {
	colors := ui.ColorsOf(cx)
	body := func(text string, color func() core.Color) core.Node {
		return core.Text{Content: text, StyleFunc: func() core.Style { return ui.TypeBody.Merge(core.Style{Color: color()}) }}
	}
	text := func(s string) core.Node { return body(s, colors.Text) }
	muted := func(s string) core.Node { return body(s, colors.Muted) }
	tone := func(name string) func() core.Color { return func() core.Color { return themeColor(cx, name) } }

	kids := []core.Node{
		core.Text{Content: r.Target, StyleFunc: func() core.Style {
			return ui.TypeTitle.Merge(core.Style{Color: colors.Text(), FontFamily: core.FontMonospace})
		}},
	}
	if r.Error != "" {
		kids = append(kids, body(r.Error, tone("err")))
		return panel(kids)
	}
	bg, fg := gradeTones(r.Grade)
	kids = append(kids,
		core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6}, Children: []core.Node{
			siteLink(cx, s, "detail-link", siteURL(r), siteURL(r)),
			muted(locales.ResStatus(cx, strconv.Itoa(r.StatusCode))),
		}},
		core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12}, Children: []core.Node{
			core.View{StyleFunc: func() core.Style {
				return core.Style{Padding: core.Symmetric(4, 16), CornerRadius: 12, Background: themeColor(cx, bg)}
			}, Children: []core.Node{core.Text{Content: r.Grade, StyleFunc: func() core.Style {
				return ui.TypeHeading.Merge(core.Style{Color: themeColor(cx, fg), FontWeight: ui.Bold})
			}}}},
			muted(locales.ResPoints(cx, r.Score)),
		}},
	)

	headers := func(list []checker.HeaderInfo, withValue bool) []core.Node {
		var out []core.Node
		for _, h := range list {
			line := h.Name
			if withValue && h.Value != "" {
				line += ": " + h.Value
			}
			out = append(out, text(line))
			for _, issue := range h.Issues {
				out = append(out, body("  "+issue, tone("warn")))
			}
		}
		return out
	}
	kids = append(kids,
		section(cx, locales.ResPresent(cx), headers(r.PresentHeaders, true)),
		section(cx, locales.ResMissingTitle(cx), headers(r.MissingHeaders, false)))

	var rules []core.Node
	for _, sr := range r.ScoreRules {
		sign, name := "+", "ok"
		if sr.Modifier < 0 {
			sign, name = "−", "err"
		}
		label := fmt.Sprintf("%s%d", sign, abs(sr.Modifier))
		desc := sr.Description
		if !sr.Applied {
			desc = locales.ResRuleNotApplied(cx, desc)
			name = ""
		}
		color := colors.Muted
		if name != "" {
			color = tone(name)
		}
		rules = append(rules, core.View{Style: core.Style{Direction: core.Row, Gap: 8}, Children: []core.Node{
			core.Text{Content: label, StyleFunc: func() core.Style {
				return ui.TypeBody.Merge(core.Style{Color: color(), FontWeight: ui.Bold, Width: core.Pt(32)})
			}},
			core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1)}, Children: []core.Node{text(desc)}},
		}})
	}
	kids = append(kids, section(cx, locales.ResRules(cx), rules))

	if len(r.InfoHeaders) > 0 {
		kids = append(kids, section(cx, locales.ResInfo(cx), headers(r.InfoHeaders, true)))
	}
	if len(r.CacheHeaders) > 0 {
		kids = append(kids, section(cx, locales.ResCache(cx), headers(r.CacheHeaders, true)))
	}
	if len(r.Cookies) > 0 {
		var lines []core.Node
		for _, c := range r.Cookies {
			lines = append(lines, text(c.Name+" · "+cookieFlags(cx, &c)))
			for _, issue := range c.Issues {
				lines = append(lines, body("  "+issue, tone("warn")))
			}
		}
		kids = append(kids, section(cx, locales.ResCookies(cx), lines))
	}
	if c := r.CORS; c != nil {
		var lines []core.Node
		add := func(msg string) { lines = append(lines, text(msg)) }
		if c.AllowOrigin != "" {
			add(locales.ResCORSOrigin(cx, c.AllowOrigin))
		}
		if c.AllowMethods != "" {
			add(locales.ResCORSMethods(cx, c.AllowMethods))
		}
		if c.AllowHeaders != "" {
			add(locales.ResCORSHeaders(cx, c.AllowHeaders))
		}
		if c.AllowCredentials {
			add(locales.ResCORSCredentials(cx))
		}
		for _, issue := range c.Issues {
			lines = append(lines, body(issue, tone("warn")))
		}
		kids = append(kids, section(cx, locales.ResCORS(cx), lines))
	}
	if d := r.Redirection; d != nil {
		https := locales.ResRedirNoHTTPS(cx)
		if d.IsHTTPS {
			https = locales.ResRedirHTTPS(cx)
		}
		lines := []core.Node{text(locales.ResRedirLine(cx, d.FromURL, d.ToURL, d.HopsCount)), muted(https)}
		for _, issue := range d.Issues {
			lines = append(lines, body(issue, tone("warn")))
		}
		kids = append(kids, section(cx, locales.ResRedirection(cx), lines))
	}
	return panel(kids)
}

// cookieFlags says a cookie's attributes.
func cookieFlags(cx *core.Scope, c *checker.CookieInfo) string {
	pick := func(ok bool, yes, no string) string {
		if ok {
			return yes
		}
		return no
	}
	same := locales.ResNoSameSite(cx)
	if c.SameSite != "" {
		same = locales.ResSameSite(cx, c.SameSite)
	}
	return strings.Join([]string{
		pick(c.Secure, locales.ResFlagSecure(cx), locales.ResFlagNoSecure(cx)),
		pick(c.HttpOnly, locales.ResFlagHTTPOnly(cx), locales.ResFlagNoHTTPOnly(cx)),
		same,
	}, ", ")
}

// panel scrolls the detail's content under its padding.
func panel(kids []core.Node) core.Node {
	return core.Scroll{Style: core.Style{FlexGrow: 1}, Children: []core.Node{
		core.View{Style: core.Style{Gap: 10, Padding: core.All(16)}, Children: kids},
	}}
}

// section is a titled list of lines; "none" when it has no line.
func section(cx *core.Scope, title string, lines []core.Node) core.Node {
	colors := ui.ColorsOf(cx)
	if len(lines) == 0 {
		lines = []core.Node{core.Text{Content: locales.ResNone(cx),
			StyleFunc: func() core.Style { return ui.TypeBody.Merge(core.Style{Color: colors.Muted()}) }}}
	}
	head := core.Text{Content: title, Role: core.RoleHeader, StyleFunc: func() core.Style {
		return ui.TypeCaption.Merge(core.Style{Color: colors.Muted(), FontWeight: ui.Bold})
	}}
	return core.View{Style: core.Style{Gap: 4}, Children: append([]core.Node{head}, lines...)}
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

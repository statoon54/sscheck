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

// The detail panel takes detailShare percent of the results area, between
// minDetailWidth and maxDetailWidth points.
const (
	detailShare    = 40
	minDetailWidth = 340
	maxDetailWidth = 520
)

// collapsedLines is how many lines of a header's value show before "Show
// all"; longValue is the length from which a value is taken to need it (a
// line holds some 40 characters of the panel's monospace caption).
const (
	collapsedLines = 3
	longValue      = 100
)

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
			return core.Style{Width: core.Pct(detailShare), MinWidth: core.Pt(minDetailWidth), MaxWidth: core.Pt(maxDetailWidth),
				FlexShrink: core.NoShrink, CornerRadius: 6, Background: themeColor(cx, "inset"), Overflow: core.Hidden}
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

// detailOf is the panel of one site: who it is, its grade, then what the
// scan found, each family of findings in its own section of cards. The
// identity stays at the top while the findings scroll.
func detailOf(cx *core.Scope, s *State, r *checker.Result) core.Node {
	colors := ui.ColorsOf(cx)
	rows := rowBuilder{cx: cx}

	title := core.Text{TestID: "detail-title", Content: r.Target, Selectable: core.SelectableOn,
		StyleFunc: func() core.Style {
			return ui.TypeTitle.Merge(core.Style{Color: colors.Text(), FontFamily: core.FontMonospace})
		}}
	if r.Error != "" {
		return detailPanel(cx, []core.Node{title}, []core.Node{errorCard(cx, r.Error)})
	}
	bg, fg := gradeTones(r.Grade)
	head := []core.Node{
		title,
		core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6, MinWidth: core.Pt(0)}, Children: []core.Node{
			siteLink(cx, s, "detail-link", siteURL(r), siteURL(r)),
			rows.caption(locales.ResStatus(cx, strconv.Itoa(r.StatusCode))),
		}},
		core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12}, Children: []core.Node{
			core.View{StyleFunc: func() core.Style {
				return core.Style{Padding: core.Symmetric(4, 16), CornerRadius: 12, Background: themeColor(cx, bg)}
			}, Children: []core.Node{core.Text{TestID: "detail-grade", Content: r.Grade, StyleFunc: func() core.Style {
				return ui.TypeHeading.Merge(core.Style{Color: themeColor(cx, fg), FontWeight: ui.Bold})
			}}}},
			rows.caption(locales.ResPoints(cx, r.Score)),
		}},
	}

	if r.CertificateError != "" {
		head = append(head, core.View{TestID: "detail-cert-warning", Style: core.Style{Direction: core.Row, Gap: 6}, Children: []core.Node{
			core.View{Style: core.Style{FlexShrink: core.NoShrink, Padding: core.Edges{Top: 2}},
				Children: []core.Node{ui.Icon(lucide.TriangleAlert, 14, rows.tone("warn"))}},
			core.Text{Content: locales.ResCertWarning(cx, r.CertificateError), Selectable: core.SelectableOn,
				Style:     core.Style{FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)},
				StyleFunc: func() core.Style { return ui.TypeCaption.Merge(core.Style{Color: themeColor(cx, "warn")}) }},
		}})
	}

	var sections []core.Node
	add := func(id, title string, lines []core.Node) {
		sections = append(sections, rows.section(id, title, lines, len(sections) == 0))
	}
	add("present", locales.ResPresent(cx), rows.headers(r.PresentHeaders, true))
	add("missing", locales.ResMissingTitle(cx), rows.missing(r.MissingHeaders))
	add("rules", locales.ResRules(cx), rows.rules(r.ScoreRules))
	if len(r.InfoHeaders) > 0 {
		add("info", locales.ResInfo(cx), rows.headers(r.InfoHeaders, true))
	}
	if len(r.CacheHeaders) > 0 {
		add("cache", locales.ResCache(cx), rows.headers(r.CacheHeaders, true))
	}
	if len(r.Cookies) > 0 {
		var lines []core.Node
		for _, c := range r.Cookies {
			lines = append(lines, rows.entry(c.Name, cookieFlags(cx, &c), c.Issues, false))
		}
		add("cookies", locales.ResCookies(cx), lines)
	}
	if c := r.CORS; c != nil {
		var lines []core.Node
		field := func(msg string) { lines = append(lines, rows.entryRow(rows.plain(msg), nil)) }
		if c.AllowOrigin != "" {
			field(locales.ResCORSOrigin(cx, c.AllowOrigin))
		}
		if c.AllowMethods != "" {
			field(locales.ResCORSMethods(cx, c.AllowMethods))
		}
		if c.AllowHeaders != "" {
			field(locales.ResCORSHeaders(cx, c.AllowHeaders))
		}
		if c.AllowCredentials {
			field(locales.ResCORSCredentials(cx))
		}
		if len(c.Issues) > 0 {
			lines = append(lines, rows.entryRow(nil, c.Issues))
		}
		add("cors", locales.ResCORS(cx), lines)
	}
	if d := r.Redirection; d != nil {
		https := locales.ResRedirNoHTTPS(cx)
		if d.IsHTTPS {
			https = locales.ResRedirHTTPS(cx)
		}
		lines := []core.Node{rows.entryRow(core.View{Style: core.Style{Gap: 2}, Children: []core.Node{
			rows.plain(locales.ResRedirLine(cx, d.FromURL, d.ToURL, d.HopsCount)), rows.caption(https)}}, d.Issues)}
		add("redirection", locales.ResRedirection(cx), lines)
	}
	return detailPanel(cx, head, sections)
}

// detailPanel is the detail: head, fixed at the top above a divider, then
// body, which scrolls under its padding with the scroll bar at the panel's
// edge.
func detailPanel(cx *core.Scope, head, body []core.Node) core.Node {
	return core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinHeight: core.Pt(0)}, Children: []core.Node{
		core.View{StyleFunc: func() core.Style {
			return core.Style{Gap: 8, Padding: core.All(16), FlexShrink: core.NoShrink,
				Borders: core.Edges{Bottom: 1}, BorderColor: themeColor(cx, "line")}
		}, Children: head},
		core.Scroll{TestID: "detail-scroll", Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1)}, Children: []core.Node{
			core.View{Style: core.Style{Gap: 14, Padding: core.All(16)}, Children: body},
		}},
	}}
}

// errorCard shows a failed site's error whole, in the error's colors.
func errorCard(cx *core.Scope, msg string) core.Node {
	return core.View{TestID: "detail-error", StyleFunc: func() core.Style {
		return core.Style{Direction: core.Row, Gap: 8, Padding: core.All(12), CornerRadius: 6,
			Background: themeColor(cx, "errbg"), Borders: core.Edges{Top: 1, Right: 1, Bottom: 1, Left: 1}, BorderColor: themeColor(cx, "err")}
	}, Children: []core.Node{
		core.View{Style: core.Style{FlexShrink: core.NoShrink, Padding: core.Edges{Top: 1}},
			Children: []core.Node{ui.Icon(lucide.CircleX, 16, func() core.Color { return themeColor(cx, "err") })}},
		core.Text{Content: msg, Selectable: core.SelectableOn, Style: core.Style{FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)},
			StyleFunc: func() core.Style { return ui.TypeBody.Merge(core.Style{Color: themeColor(cx, "err")}) }},
	}}
}

// rowBuilder makes the detail's rows; n numbers the header entries, which
// the tests' IDs follow.
type rowBuilder struct {
	cx *core.Scope
	n  int
}

func (b *rowBuilder) tone(name string) func() core.Color {
	return func() core.Color { return themeColor(b.cx, name) }
}

// text is a wrapping text in color: body size, or caption and monospace as
// extra says.
func (b *rowBuilder) text(content string, color func() core.Color, small, mono bool) core.Text {
	return core.Text{Content: content, Style: core.Style{FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)},
		StyleFunc: func() core.Style {
			base := ui.TypeBody
			if small {
				base = ui.TypeCaption
			}
			st := base.Merge(core.Style{Color: color()})
			if mono {
				st.FontFamily = core.FontMonospace
			}
			return st
		}}
}

func (b *rowBuilder) plain(s string) core.Node {
	return b.text(s, ui.ColorsOf(b.cx).Text, false, false)
}

func (b *rowBuilder) caption(s string) core.Node {
	return b.text(s, ui.ColorsOf(b.cx).Muted, false, false)
}

// section is a titled group: its caption, in small capitals with the count
// of its lines, over a card whose lines are separated by thin rules. A
// section that is not the first has a rule above it.
func (b *rowBuilder) section(id, title string, lines []core.Node, first bool) core.Node {
	cx := b.cx
	colors := ui.ColorsOf(cx)
	count := len(lines)
	if count == 0 {
		lines = []core.Node{core.View{Style: core.Style{Padding: core.Symmetric(8, 10)},
			Children: []core.Node{b.caption(locales.ResNone(cx))}}}
	}
	head := core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8}, Children: []core.Node{
		core.Text{TestID: "detail-section-" + id + "-title", Content: title, Role: core.RoleHeader,
			StyleFunc: func() core.Style {
				return ui.TypeCaption.Merge(core.Style{Color: colors.Muted(), FontWeight: ui.Bold,
					TextTransform: core.TextTransformUppercase, LetterSpacing: 0.6})
			}},
		core.View{StyleFunc: func() core.Style {
			return core.Style{Padding: core.Symmetric(0, 7), CornerRadius: 8, Background: themeColor(cx, "line")}
		}, Children: []core.Node{core.Text{TestID: "detail-section-" + id + "-count", Content: strconv.Itoa(count),
			StyleFunc: func() core.Style {
				return ui.TypeCaption.Merge(core.Style{Color: colors.Muted(), FontWeight: ui.Bold})
			}}}},
	}}
	cards := make([]core.Node, len(lines))
	for i, l := range lines {
		cards[i] = core.View{StyleFunc: func() core.Style {
			st := core.Style{Padding: core.Symmetric(8, 10), BorderColor: themeColor(cx, "line")}
			if i > 0 {
				st.Borders = core.Edges{Top: 1}
			}
			return st
		}, Children: []core.Node{l}}
	}
	card := core.View{TestID: "detail-section-" + id, StyleFunc: func() core.Style {
		return core.Style{CornerRadius: 6, Overflow: core.Hidden, Background: themeColor(cx, "bg"),
			Borders: core.Edges{Top: 1, Right: 1, Bottom: 1, Left: 1}, BorderColor: themeColor(cx, "line")}
	}, Children: cards}
	return core.View{StyleFunc: func() core.Style {
		st := core.Style{Gap: 8}
		if !first {
			st.Borders = core.Edges{Top: 1}
			st.BorderColor = themeColor(cx, "line")
			st.Padding = core.Edges{Top: 14}
		}
		return st
	}, Children: []core.Node{head, card}}
}

// headers are the entries of the headers list: name, value and issues.
func (b *rowBuilder) headers(list []checker.HeaderInfo, withValue bool) []core.Node {
	var out []core.Node
	for _, h := range list {
		value := ""
		if withValue {
			value = h.Value
		}
		out = append(out, b.entry(h.Name, value, h.Issues, true))
	}
	return out
}

// entry is a header's row: its name on a line of its own, with a check or,
// when it has issues, a warning; the value under it in monospace, cut to
// collapsedLines with a toggle when long, whole in the tooltip; then each
// issue on its own line.
func (b *rowBuilder) entry(name, value string, issues []string, mono bool) core.Node {
	cx := b.cx
	colors := ui.ColorsOf(cx)
	i := b.n
	b.n++
	icon, tint := lucide.CircleCheck, b.tone("ok")
	if len(issues) > 0 {
		icon, tint = lucide.TriangleAlert, b.tone("warn")
	}
	nameRow := core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6}, Children: []core.Node{
		ui.Icon(icon, 14, tint),
		core.Text{TestID: fmt.Sprintf("detail-header-%d", i), Content: name, Selectable: core.SelectableOn,
			Style: core.Style{FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)},
			StyleFunc: func() core.Style {
				return ui.TypeBody.Merge(core.Style{Color: colors.Text(), FontWeight: ui.Semibold})
			}},
	}}
	kids := []core.Node{nameRow}
	var tip []core.Node
	if value != "" {
		expanded := core.NewSignal(cx, false)
		long := len(value) > longValue
		style := core.Style{FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)}
		if mono {
			style.FontFamily = core.FontMonospace
		}
		kids = append(kids, core.Dynamic(func(cx *core.Scope) core.Node {
			lines := collapsedLines
			if expanded.Get() {
				lines = 0
			}
			return core.Text{TestID: fmt.Sprintf("detail-value-%d", i), Content: value, MaxLines: lines, Selectable: core.SelectableOn,
				Style: style, StyleFunc: func() core.Style {
					return ui.TypeCaption.Merge(core.Style{Color: colors.Muted()})
				}}
		}))
		if long {
			kids = append(kids, core.View{TestID: fmt.Sprintf("detail-more-%d", i), Role: core.RoleButton,
				Focusable: func() bool { return true },
				LabelFunc: func() string {
					if expanded.Get() {
						return locales.ResShowLess(cx)
					}
					return locales.ResShowAll(cx)
				},
				OnPress: func(core.PressEvent) { expanded.Update(func(v bool) bool { return !v }) },
				Style:   core.Style{AlignSelf: core.AlignStart, CornerRadius: 4}.Merge(pointer),
				Children: []core.Node{core.Text{ContentFunc: func() string {
					if expanded.Get() {
						return locales.ResShowLess(cx)
					}
					return locales.ResShowAll(cx)
				}, StyleFunc: func() core.Style {
					return ui.TypeCaption.Merge(core.Style{Color: colors.Accent(), FontWeight: ui.Semibold})
				}}}})
		}
		tip = append(tip, valueTooltip(cx, value))
	}
	return b.entryRow(core.View{Style: core.Style{Gap: 3}, Children: kids}, issues, tip...)
}

// entryRow is a row of content over its issues, each on a line of its own
// with a warning icon, the row's tooltip being tip when there is one.
func (b *rowBuilder) entryRow(content core.Node, issues []string, tip ...core.Node) core.Node {
	kids := []core.Node{}
	if content != nil {
		kids = append(kids, content)
	}
	for _, issue := range issues {
		kids = append(kids, core.View{Style: core.Style{Direction: core.Row, Gap: 6}, Children: []core.Node{
			core.View{Style: core.Style{FlexShrink: core.NoShrink, Padding: core.Edges{Top: 2}},
				Children: []core.Node{ui.Icon(lucide.TriangleAlert, 12, b.tone("warn"))}},
			b.text(issue, b.tone("warn"), true, false),
		}})
	}
	v := core.View{Style: core.Style{Gap: 4}, Children: kids}
	if len(tip) > 0 {
		v.Tooltip = tip[0]
	}
	return v
}

// valueTooltip shows a value whole.
func valueTooltip(cx *core.Scope, value string) core.Node {
	colors := ui.ColorsOf(cx)
	return core.View{Style: core.Style{CornerRadius: 4, Padding: core.Symmetric(4, 8), MaxWidth: core.Pt(420)},
		StyleFunc: func() core.Style { return core.Style{Background: colors.Text()} },
		Children: []core.Node{core.Text{Content: value, StyleFunc: func() core.Style {
			return ui.TypeCaption.Merge(core.Style{Color: colors.Background(), FontFamily: core.FontMonospace})
		}}}}
}

// missing are the rows of the headers the site lacks: a cross and the name.
func (b *rowBuilder) missing(list []checker.HeaderInfo) []core.Node {
	colors := ui.ColorsOf(b.cx)
	var out []core.Node
	for _, h := range list {
		out = append(out, core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6}, Children: []core.Node{
			ui.Icon(lucide.CircleX, 14, b.tone("err")),
			b.text(h.Name, colors.Text, false, true),
		}})
	}
	return out
}

// rules are the rows of the score rules: a pill of the modifier, then the
// rule, both muted when it did not apply.
func (b *rowBuilder) rules(list []checker.ScoreRule) []core.Node {
	cx := b.cx
	colors := ui.ColorsOf(cx)
	var out []core.Node
	for _, sr := range list {
		sign, bg, fg := "+", "okbg", "okfg"
		if sr.Modifier < 0 {
			sign, bg, fg = "−", "errbg", "err"
		}
		desc := sr.Description
		pill := func() core.Style {
			return core.Style{Width: core.Pt(40), FlexShrink: core.NoShrink, AlignItems: core.AlignCenter, Padding: core.Symmetric(1, 0),
				CornerRadius: 4, Background: themeColor(cx, bg)}
		}
		pillColor := b.tone(fg)
		if !sr.Applied {
			desc = locales.ResRuleNotApplied(cx, desc)
			pill = func() core.Style {
				return core.Style{Width: core.Pt(40), FlexShrink: core.NoShrink, AlignItems: core.AlignCenter, Padding: core.Symmetric(1, 0),
					CornerRadius: 4, Borders: core.Edges{Top: 1, Right: 1, Bottom: 1, Left: 1}, BorderColor: themeColor(cx, "line")}
			}
			pillColor = colors.Muted
		}
		color := colors.Text
		if !sr.Applied {
			color = colors.Muted
		}
		out = append(out, core.View{Style: core.Style{Direction: core.Row, Gap: 8}, Children: []core.Node{
			core.View{StyleFunc: pill, Children: []core.Node{core.Text{Content: fmt.Sprintf("%s%d", sign, abs(sr.Modifier)),
				StyleFunc: func() core.Style {
					return ui.TypeBody.Merge(core.Style{Color: pillColor(), FontWeight: ui.Bold})
				}}}},
			b.text(desc, color, false, false),
		}})
	}
	return out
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

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

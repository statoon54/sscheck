package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/statoon54/sscheck/cmd/sscheck-gui/locales"
	"github.com/statoon54/sscheck/internal/checker"
	"github.com/statoon54/sscheck/internal/targets"
)

// ImportScreen imports the servers to scan.
type ImportScreen struct{ S *State }

// readError says which picked file could not be read, and why.
type readError struct {
	Name string
	Err  error
}

func (e *readError) Error() string { return e.Name + ": " + e.Err.Error() }
func (e *readError) Unwrap() error { return e.Err }

// readTargetFiles reads the targets of every file, in order. If one file
// cannot be read it returns none and a *readError naming it.
func readTargetFiles(files []core.File) ([]string, error) {
	var all []string
	for _, f := range files {
		name := f.Name
		if name == "" {
			name = filepath.Base(f.Path)
		}
		list, err := readTargets(&f)
		if err != nil {
			return nil, &readError{Name: name, Err: err}
		}
		all = append(all, list...)
	}
	return all, nil
}

func readTargets(f *core.File) ([]string, error) {
	r, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	defer r.Close() //nolint:errcheck // read-only
	list, err := targets.Parse(r)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	return list, nil
}

// validTargets splits list into the targets that can be scanned, with their
// scheme in lower case, and the lines that cannot, as typed.
func validTargets(list []string) (valid, invalid []string) {
	for _, t := range list {
		if n, err := targets.Normalize(t); err != nil {
			invalid = append(invalid, t)
		} else {
			valid = append(valid, n)
		}
	}
	return valid, invalid
}

// invalidMessage names the lines that were left out, or is empty.
func invalidMessage(cx *core.Scope, invalid []string) string {
	if len(invalid) == 0 {
		return ""
	}
	shown := make([]string, len(invalid))
	for i, t := range invalid {
		shown[i] = checker.MaskURL(t)
	}
	return locales.ImportInvalid(cx, len(invalid), strings.Join(shown, ", "))
}

// Render shows the screen.
func (sc ImportScreen) Render(cx *core.Scope) core.Node {
	s := sc.S
	colors := ui.ColorsOf(cx)
	text := core.NewSignal(cx, "")
	errMsg := s.ImportErr

	openFile := func() {
		cx.PickFiles(core.PickFilesOptions{Multiple: true, Types: []string{".txt"}}, func(files []core.File, err error) {
			if err != nil {
				errMsg.Set(err.Error())
				return
			}
			if len(files) == 0 {
				return
			}
			// Read off the engine; the list changes only if all read. The
			// answer comes through the app's scope, so leaving the screen
			// meanwhile does not lose it.
			root := s.root
			go func() {
				list, err := readTargetFiles(files)
				root.Post(func() {
					if err != nil {
						if re, ok := errors.AsType[*readError](err); ok {
							errMsg.Set(locales.ImportReadError(root, re.Name, re.Err.Error()))
						} else {
							errMsg.Set(err.Error())
						}
						return
					}
					valid, invalid := validTargets(list)
					s.AddTargets(valid)
					errMsg.Set(invalidMessage(root, invalid))
				})
			}()
		})
	}
	add := func() {
		list, err := targets.Parse(strings.NewReader(text.GetUntracked()))
		if err != nil {
			errMsg.Set(err.Error())
			return
		}
		valid, invalid := validTargets(list)
		s.AddTargets(valid)
		// Invalid lines stay in the box, to be corrected.
		text.Set(strings.Join(invalid, "\n"))
		errMsg.Set(invalidMessage(cx, invalid))
	}
	clearAll := func() {
		s.ClearTargets()
		errMsg.Set("")
	}

	head := core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8}, Children: []core.Node{
		core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1)}, Children: []core.Node{
			core.Text{TestID: idPageTitle, Role: core.RoleHeader, ContentFunc: func() string { return locales.ImportTitle(cx) },
				StyleFunc: func() core.Style { return ui.TypeHeading.Merge(core.Style{Color: colors.Text()}) }},
			core.Text{ContentFunc: func() string { return locales.ImportSubtitle(cx) },
				StyleFunc: func() core.Style { return ui.TypeBody.Merge(core.Style{Color: colors.Muted()}) }},
		}},
		ui.Button{Style: pointer, TestID: "open-file", TextFunc: func() string { return locales.ImportOpenFile(cx) },
			Icon: lucide.FolderOpen, OnPress: openFile},
		ui.Button{Style: pointer, TestID: "clear", Variant: ui.ButtonSecondary, TextFunc: func() string { return locales.ImportClear(cx) },
			Icon: lucide.Trash, OnPress: clearAll},
	}}

	pasteCol := core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), Gap: 8}, Children: []core.Node{
		ui.Input{TestID: "paste-input", Multiline: true, Value: text.Get, OnChange: text.Set,
			LabelFunc:       func() string { return locales.ImportPasteLabel(cx) },
			PlaceholderFunc: func() string { return locales.ImportPastePlaceholder(cx) },
			Style:           core.Style{FlexGrow: 1, FontFamily: core.FontMonospace}},
		ui.Button{Style: pointer, TestID: "paste-add", Variant: ui.ButtonSecondary, TextFunc: func() string { return locales.ImportPasteAdd(cx) },
			OnPress: add},
	}}

	listCol := core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), FlexShrink: core.Shrink(1)}, Children: []core.Node{
		targetCard(cx, s)}}

	columns := core.View{Style: core.Style{Direction: core.Row, Gap: 16, FlexGrow: 1, FlexShrink: core.Shrink(1)},
		Children: []core.Node{pasteCol, listCol}}

	bar := core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12, FlexShrink: core.NoShrink},
		Children: []core.Node{
			core.Text{TestID: "target-count", Style: core.Style{FlexGrow: 1},
				ContentFunc: func() string { return locales.ImportCount(cx, s.Targets.Len(), s.Duplicates.Get()) },
				StyleFunc:   func() core.Style { return ui.TypeBody.Merge(core.Style{Color: colors.Muted()}) }},
			ui.Button{Style: pointer, TestID: "scan", Icon: lucide.Play,
				TextFunc: func() string { return locales.ImportScan(cx, s.Targets.Len()) },
				Disabled: func() bool { return s.Targets.Len() == 0 || s.Running.Get() },
				OnPress:  func() { s.StartScan(cx) }},
		}}

	return core.View{Style: core.Style{FlexGrow: 1, Gap: 16, Padding: core.All(24)}, Children: []core.Node{
		head,
		core.Show{When: func() bool { return errMsg.Get() != "" }, Then: func(cx *core.Scope) core.Node {
			return banner(cx, "import-error", errMsg.Get)
		}},
		columns,
		bar,
	}}
}

// removeAt takes the target at index i out of the list.
func removeAt(s *State, i int) {
	if i >= 0 && i < s.Targets.Len() {
		s.Targets.Delete(s.Targets.KeyAt(i))
	}
}

// splitTarget cuts a target into the scheme it is scanned with, its host,
// and the rest (port, path, query). explicit says the user typed the scheme;
// without one the checker's choice applies: http for an IP address, else https.
func splitTarget(target string) (scheme, host, rest string, explicit bool) {
	_, after, explicit := strings.Cut(target, "://")
	if !explicit {
		after = target
	}
	scheme, _, _ = strings.Cut(checker.NormalizeURL(target), "://")
	end := strings.IndexAny(after, ":/?#")
	if strings.HasPrefix(after, "[") { // an IPv6 address: its colons belong to it
		if i := strings.Index(after, "]"); i >= 0 {
			end = i + 1
		}
	}
	if end < 0 {
		return scheme, after, "", explicit
	}
	return scheme, after[:end], after[end:], explicit
}

// targetCard is the list of the servers to scan: a header with its count,
// then a row per server, or a hint while there is none.
func targetCard(cx *core.Scope, s *State) core.Node {
	colors := ui.ColorsOf(cx)
	header := core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8,
		Padding: core.Symmetric(10, 14), FlexShrink: core.NoShrink, Borders: core.Edges{Bottom: 1}},
		StyleFunc: func() core.Style { return core.Style{BorderColor: colors.Border()} },
		Children: []core.Node{
			core.Text{ContentFunc: func() string { return locales.ImportListLabel(cx) }, Role: core.RoleHeader,
				Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1)},
				StyleFunc: func() core.Style {
					return ui.TypeTitle.Merge(core.Style{Color: colors.Text()})
				}},
			core.View{TestID: "target-badge", Style: core.Style{Padding: core.Symmetric(1, 9), CornerRadius: 10, FlexShrink: core.NoShrink},
				StyleFunc: func() core.Style { return core.Style{Background: ui.Alpha(colors.Accent(), 0.14)} },
				Children: []core.Node{core.Text{ContentFunc: func() string { return strconv.Itoa(s.Targets.Len()) },
					StyleFunc: func() core.Style {
						return ui.TypeBody.Merge(core.Style{Color: colors.Accent(), FontWeight: ui.Bold})
					}}}},
		}}

	list := core.List{TestID: "target-list", Count: s.Targets.Len, EstimatedSize: targetRowHeight,
		Key: func(i int) any { return s.Targets.KeyAt(i) },
		Row: func(cx *core.Scope, row core.ListRow) core.Node { return targetRow(cx, s, row) }}

	empty := core.Show{When: func() bool { return s.Targets.Len() == 0 }, Then: func(cx *core.Scope) core.Node {
		return core.View{TestID: "target-empty", Style: core.Style{FlexGrow: 1, AlignItems: core.AlignCenter,
			JustifyContent: core.JustifyCenter, Gap: 10, Padding: core.All(24)}, Children: []core.Node{
			ui.Icon(lucide.ListPlus, 32, colors.Faint),
			core.Text{ContentFunc: func() string { return locales.ImportEmpty(cx) }, Style: core.Style{TextAlign: core.TextAlignCenter},
				StyleFunc: func() core.Style { return ui.TypeBody.Merge(core.Style{Color: colors.Muted()}) }},
		}}
	}}

	return core.View{LabelFunc: func() string { return locales.ImportListLabel(cx) },
		Style: core.Style{FlexGrow: 1, CornerRadius: 8, BorderWidth: 1, Overflow: core.Hidden},
		StyleFunc: func() core.Style {
			return core.Style{Background: colors.Inset(), BorderColor: colors.Border()}
		},
		Children: []core.Node{header, empty, list}}
}

// targetRowHeight is the height of a server's row.
const targetRowHeight = 40

// targetRow is a server: how it is scanned (http or https), its host and
// the rest of its address, and the button that takes it out.
func targetRow(cx *core.Scope, s *State, row core.ListRow) core.Node {
	colors := ui.ColorsOf(cx)
	// The row shows the target without its user and password.
	target := func() string { t, _ := s.Targets.At(row.Index()); return checker.MaskURL(t) }
	parts := func() (scheme, host, rest string, explicit bool) { return splitTarget(target()) }
	id := func(prefix string) func() string {
		return func() string { return fmt.Sprintf("%s-%d", prefix, row.Index()) }
	}
	scheme := func() string { sc, _, _, _ := parts(); return strings.ToUpper(sc) }

	label := func() string {
		if _, _, _, explicit := parts(); !explicit {
			sc := scheme()
			return locales.ImportSchemeAuto(cx, sc, strings.ToLower(sc))
		}
		return scheme()
	}
	badge := core.View{Tooltip: tooltip(cx, label),
		Style: core.Style{Padding: core.Symmetric(1, 8), CornerRadius: 4, FlexShrink: core.NoShrink, Width: core.Pt(60),
			AlignItems: core.AlignCenter},
		StyleFunc: func() core.Style {
			sc, _, _, explicit := parts()
			switch {
			case !explicit: // outlined and muted: it was not typed
				return core.Style{BorderWidth: 1, BorderColor: colors.Border()}
			case sc == "http":
				return core.Style{Background: themeColor(cx, "warnbg")}
			default:
				return core.Style{Background: themeColor(cx, "okbg")}
			}
		},
		Children: []core.Node{core.Text{TestIDFunc: id("scheme"), ContentFunc: scheme, LabelFunc: label, MaxLines: 1,
			StyleFunc: func() core.Style {
				sc, _, _, explicit := parts()
				c := colors.Muted()
				switch {
				case !explicit:
				case sc == "http":
					c = themeColor(cx, "warnfg")
				default:
					c = themeColor(cx, "okfg")
				}
				return ui.TypeCaption.Merge(core.Style{Color: c, FontWeight: ui.Bold})
			}}}}

	address := core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, FlexGrow: 1, FlexShrink: core.Shrink(1),
		MinWidth: core.Pt(0), Overflow: core.Hidden},
		Tooltip: tooltip(cx, target),
		Children: []core.Node{
			// The host keeps its width; a long path is cut first.
			core.Text{TestIDFunc: id("host"), MaxLines: 1, Style: core.Style{FlexShrink: core.Shrink(1), MinWidth: core.AutoMinimum},
				ContentFunc: func() string { _, h, _, _ := parts(); return h },
				StyleFunc: func() core.Style {
					return ui.TypeBody.Merge(core.Style{Color: colors.Text(), FontFamily: core.FontMonospace, FontWeight: ui.Bold})
				}},
			core.Text{TestIDFunc: id("rest"), MaxLines: 1, Style: core.Style{FlexShrink: core.Shrink(8)},
				ContentFunc: func() string { _, _, r, _ := parts(); return r },
				StyleFunc: func() core.Style {
					return ui.TypeBody.Merge(core.Style{Color: colors.Muted(), FontFamily: core.FontMonospace})
				}},
		}}

	remove := core.View{TestIDFunc: id("remove"), Role: core.RoleButton,
		Focusable: func() bool { return true }, LabelFunc: func() string { return locales.ImportRemove(cx, target()) },
		OnPress: func(core.PressEvent) { removeAt(s, row.Index()) },
		Style:   core.Style{Padding: core.All(6), CornerRadius: 4, FlexShrink: core.NoShrink}.Merge(pointer),
		StyleFunc: func() core.Style {
			return core.Style{Hover: &core.Style{Background: ui.Alpha(colors.Text(), 0.08)}}
		},
		Children: []core.Node{
			core.Icon{SVG: lucide.X(), Style: core.Style{Width: core.Pt(14), Height: core.Pt(14)},
				StyleFunc: func() core.Style { return core.Style{Color: colors.Muted()} }},
		}}

	return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10, Height: core.Pt(targetRowHeight),
		Padding: core.Edges{Left: 14, Right: 8}, Borders: core.Edges{Bottom: 1}},
		StyleFunc: func() core.Style {
			return core.Style{BorderColor: colors.Border(), Hover: &core.Style{Background: colors.Hover()}}
		},
		Children: []core.Node{badge, address, remove}}
}

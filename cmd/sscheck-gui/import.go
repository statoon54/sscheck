package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/statoon54/sscheck/cmd/sscheck-gui/locales"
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
	return locales.ImportInvalid(cx, len(invalid), strings.Join(invalid, ", "))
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
						var re *readError
						if errors.As(err, &re) {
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

	list := core.List{TestID: "target-list", Count: s.Targets.Len, EstimatedSize: 32,
		Key: func(i int) any { return s.Targets.KeyAt(i) },
		Row: func(cx *core.Scope, row core.ListRow) core.Node {
			target := func() string { t, _ := s.Targets.At(row.Index()); return t }
			return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8,
				Padding: core.Edges{Left: 10, Right: 4, Top: 2, Bottom: 2}}, Children: []core.Node{
				core.Text{ContentFunc: target, MaxLines: 1, Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1)},
					StyleFunc: func() core.Style {
						return ui.TypeBody.Merge(core.Style{Color: colors.Text(), FontFamily: core.FontMonospace})
					}},
				core.View{TestIDFunc: func() string { return fmt.Sprintf("remove-%d", row.Index()) }, Role: core.RoleButton,
					Focusable: func() bool { return true }, LabelFunc: func() string { return locales.ImportRemove(cx, target()) },
					OnPress: func(core.PressEvent) { removeAt(s, row.Index()) },
					Style:   core.Style{Padding: core.All(6), CornerRadius: 4}.Merge(pointer), Children: []core.Node{
						core.Icon{SVG: lucide.X(), Style: core.Style{Width: core.Pt(14), Height: core.Pt(14)},
							StyleFunc: func() core.Style { return core.Style{Color: colors.Muted()} }},
					}},
			}}
		}}
	listCol := core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), FlexShrink: core.Shrink(1)}, Children: []core.Node{
		core.View{LabelFunc: func() string { return locales.ImportListLabel(cx) },
			StyleFunc: func() core.Style {
				return core.Style{FlexGrow: 1, CornerRadius: 6, Background: themeColor(cx, "inset"), Overflow: core.Hidden}
			},
			Children: []core.Node{
				core.Show{When: func() bool { return s.Targets.Len() == 0 }, Then: func(cx *core.Scope) core.Node {
					return core.Text{ContentFunc: func() string { return locales.ImportEmpty(cx) },
						StyleFunc: func() core.Style {
							return ui.TypeBody.Merge(core.Style{Color: colors.Muted(), Padding: core.All(12)})
						}}
				}},
				list,
			}},
	}}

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

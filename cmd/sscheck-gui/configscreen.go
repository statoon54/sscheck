package main

import (
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/statoon54/sscheck/cmd/sscheck-gui/locales"
	"github.com/statoon54/sscheck/internal/config"
)

// headerRow is one custom header being edited.
type headerRow struct {
	Name, Value string
}

// indexedRow is a headerRow with its position, which keys its screen row:
// removing a header leaves the last screen row to go and the others show
// the headers that moved up, so a row's test ID is its position.
type indexedRow struct {
	Idx int
	headerRow
}

// ConfigForm is the configuration screen's edited copy of the saved
// configuration. It lives with the state so that edits survive a visit to
// another screen. Its Theme is not edited here: the theme is saved as soon
// as it is chosen, so it always follows the saved one.
type ConfigForm struct {
	s       *State
	cfg     *core.Signal[config.Config]
	rows    *core.Signal[[]headerRow]
	touched bool

	// Dirty says the form differs from the saved configuration.
	Dirty *core.Memo[bool]
	// ErrField says which field failed validation, as the YAML file names it.
	ErrField *core.Signal[string]
	// SaveErr is why the last save could not be written, or "".
	SaveErr *core.Signal[string]
	// Done says the form was just saved.
	Done *core.Signal[bool]
}

func newConfigForm(cx *core.Scope, s *State) *ConfigForm {
	f := &ConfigForm{
		s:        s,
		cfg:      core.NewSignalFunc(cx, config.Default(), configEqual),
		rows:     core.NewSignalFunc[[]headerRow](cx, nil, nil),
		ErrField: core.NewSignal(cx, ""),
		SaveErr:  core.NewSignal(cx, ""),
		Done:     core.NewSignal(cx, false),
	}
	f.Dirty = core.NewMemo(cx, func() bool { return !configEqual(f.Config(), s.Saved.Get()) })
	// Until the user edits, the form is the saved configuration, however
	// late the file is read.
	cx.Effect(func() {
		c := s.Saved.Get()
		if !f.touched {
			f.load(&c)
		}
	})
	return f
}

// load fills the form from c.
func (f *ConfigForm) load(c *config.Config) {
	f.cfg.Set(*c)
	names := slices.Sorted(maps.Keys(c.Headers))
	rows := make([]headerRow, len(names))
	for i, n := range names {
		rows[i] = headerRow{Name: n, Value: c.Headers[n]}
	}
	f.rows.Set(rows)
}

// Config is the configuration the form holds. Header rows left empty are
// not part of it.
func (f *ConfigForm) Config() config.Config {
	c := f.cfg.Get()
	c.Theme = f.s.Saved.Get().Theme
	c.Headers = nil
	for _, r := range f.rows.Get() {
		if r.Name == "" && r.Value == "" {
			continue
		}
		if c.Headers == nil {
			c.Headers = map[string]string{}
		}
		c.Headers[r.Name] = r.Value
	}
	return c
}

// edited notes the user changed something: the last result no longer holds.
func (f *ConfigForm) edited() {
	f.touched = true
	f.ErrField.Set("")
	f.SaveErr.Set("")
	f.Done.Set(false)
}

// edit changes the form's fields with fn.
func (f *ConfigForm) edit(fn func(*config.Config)) {
	f.edited()
	c := f.cfg.GetUntracked()
	fn(&c)
	f.cfg.Set(c)
}

func (f *ConfigForm) editRows(fn func([]headerRow) []headerRow) {
	f.edited()
	f.rows.Set(fn(slices.Clone(f.rows.GetUntracked())))
}

// Defaults fills the form with the default values, without saving.
func (f *ConfigForm) Defaults() {
	f.edited()
	c := config.Default()
	f.load(&c)
}

// Save validates the form and, if it is valid, saves it off the engine.
func (f *ConfigForm) Save() {
	f.ErrField.Set("")
	f.SaveErr.Set("")
	f.Done.Set(false)
	c := f.Config()
	// The theme shown, which may have just been chosen, or not been saved
	// as the file could not be read.
	c.Theme = f.s.Latest().Theme
	if !f.s.loaded || f.s.LoadErr.GetUntracked() != "" {
		c.Theme = f.s.Theme.GetUntracked()
	}
	if err := c.Validate(); err != nil {
		if ve, ok := errors.AsType[*config.ValidationError](err); ok {
			f.ErrField.Set(ve.Field)
		} else {
			f.SaveErr.Set(err.Error())
		}
		return
	}
	f.s.SaveConfig(c, func(err error) {
		if err != nil {
			f.SaveErr.Set(err.Error())
			return
		}
		// Edits made while writing are not saved: keep them.
		if configEqual(f.Config(), c) {
			f.touched = false
		}
		f.Done.Set(true)
	})
}

// ConfigScreen edits and saves the scan options.
type ConfigScreen struct{ S *State }

// Render shows the screen.
func (sc ConfigScreen) Render(cx *core.Scope) core.Node {
	s, f := sc.S, sc.S.Form
	colors := ui.ColorsOf(cx)
	muted := func() core.Style { return ui.TypeCaption.Merge(core.Style{Color: colors.Muted()}) }

	get := func() config.Config { return f.cfg.Get() }

	// fieldError says why field failed validation, under its row.
	fieldError := func(name string) core.Node {
		return core.Show{When: func() bool { return f.ErrField.Get() == name }, Then: func(cx *core.Scope) core.Node {
			return core.Text{
				TestID:      "cfg-error-" + name,
				Role:        core.RoleAlert,
				ContentFunc: func() string { return validationMessage(cx, name) },
				StyleFunc: func() core.Style {
					return ui.TypeCaption.Merge(
						core.Style{Color: colors.Danger(), Padding: core.Edges{Left: 12, Right: 12, Bottom: 6}},
					)
				},
			}
		}}
	}
	invalid := func(name string) func() bool { return func() bool { return f.ErrField.Get() == name } }

	number := func(id string, title func() string, value func() int, set func(*config.Config, int)) core.Node {
		return ui.FormRow{TitleFunc: title, Control: ui.NumberInput{TestID: id, LabelFunc: title, Step: 1,
			Invalid: invalid(strings.TrimPrefix(id, "cfg-")),
			Value:   func() float64 { return float64(value()) },
			OnChange: func(v float64) {
				f.edit(func(c *config.Config) { set(c, int(v)) })
			}}}
	}
	text := func(id, field string, title func() string, value func() string, set func(*config.Config, string)) core.Node {
		return ui.FormRow{
			TitleFunc: title,
			Control: core.View{Style: core.Style{Width: core.Pt(200)}, Children: []core.Node{
				ui.Input{TestID: id, LabelFunc: title, Value: value, Invalid: invalid(field),
					OnChange: func(v string) { f.edit(func(c *config.Config) { set(c, v) }) }}}},
		}
	}
	toggleDetail := func(id string, title, detail func() string, value func() bool, set func(*config.Config, bool)) core.Node {
		return ui.FormRow{TitleFunc: title, DetailFunc: detail, Control: ui.Switch{TestID: id, LabelFunc: title, Checked: value,
			OnChange: func(v bool) { f.edit(func(c *config.Config) { set(c, v) }) }}}
	}
	toggle := func(id string, title func() string, value func() bool, set func(*config.Config, bool)) core.Node {
		return toggleDetail(id, title, nil, value, set)
	}
	check := func(id string, title func() string, value func() bool, set func(*config.Config, bool)) core.Node {
		return core.View{Style: core.Style{Padding: core.Symmetric(8, 12)}, Children: []core.Node{
			ui.Checkbox{TestID: id, TextFunc: title, Checked: value,
				OnChange: func(v bool) { f.edit(func(c *config.Config) { set(c, v) }) }}}}
	}

	methods := make([]ui.Option[string], 0, 5)
	for _, m := range []string{"GET", "HEAD", "POST", "PUT", "DELETE"} {
		methods = append(methods, ui.Option[string]{Value: m, Label: m})
	}
	methodTitle := func() string { return locales.CfgMethod(cx) }

	execution := ui.FormSection{
		TitleFunc: func() string { return locales.CfgExecution(cx) },
		TestID:    "cfg-section-execution",
		Children: []core.Node{
			number("cfg-workers", func() string { return locales.CfgWorkers(cx) }, func() int { return get().Workers },
				func(c *config.Config, v int) { c.Workers = v }),
			fieldError("workers"),
			ui.FormRow{
				TitleFunc: methodTitle,
				Control: ui.Select[string]{TestID: "cfg-method", LabelFunc: methodTitle, Options: methods,
					Invalid: invalid("method"), Style: core.Style{Width: core.Pt(120)},
					Value:    func() string { return strings.ToUpper(get().Method) },
					OnChange: func(v string) { f.edit(func(c *config.Config) { c.Method = v }) }},
			},
			fieldError("method"),
			number("cfg-timeout", func() string { return locales.CfgTimeout(cx) }, func() int { return get().Timeout },
				func(c *config.Config, v int) { c.Timeout = v }),
			fieldError("timeout"),
		},
	}

	connection := ui.FormSection{
		TitleFunc: func() string { return locales.CfgConnection(cx) },
		TestID:    "cfg-section-connection",
		Children: []core.Node{
			text("cfg-port", "port", func() string { return locales.CfgPort(cx) }, func() string { return get().Port },
				func(c *config.Config, v string) { c.Port = v }),
			fieldError("port"),
			text(
				"cfg-proxy",
				"proxy",
				func() string { return locales.CfgProxy(cx) },
				func() string { return get().Proxy },
				func(c *config.Config, v string) { c.Proxy = v },
			),
			fieldError("proxy"),
			toggle(
				"cfg-follow",
				func() string { return locales.CfgFollow(cx) },
				func() bool { return get().FollowRedirects },
				func(c *config.Config, v bool) { c.FollowRedirects = v },
			),
			toggle(
				"cfg-redirect-check",
				func() string { return locales.CfgRedirectCheck(cx) },
				func() bool { return get().RedirectCheck },
				func(c *config.Config, v bool) { c.RedirectCheck = v },
			),
			toggleDetail(
				"cfg-hsts-preload",
				func() string { return locales.CfgHSTSPreload(cx) },
				func() string { return locales.CfgHSTSPreloadDetail(cx) },
				func() bool { return get().HSTSPreloadCheck },
				func(c *config.Config, v bool) { c.HSTSPreloadCheck = v },
			),
			toggle(
				"cfg-disable-ssl",
				func() string { return locales.CfgDisableSSL(cx) },
				func() bool { return get().DisableSSL },
				func(c *config.Config, v bool) { c.DisableSSL = v },
			),
		},
	}

	indexed := func() []indexedRow {
		rows := f.rows.Get()
		out := make([]indexedRow, len(rows))
		for i, r := range rows {
			out[i] = indexedRow{Idx: i, headerRow: r}
		}
		return out
	}
	headerRows := core.Each(indexed, func(r indexedRow) int { return r.Idx },
		func(cx *core.Scope, item func() indexedRow, index func() int) core.Node {
			i := core.Untracked(cx, item).Idx
			id := strconv.Itoa(i)
			setRow := func(fn func(*headerRow)) {
				f.editRows(func(rows []headerRow) []headerRow {
					if i < len(rows) {
						fn(&rows[i])
					}
					return rows
				})
			}
			nameLabel := func() string { return locales.CfgHeaderName(cx) }
			valueLabel := func() string { return locales.CfgHeaderValue(cx) }
			return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6,
				Padding: core.Symmetric(4, 12)}, Children: []core.Node{
				ui.Input{TestID: "cfg-header-name-" + id, LabelFunc: nameLabel,
					Value: func() string { return item().Name }, Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0)},
					OnChange: func(v string) { setRow(func(r *headerRow) { r.Name = v }) }},
				ui.Input{TestID: "cfg-header-value-" + id, LabelFunc: valueLabel,
					Value: func() string { return item().Value }, Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0)},
					OnChange: func(v string) { setRow(func(r *headerRow) { r.Value = v }) }},
				core.View{TestID: "cfg-header-remove-" + id, Role: core.RoleButton,
					Focusable: func() bool { return true },
					LabelFunc: func() string { return locales.CfgHeaderRemove(cx, strconv.Itoa(i+1)) },
					OnPress: func(core.PressEvent) {
						f.editRows(func(rows []headerRow) []headerRow {
							if i < len(rows) {
								rows = slices.Delete(rows, i, i+1)
							}
							return rows
						})
					},
					Style: core.Style{Padding: core.All(6), CornerRadius: 4}.Merge(pointer), Children: []core.Node{
						core.Icon{SVG: lucide.X(), Style: core.Style{Width: core.Pt(14), Height: core.Pt(14)},
							StyleFunc: func() core.Style { return core.Style{Color: colors.Muted()} }},
					}},
			}}
		})
	request := ui.FormSection{
		TitleFunc: func() string { return locales.CfgRequest(cx) },
		TestID:    "cfg-section-request",
		Children: []core.Node{
			text(
				"cfg-cookie",
				"cookie",
				func() string { return locales.CfgCookie(cx) },
				func() string { return get().Cookie },
				func(c *config.Config, v string) { c.Cookie = v },
			),
			core.Text{ContentFunc: func() string { return locales.CfgHeaders(cx) },
				StyleFunc: func() core.Style {
					return ui.TypeBody.Merge(
						core.Style{Color: colors.Text(), Padding: core.Edges{Left: 12, Right: 12, Top: 10}},
					)
				}},
			headerRows,
			fieldError("headers"),
			core.View{
				Style: core.Style{Padding: core.Symmetric(6, 12), AlignItems: core.AlignStart},
				Children: []core.Node{
					ui.Button{
						Style:    pointer,
						TestID:   "cfg-header-add",
						Variant:  ui.ButtonSecondary,
						Size:     ui.SizeSmall,
						Icon:     lucide.Plus,
						TextFunc: func() string { return locales.CfgHeaderAdd(cx) },
						OnPress: func() {
							f.editRows(func(rows []headerRow) []headerRow {
								return append(rows, headerRow{})
							})
						},
					},
				},
			},
		},
	}

	themeOpts := []ui.Option[string]{
		{Value: themeSystem, LabelFunc: func() string { return locales.ThemeSystem(cx) }, TestID: "cfg-theme-system"},
		{Value: themeLight, LabelFunc: func() string { return locales.ThemeLight(cx) }, TestID: "cfg-theme-light"},
		{Value: themeDark, LabelFunc: func() string { return locales.ThemeDark(cx) }, TestID: "cfg-theme-dark"},
	}
	display := ui.FormSection{
		TitleFunc: func() string { return locales.CfgDisplay(cx) },
		TestID:    "cfg-section-display",
		Children: []core.Node{
			ui.FormRow{
				TitleFunc: func() string { return locales.CfgTheme(cx) },
				Control: ui.Tabs[string]{TestID: "cfg-theme", TabStyle: pointer,
					Variant: ui.TabsSegmented, Size: ui.SizeSmall, LabelFunc: func() string { return locales.CfgTheme(cx) },
					Options: themeOpts, Value: s.Theme.Get, OnChange: s.SetTheme},
			},
			check(
				"cfg-show-info",
				func() string { return locales.CfgShowInfo(cx) },
				func() bool { return get().ShowInfo },
				func(c *config.Config, v bool) { c.ShowInfo = v },
			),
			check(
				"cfg-show-cache",
				func() string { return locales.CfgShowCache(cx) },
				func() bool { return get().ShowCache },
				func(c *config.Config, v bool) { c.ShowCache = v },
			),
			check(
				"cfg-show-deprecated",
				func() string { return locales.CfgShowDeprecated(cx) },
				func() bool { return get().ShowDeprecated },
				func(c *config.Config, v bool) { c.ShowDeprecated = v },
			),
			check(
				"cfg-show-cookies",
				func() string { return locales.CfgShowCookies(cx) },
				func() bool { return get().ShowCookies },
				func(c *config.Config, v bool) { c.ShowCookies = v },
			),
			check(
				"cfg-show-cors",
				func() string { return locales.CfgShowCORS(cx) },
				func() bool { return get().ShowCORS },
				func(c *config.Config, v bool) { c.ShowCORS = v },
			),
			check(
				"cfg-summary",
				func() string { return locales.CfgSummary(cx) },
				func() bool { return !get().NoSummary },
				func(c *config.Config, v bool) { c.NoSummary = !v },
			),
		},
	}

	half := core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), FlexShrink: core.Shrink(1), Gap: 4}
	grid := core.View{Style: core.Style{Gap: 16}, Children: []core.Node{
		core.View{Style: core.Style{Direction: core.Row, Gap: 16, AlignItems: core.AlignStart}, Children: []core.Node{
			core.View{Style: half, Children: []core.Node{execution}},
			core.View{Style: half, Children: []core.Node{connection}},
		}},
		core.View{Style: core.Style{Direction: core.Row, Gap: 16, AlignItems: core.AlignStart}, Children: []core.Node{
			core.View{Style: half, Children: []core.Node{request}},
			core.View{Style: half, Children: []core.Node{display}},
		}},
	}}

	footer := core.View{
		Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12, FlexShrink: core.NoShrink},
		Children: []core.Node{
			core.Text{TestID: "cfg-path", MaxLines: 1, Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1)},
				ContentFunc: func() string { return locales.CfgPath(cx, s.Deps.ConfigPath) }, StyleFunc: muted},
			core.Show{When: f.Dirty.Get, Then: func(cx *core.Scope) core.Node {
				return core.Text{TestID: "cfg-dirty", ContentFunc: func() string { return locales.CfgDirty(cx) },
					StyleFunc: func() core.Style { return ui.TypeBody.Merge(core.Style{Color: themeColor(cx, "warnfg")}) }}
			}},
			core.Show{When: f.Done.Get, Then: func(cx *core.Scope) core.Node {
				return core.Text{
					TestID:      "cfg-saved",
					Role:        core.RoleStatus,
					ContentFunc: func() string { return locales.CfgSaved(cx) },
					StyleFunc:   func() core.Style { return ui.TypeBody.Merge(core.Style{Color: themeColor(cx, "success")}) },
				}
			}},
			ui.Button{
				Style:    pointer,
				TestID:   "cfg-defaults",
				Variant:  ui.ButtonSecondary,
				TextFunc: func() string { return locales.CfgDefaults(cx) },
				OnPress:  f.Defaults,
			},
			ui.Button{
				Style:    pointer,
				TestID:   "cfg-save",
				TextFunc: func() string { return locales.CfgSave(cx) },
				OnPress:  f.Save,
			},
		},
	}

	return screenFrame(cx, func() string { return locales.NavConfig(cx) },
		core.Show{When: func() bool { return f.SaveErr.Get() != "" }, Then: func(cx *core.Scope) core.Node {
			return banner(cx, "cfg-save-error", func() string { return locales.CfgSaveError(cx, f.SaveErr.Get()) })
		}},
		core.Scroll{Style: core.Style{FlexGrow: 1}, Children: []core.Node{grid}},
		footer)
}

// validationMessage says why the field named as in the YAML file is invalid.
func validationMessage(cx *core.Scope, field string) string {
	switch field {
	case "workers":
		return locales.CfgErrWorkers(cx)
	case "timeout":
		return locales.CfgErrTimeout(cx)
	case "method":
		return locales.CfgErrMethod(cx)
	case "port":
		return locales.CfgErrPort(cx)
	case "proxy":
		return locales.CfgErrProxy(cx)
	case "headers":
		return locales.CfgErrHeaders(cx)
	default:
		return locales.CfgErrTheme(cx)
	}
}

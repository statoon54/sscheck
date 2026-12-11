package main

import (
	_ "embed"
	"sync"

	"github.com/nsgo-dev/nsgo/core"
)

// Theme choices, as config.Config.Theme names them.
const (
	themeSystem = "system"
	themeLight  = "light"
	themeDark   = "dark"
)

var (
	//go:embed themes/light.yaml
	lightYAML []byte
	//go:embed themes/dark.yaml
	darkYAML []byte
)

// appTheme is sscheck's theme: the light palette of themes/light.yaml and
// the dark one of themes/dark.yaml, over NSGo's defaults. It is parsed once.
var appTheme = sync.OnceValue(func() *core.Theme {
	light, err := core.ParseTheme(lightYAML)
	if err != nil {
		panic("themes/light.yaml: " + err.Error())
	}
	dark, err := core.ParseTheme(darkYAML)
	if err != nil {
		panic("themes/dark.yaml: " + err.Error())
	}
	t := light.Clone()
	t.Dark = dark.Dark
	return t
})

// applyTheme gives cx sscheck's theme and shows it as theme says: light or
// dark whatever the system shows, or following the system's appearance for
// "system" (and any unknown value).
func applyTheme(cx *core.Scope, theme string) {
	cx.SetTheme(appTheme())
	switch theme {
	case themeLight:
		cx.SetAppearance(core.AppearanceLight)
	case themeDark:
		cx.SetAppearance(core.AppearanceDark)
	default:
		cx.SetAppearance(core.AppearanceSystem)
	}
}

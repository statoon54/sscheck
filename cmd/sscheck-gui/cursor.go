package main

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
)

// pointer is the look of what can be pressed: the hand over it, and while
// it is disabled the dimmed look with the arrow of ui's own controls (a
// Disabled style given here replaces theirs, it does not merge). Merge it
// into a control's Style (ui.Button, core.View) or give it as ui.Tabs'
// TabStyle.
var pointer = core.Style{Cursor: core.CursorPointer, Disabled: ui.Dimmed()}

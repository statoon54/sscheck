package main

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
)

// screenFrame is a screen's page: its title (test ID page-title) above
// children, filling the content.
func screenFrame(cx *core.Scope, title func() string, children ...core.Node) core.Node {
	colors := ui.ColorsOf(cx)
	head := core.Text{TestID: idPageTitle, Role: core.RoleHeader, ContentFunc: title,
		StyleFunc: func() core.Style { return ui.TypeHeading.Merge(core.Style{Color: colors.Text()}) }}
	return core.View{Style: core.Style{FlexGrow: 1, Gap: 16, Padding: core.All(24)},
		Children: append([]core.Node{head}, children...)}
}

// idPageTitle is the test ID of every screen's title.
const idPageTitle = "page-title"

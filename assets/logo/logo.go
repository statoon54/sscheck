// Package logo holds sscheck's logo files, embedded for the programs that
// show them.
package logo

import _ "embed"

// Mark is sscheck-mark.svg: the shield emblem alone, drawn for 16–32 px.
//
//go:embed sscheck-mark.svg
var Mark []byte

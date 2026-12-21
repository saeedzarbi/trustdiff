package astgo

import (
	"strings"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
)

// wrapPrefixLines is the number of synthetic lines prepended before diff fragment content.
func wrapPrefixLines(src string) int {
	if strings.Contains(src, "package ") || strings.TrimSpace(src) == "" {
		return 0
	}
	return 3
}

// fileLineForFragment maps a parser line inside a wrapped fragment to the real file line
// recorded in the unified diff hunk (LineChange.Line).
func fileLineForFragment(astLine, wrapOffset int, changes []gitdiff.LineChange) int {
	if len(changes) == 0 {
		return astLine
	}
	fragIdx := astLine - wrapOffset - 1
	if fragIdx >= 0 && fragIdx < len(changes) {
		return changes[fragIdx].Line
	}
	return changes[0].Line
}
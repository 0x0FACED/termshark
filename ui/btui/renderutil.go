// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"strings"

	"github.com/mattn/go-runewidth"
)

// truncatePlain clips s to at most maxWidth terminal display cells.
func truncatePlain(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	if runewidth.StringWidth(s) <= maxWidth {
		return s
	}
	if maxWidth == 1 {
		return runewidth.Truncate(s, 1, "")
	}
	return runewidth.Truncate(s, maxWidth, "…")
}

func padRightPlain(s string, width int) string {
	if width <= 0 {
		return ""
	}
	s = truncatePlain(s, width)
	w := runewidth.StringWidth(s)
	if w >= width {
		return s
	}
	return s + strings.Repeat(" ", width-w)
}

func renderMessageLines(msg string, width, height int) string {
	lines := make([]string, 0, height)
	for _, raw := range strings.Split(msg, "\n") {
		if len(lines) >= height {
			break
		}
		lines = append(lines, truncatePlain(raw, width))
	}
	for len(lines) < height {
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/mattn/go-runewidth"
)

//======================================================================

// LayoutMode selects one of termshark's four multi-pane arrangements.
type LayoutMode int

const (
	LayoutMain LayoutMode = iota // List top, Tree middle, Hex bottom
	LayoutAlt1                   // List left, Tree/Hex stacked right
	LayoutAlt2                   // List top, Tree left / Hex right bottom
	LayoutAlt3                   // List/Hex stacked left, Tree full-height right
)

func ParseLayoutMode(s string) LayoutMode {
	switch s {
	case "altview1":
		return LayoutAlt1
	case "altview2":
		return LayoutAlt2
	case "altview3":
		return LayoutAlt3
	default:
		return LayoutMain
	}
}

func (l LayoutMode) ConfigName() string {
	switch l {
	case LayoutAlt1:
		return "altview1"
	case LayoutAlt2:
		return "altview2"
	case LayoutAlt3:
		return "altview3"
	default:
		return "mainview"
	}
}

func (l LayoutMode) Next() LayoutMode {
	return (l + 1) % 4
}

// PaneRect represents an outer bounding box (including borders) in terminal cell coordinates.
type PaneRect struct {
	X, Y, W, H int
}

func (r PaneRect) Contains(px, py int) bool {
	return r.W > 0 && r.H > 0 && px >= r.X && px < r.X+r.W && py >= r.Y && py < r.Y+r.H
}

func (r PaneRect) BodyWidth() int {
	if r.W <= 2 {
		return 0
	}
	return r.W - 2
}

func (r PaneRect) BodyHeight() int {
	if r.H <= 2 {
		return 0
	}
	return r.H - 2
}

// SplitOffsets holds user-adjusted pane split deltas.
type SplitOffsets struct {
	MainListDelta int // adjusts top vs bottom or list vs tree
	MainTreeDelta int // adjusts tree vs hex
	SideColDelta  int // adjusts horizontal split in altview1 / altview2 / altview3
}

func (s *SplitOffsets) Reset() {
	*s = SplitOffsets{}
}

// LayoutGeometry describes exact screen rectangles for all workspace panes.
type LayoutGeometry struct {
	List PaneRect
	Tree PaneRect
	Hex  PaneRect
}

// ComputeLayout computes exact non-overlapping pane rectangles for the workspace area.
func ComputeLayout(totalW, bodyH, topY int, mode LayoutMode, zoomed bool, focused ActivePane, offs SplitOffsets) LayoutGeometry {
	if totalW < 20 {
		totalW = 20
	}
	if bodyH < 9 {
		bodyH = 9
	}

	if zoomed {
		full := PaneRect{X: 0, Y: topY, W: totalW, H: bodyH}
		switch focused {
		case PaneTree:
			return LayoutGeometry{Tree: full}
		case PaneHex:
			return LayoutGeometry{Hex: full}
		default:
			return LayoutGeometry{List: full}
		}
	}

	switch mode {
	case LayoutAlt1:
		// Left: List, Right: Tree (top) + Hex (bottom)
		leftW := totalW/2 + offs.SideColDelta
		leftW = clampInt(leftW, 14, totalW-14)
		rightW := totalW - leftW

		treeH := bodyH/2 + offs.MainTreeDelta
		treeH = clampInt(treeH, 4, bodyH-4)
		hexH := bodyH - treeH

		return LayoutGeometry{
			List: PaneRect{X: 0, Y: topY, W: leftW, H: bodyH},
			Tree: PaneRect{X: leftW, Y: topY, W: rightW, H: treeH},
			Hex:  PaneRect{X: leftW, Y: topY + treeH, W: rightW, H: hexH},
		}

	case LayoutAlt2:
		// Top: List, Bottom: Tree (left) + Hex (right)
		listH := (bodyH*42)/100 + offs.MainListDelta
		listH = clampInt(listH, 4, bodyH-4)
		botH := bodyH - listH

		treeW := totalW/2 + offs.SideColDelta
		treeW = clampInt(treeW, 14, totalW-14)
		hexW := totalW - treeW

		return LayoutGeometry{
			List: PaneRect{X: 0, Y: topY, W: totalW, H: listH},
			Tree: PaneRect{X: 0, Y: topY + listH, W: treeW, H: botH},
			Hex:  PaneRect{X: treeW, Y: topY + listH, W: hexW, H: botH},
		}

	case LayoutAlt3:
		// Left: List (top) + Hex (bottom), Right: Tree (full height)
		leftW := totalW/2 + offs.SideColDelta
		leftW = clampInt(leftW, 14, totalW-14)
		rightW := totalW - leftW

		listH := bodyH/2 + offs.MainListDelta
		listH = clampInt(listH, 4, bodyH-4)
		hexH := bodyH - listH

		return LayoutGeometry{
			List: PaneRect{X: 0, Y: topY, W: leftW, H: listH},
			Hex:  PaneRect{X: 0, Y: topY + listH, W: leftW, H: hexH},
			Tree: PaneRect{X: leftW, Y: topY, W: rightW, H: bodyH},
		}

	default:
		// Vertical stack: List (top), Tree (middle), Hex (bottom)
		listH := (bodyH*38)/100 + offs.MainListDelta
		treeH := (bodyH*34)/100 + offs.MainTreeDelta
		listH = clampInt(listH, 4, bodyH-8)
		treeH = clampInt(treeH, 4, bodyH-listH-4)
		hexH := bodyH - listH - treeH
		if hexH < 4 {
			hexH = 4
		}

		return LayoutGeometry{
			List: PaneRect{X: 0, Y: topY, W: totalW, H: listH},
			Tree: PaneRect{X: 0, Y: topY + listH, W: totalW, H: treeH},
			Hex:  PaneRect{X: 0, Y: topY + listH + treeH, W: totalW, H: hexH},
		}
	}
}

func clampInt(v, lo, hi int) int {
	if hi < lo {
		return lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// RenderLayout composes the visible workspace boxes according to LayoutGeometry.
func RenderLayout(mode LayoutMode, zoomed bool, focused ActivePane, listBox, treeBox, hexBox string) string {
	if zoomed {
		switch focused {
		case PaneTree:
			return treeBox
		case PaneHex:
			return hexBox
		default:
			return listBox
		}
	}

	switch mode {
	case LayoutAlt1:
		right := lipgloss.JoinVertical(lipgloss.Left, treeBox, hexBox)
		return lipgloss.JoinHorizontal(lipgloss.Top, listBox, right)
	case LayoutAlt2:
		bottom := lipgloss.JoinHorizontal(lipgloss.Top, treeBox, hexBox)
		return lipgloss.JoinVertical(lipgloss.Left, listBox, bottom)
	case LayoutAlt3:
		left := lipgloss.JoinVertical(lipgloss.Left, listBox, hexBox)
		return lipgloss.JoinHorizontal(lipgloss.Top, left, treeBox)
	default:
		return lipgloss.JoinVertical(lipgloss.Left, listBox, treeBox, hexBox)
	}
}

// HexByteAtRelCoord maps a click coordinate (relative to the HexPane body top-left)
// back to a byte offset in HexPane.Data, checking both the hex columns and ASCII pane.
func HexByteAtRelCoord(relX, relY, offsetLine, dataLen int) (int, bool) {
	if relY < 0 || relX < 0 || dataLen <= 0 {
		return 0, false
	}
	lineIdx := offsetLine + relY
	base := lineIdx * hexBytesPerLine
	if base < 0 || base >= dataLen {
		return 0, false
	}

	// Format per line:
	// "%04x  " (6 chars: 0..5)
	// bytes 0..7: 3 chars each ("XX "), starts at 6 -> ends at 29
	// extra space at col 30
	// bytes 8..15: 3 chars each ("XX "), starts at 31 -> ends at 54
	// extra space + "|" at 55..56
	// ASCII bytes 0..15 at 57..72
	col := -1
	switch {
	case relX >= 6 && relX < 30:
		col = (relX - 6) / 3
	case relX >= 31 && relX < 55:
		col = 8 + (relX-31)/3
	case relX >= 57 && relX < 57+hexBytesPerLine:
		col = relX - 57
	}
	if col < 0 || col >= hexBytesPerLine {
		return 0, false
	}
	pos := base + col
	if pos >= dataLen {
		return 0, false
	}
	return pos, true
}

// OverlayModal overlays centered modal lines on top of a background view string.
func OverlayModal(bg string, modal string, totalW, totalH int) string {
	mh := len(strings.Split(modal, "\n"))
	mw := lipgloss.Width(modal)
	startY := (totalH - mh) / 2
	if startY < 1 {
		startY = 1
	}
	startX := (totalW - mw) / 2
	if startX < 0 {
		startX = 0
	}
	return OverlayPopupAt(bg, modal, startX, startY, totalW, totalH)
}

// OverlayPopupAt composites popup onto bg at cell coordinates (startX, startY), preserving
// background content to the left and right of the popup.
func OverlayPopupAt(bg string, popup string, startX, startY, totalW, totalH int) string {
	bgLines := strings.Split(bg, "\n")
	for len(bgLines) < totalH {
		bgLines = append(bgLines, strings.Repeat(" ", totalW))
	}
	if len(bgLines) > totalH {
		bgLines = bgLines[:totalH]
	}

	mLines := strings.Split(popup, "\n")
	mw := lipgloss.Width(popup)
	if startX+mw > totalW {
		startX = totalW - mw
	}
	if startX < 0 {
		startX = 0
	}
	if startY < 0 {
		startY = 0
	}

	for i, ml := range mLines {
		y := startY + i
		if y >= 0 && y < len(bgLines) {
			left := ansi.Cut(bgLines[y], 0, startX)
			if lw := lipgloss.Width(left); lw < startX {
				left += strings.Repeat(" ", startX-lw)
			}
			lineW := lipgloss.Width(ml)
			if lineW > mw {
				ml = ansi.Cut(ml, 0, mw)
			} else if lineW < mw {
				ml += strings.Repeat(" ", mw-lineW)
			}
			right := ansi.Cut(bgLines[y], startX+mw, totalW)
			bgLines[y] = left + ml + right
		}
	}
	return strings.Join(bgLines, "\n")
}

// renderPopupListBox renders a rounded floating list popup with optional per-row hints,
// title badge, and bottom scroll/keybinding hint at exact cell dimensions rect.W x rect.H.
func renderPopupListBox(rect PaneRect, title, footer string, items, hints []string, selected, offset, fixedLeftW int, pal ThemePalette) string {
	if rect.W <= 2 || rect.H <= 2 || len(items) == 0 {
		return ""
	}
	visCount := rect.BodyHeight()
	if offset < 0 {
		offset = 0
	}
	if maxOff := len(items) - visCount; maxOff >= 0 && offset > maxOff {
		offset = maxOff
	}
	innerW := rect.BodyWidth()
	end := min(len(items), offset+visCount)
	menuBG := pal.FilterMenu.GetBackground()
	hintStyle := pal.TreeMarker.Background(menuBG)

	lines := make([]string, 0, visCount)
	for i := offset; i < end; i++ {
		item := items[i]
		hint := ""
		if i < len(hints) && hints[i] != "" {
			hint = hints[i]
		}

		leftW := innerW
		if fixedLeftW > 0 {
			leftW = min(fixedLeftW, max(1, innerW-2))
		} else if hint != "" {
			maxHintW := max(0, innerW-8)
			if runewidth.StringWidth(hint) > maxHintW {
				hint = truncatePlain(hint, maxHintW)
			}
			leftW = max(1, innerW-runewidth.StringWidth(hint)-1)
		}

		if fixedLeftW > 0 && hint != "" {
			maxHintW := max(0, innerW-leftW-1)
			if runewidth.StringWidth(hint) > maxHintW {
				hint = truncatePlain(hint, maxHintW)
			}
		}

		label := padRightPlain(truncatePlain(item, leftW), leftW)
		if i == selected {
			row := label
			if hint != "" {
				row += " " + hint
			}
			lines = append(lines, pal.ListRowFocus.MaxWidth(innerW).Inline(true).Render(padRightPlain(row, innerW)))
		} else if hint != "" {
			row := pal.FilterMenu.Render(label) + hintStyle.Render(" "+hint)
			if pad := innerW - leftW - 1 - runewidth.StringWidth(hint); pad > 0 {
				row += pal.FilterMenu.Render(strings.Repeat(" ", pad))
			}
			lines = append(lines, lipgloss.NewStyle().Background(menuBG).MaxWidth(innerW).Inline(true).Render(row))
		} else {
			lines = append(lines, pal.FilterMenu.MaxWidth(innerW).Inline(true).Render(padRightPlain(label, innerW)))
		}
	}

	body := strings.Join(lines, "\n")
	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(pal.BorderFocus).
		Background(menuBG).
		Width(rect.W).
		Height(rect.H).
		MaxWidth(rect.W).
		MaxHeight(rect.H).
		Render(body)

	bLines := strings.Split(box, "\n")
	if len(bLines) > 0 && rect.W > 12 {
		bs := lipgloss.NewStyle().Foreground(pal.BorderFocus).Background(menuBG)
		if title != "" {
			fillLen := rect.W - 3 - runewidth.StringWidth(title)
			if fillLen >= 1 {
				bLines[0] = bs.Render("╭─") + pal.TitleFocus.Background(menuBG).Render(title) + bs.Render(strings.Repeat("─", fillLen)+"╮")
			}
		}
		if footer != "" && len(bLines) > 2 {
			footW := runewidth.StringWidth(footer)
			if footW < rect.W-4 {
				fillLen := rect.W - 3 - footW
				bLines[len(bLines)-1] = bs.Render("╰─") + hintStyle.Render(footer) + bs.Render(strings.Repeat("─", fillLen)+"╯")
			}
		}
	}
	return strings.Join(bLines, "\n")
}

// renderTitledBox renders body inside a rounded box of exact outer size totalW x (bodyH+2)
// with an inline title in the top border.
func renderTitledBox(title, body string, totalW, bodyH int, borderColor color.Color, titleStyle lipgloss.Style) string {
	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(borderColor).
		Width(totalW).
		Height(bodyH + 2).
		MaxWidth(totalW).
		MaxHeight(bodyH + 2).
		Render(body)

	lines := strings.Split(box, "\n")
	if len(lines) > 0 && totalW > 6 && title != "" {
		renderedTitle := " " + truncatePlain(title, max(1, totalW-6)) + " "
		fillLen := totalW - 3 - lipgloss.Width(renderedTitle)
		if fillLen >= 1 {
			borderStyle := lipgloss.NewStyle().Foreground(borderColor)
			lines[0] = borderStyle.Render("╭─") +
				titleStyle.Render(renderedTitle) +
				borderStyle.Render(strings.Repeat("─", fillLen)+"╮")
		}
	}
	return strings.Join(lines, "\n")
}

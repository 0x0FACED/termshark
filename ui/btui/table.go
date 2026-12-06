// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"slices"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/mattn/go-runewidth"
)

// PacketTable renders the virtualized PSML summary table using pkg/pcap's loader data.
// Rows/Colors/FrameNums stay in PSML load order while Order maps visual row -> PSML row.
type PacketTable struct {
	Headers    []string
	Rows       [][]string
	Colors     []pcap.PacketColors
	FrameNums  []int
	AvgWidths  []int
	Order      []int
	SortCol    int // -1 means load order (unsorted)
	SortAsc    bool
	ActiveCol  int
	Selected   int // visual row index
	Offset     int
	AutoScroll bool
	Message    string

	lastLoader *pcap.PsmlLoader
}

func NewPacketTable(autoScroll bool) PacketTable {
	return PacketTable{
		AutoScroll: autoScroll,
		SortCol:    -1,
	}
}

func (t *PacketTable) Clear(msg string) {
	t.Headers = nil
	t.Rows = nil
	t.Colors = nil
	t.FrameNums = nil
	t.AvgWidths = nil
	t.Order = nil
	t.Selected = 0
	t.Offset = 0
	t.Message = msg
	t.lastLoader = nil
}

// OriginalRow maps a visual table row index to the underlying PSML load row index.
func (t *PacketTable) OriginalRow(visualRow int) int {
	if visualRow < 0 || visualRow >= len(t.Rows) {
		return -1
	}
	if len(t.Order) == len(t.Rows) {
		return t.Order[visualRow]
	}
	return visualRow
}

// VisualRowForOriginal returns the visual index displaying PSML row origRow.
func (t *PacketTable) VisualRowForOriginal(origRow int) (int, bool) {
	if origRow < 0 || origRow >= len(t.Rows) {
		return -1, false
	}
	if t.SortCol < 0 || len(t.Order) != len(t.Rows) {
		return origRow, true
	}
	for vis, orig := range t.Order {
		if orig == origRow {
			return vis, true
		}
	}
	return -1, false
}

// SyncFromLoader refreshes the table's view snapshot from loader safely under PsmlLoader's lock.
func (t *PacketTable) SyncFromLoader(loader *pcap.PacketLoader, viewHeight int) bool {
	if loader == nil || loader.PsmlLoader == nil {
		return false
	}
	prevOrig := t.OriginalRow(t.Selected)
	prevCount := len(t.Rows)

	loader.PsmlLoader.Lock()
	rawHeaders := loader.PsmlHeaders()
	rawRows := loader.PsmlData()
	n := len(rawRows)
	sameLoader := t.lastLoader == loader.PsmlLoader
	if sameLoader && n == prevCount && len(rawHeaders) == len(t.Headers) {
		loader.PsmlLoader.Unlock()
		if n > 0 && t.AutoScroll && t.SortCol < 0 {
			t.Selected = n - 1
		}
		t.clampSelection(viewHeight)
		return t.OriginalRow(t.Selected) != prevOrig
	}

	var headers []string
	if !sameLoader || len(rawHeaders) != len(t.Headers) {
		headers = append([]string(nil), rawHeaders...)
	}
	rawColors := loader.PsmlColors()
	avgOpt := loader.PsmlAverageLengths()
	rawFrames := loader.PsmlFrameNumbers()

	copyStart := 0
	if sameLoader && n >= prevCount && prevCount > 0 {
		copyStart = prevCount
	}

	if cap(t.Rows) < n {
		grown := make([][]string, n)
		copy(grown, t.Rows[:copyStart])
		t.Rows = grown
	} else {
		t.Rows = t.Rows[:n]
	}
	copy(t.Rows[copyStart:], rawRows[copyStart:n])

	if cap(t.Colors) < n {
		grown := make([]pcap.PacketColors, n)
		copy(grown, t.Colors[:copyStart])
		t.Colors = grown
	} else {
		t.Colors = t.Colors[:n]
	}
	if len(rawColors) >= n {
		copy(t.Colors[copyStart:], rawColors[copyStart:n])
	}

	if cap(t.FrameNums) < n {
		grown := make([]int, n)
		copy(grown, t.FrameNums[:copyStart])
		t.FrameNums = grown
	} else {
		t.FrameNums = t.FrameNums[:n]
	}
	if len(rawFrames) >= n {
		copy(t.FrameNums[copyStart:], rawFrames[copyStart:n])
	} else {
		if copyStart < len(rawFrames) {
			copy(t.FrameNums[copyStart:], rawFrames[copyStart:])
		}
		for i := max(copyStart, len(rawFrames)); i < n; i++ {
			t.FrameNums[i] = 0
		}
	}
	t.lastLoader = loader.PsmlLoader
	loader.PsmlLoader.Unlock()

	if headers != nil {
		t.Headers = headers
	}
	if len(t.Headers) > 0 && t.ActiveCol >= len(t.Headers) {
		t.ActiveCol = len(t.Headers) - 1
	}
	t.AvgWidths = make([]int, len(avgOpt))
	for i, opt := range avgOpt {
		if !opt.IsNone() {
			t.AvgWidths[i] = opt.Val()
		}
	}

	t.rebuildOrder()

	if n > 0 {
		t.Message = ""
		if t.AutoScroll && t.SortCol < 0 && n > prevCount {
			t.Selected = n - 1
		} else if prevOrig >= 0 {
			if vis, ok := t.VisualRowForOriginal(prevOrig); ok {
				t.Selected = vis
			}
		}
	}
	t.clampSelection(viewHeight)
	return t.OriginalRow(t.Selected) != prevOrig || n != prevCount
}

func (t *PacketTable) MoveColumn(delta int) {
	if len(t.Headers) == 0 {
		return
	}
	t.ActiveCol = (t.ActiveCol + delta + len(t.Headers)) % len(t.Headers)
}

// ToggleSort cycles sorting on ActiveCol: Asc -> Desc -> Unsorted, keeping focus
// on the currently selected packet identity.
func (t *PacketTable) ToggleSort(viewHeight int) {
	if len(t.Headers) == 0 || t.ActiveCol < 0 || t.ActiveCol >= len(t.Headers) {
		return
	}
	curOrig := t.OriginalRow(t.Selected)
	switch {
	case t.SortCol != t.ActiveCol:
		t.SortCol = t.ActiveCol
		t.SortAsc = true
	case t.SortAsc:
		t.SortAsc = false
	default:
		t.SortCol = -1
	}
	t.rebuildOrder()
	if vis, ok := t.VisualRowForOriginal(curOrig); ok {
		t.Selected = vis
	}
	t.AutoScroll = false
	t.clampSelection(viewHeight)
}

func (t *PacketTable) SelectVisualRow(vis int, viewHeight int) bool {
	if len(t.Rows) == 0 || vis < 0 || vis >= len(t.Rows) {
		return false
	}
	prev := t.Selected
	t.AutoScroll = false
	t.Selected = vis
	t.clampSelection(viewHeight)
	return t.Selected != prev
}

func (t *PacketTable) rebuildOrder() {
	n := len(t.Rows)
	if t.SortCol < 0 || t.SortCol >= len(t.Headers) || n == 0 {
		t.Order = nil
		return
	}
	if cap(t.Order) < n {
		t.Order = make([]int, n)
	} else {
		t.Order = t.Order[:n]
	}
	for i := 0; i < n; i++ {
		t.Order[i] = i
	}
	col := t.SortCol
	asc := t.SortAsc
	slices.SortStableFunc(t.Order, func(a, b int) int {
		var va, vb string
		if col < len(t.Rows[a]) {
			va = t.Rows[a][col]
		}
		if col < len(t.Rows[b]) {
			vb = t.Rows[b][col]
		}
		cmp := compareCellValues(va, vb)
		if !asc {
			return -cmp
		}
		return cmp
	})
}

func compareCellValues(a, b string) int {
	fa, erra := strconv.ParseFloat(strings.TrimSpace(a), 64)
	fb, errb := strconv.ParseFloat(strings.TrimSpace(b), 64)
	if erra == nil && errb == nil {
		switch {
		case fa < fb:
			return -1
		case fa > fb:
			return 1
		default:
			return 0
		}
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}

func (t *PacketTable) SelectedFrame() int {
	orig := t.OriginalRow(t.Selected)
	if orig < 0 || orig >= len(t.FrameNums) {
		return 0
	}
	return t.FrameNums[orig]
}

func (t *PacketTable) Move(delta int, viewHeight int) bool {
	if len(t.Rows) == 0 {
		return false
	}
	prev := t.Selected
	if delta < 0 {
		t.AutoScroll = false
	}
	t.Selected += delta
	t.clampSelection(viewHeight)
	if t.Selected == len(t.Rows)-1 && delta > 0 && t.SortCol < 0 {
		t.AutoScroll = true
	}
	return t.Selected != prev
}

func (t *PacketTable) GotoTop(viewHeight int) bool {
	if len(t.Rows) == 0 {
		return false
	}
	prev := t.Selected
	t.AutoScroll = false
	t.Selected = 0
	t.clampSelection(viewHeight)
	return t.Selected != prev
}

func (t *PacketTable) GotoBottom(viewHeight int) bool {
	if len(t.Rows) == 0 {
		return false
	}
	prev := t.Selected
	t.AutoScroll = t.SortCol < 0
	t.Selected = len(t.Rows) - 1
	t.clampSelection(viewHeight)
	return t.Selected != prev
}

func (t *PacketTable) ToggleAutoScroll(viewHeight int) bool {
	t.AutoScroll = !t.AutoScroll
	if t.AutoScroll && t.SortCol < 0 && len(t.Rows) > 0 {
		prev := t.Selected
		t.Selected = len(t.Rows) - 1
		t.clampSelection(viewHeight)
		return t.Selected != prev
	}
	return false
}

func (t *PacketTable) EnsureVisible(viewHeight int) {
	t.clampSelection(viewHeight)
}

func (t *PacketTable) clampSelection(viewHeight int) {
	if len(t.Rows) == 0 {
		t.Selected = 0
		t.Offset = 0
		return
	}
	if t.Selected < 0 {
		t.Selected = 0
	}
	if t.Selected >= len(t.Rows) {
		t.Selected = len(t.Rows) - 1
	}
	bodyHeight := viewHeight - 1
	if bodyHeight <= 0 {
		return
	}
	if t.Selected < t.Offset {
		t.Offset = t.Selected
	}
	if t.Selected >= t.Offset+bodyHeight {
		t.Offset = t.Selected - bodyHeight + 1
	}
	maxOff := len(t.Rows) - bodyHeight
	if maxOff < 0 {
		maxOff = 0
	}
	if t.Offset > maxOff {
		t.Offset = maxOff
	}
	if t.Offset < 0 {
		t.Offset = 0
	}
}

func (t *PacketTable) computeColWidths(totalWidth int) []int {
	cols := len(t.Headers)
	if cols == 0 && len(t.Rows) > 0 {
		cols = len(t.Rows[0])
	}
	if cols == 0 {
		return nil
	}
	widths := make([]int, cols)
	for i := 0; i < cols; i++ {
		w := 6
		if i < len(t.Headers) {
			if hw := runewidth.StringWidth(t.Headers[i]) + 2; hw+1 > w {
				w = hw + 1
			}
		}
		if i < len(t.AvgWidths) && t.AvgWidths[i]+2 > w {
			w = t.AvgWidths[i] + 2
		}
		widths[i] = w
	}

	// Scan up to a small window so column widths adapt cleanly.
	sampleEnd := len(t.Rows)
	if sampleEnd > 200 {
		sampleEnd = 200
	}
	for r := 0; r < sampleEnd; r++ {
		for c := 0; c < cols && c < len(t.Rows[r]); c++ {
			cw := runewidth.StringWidth(t.Rows[r][c]) + 1
			if cw > widths[c] {
				widths[c] = cw
			}
		}
	}

	// Reserve 1 space between columns.
	avail := totalWidth - (cols - 1)
	if avail <= cols {
		for i := range widths {
			widths[i] = 1
		}
		return widths
	}

	sum := 0
	for i := 0; i < cols-1; i++ {
		if widths[i] > 28 {
			widths[i] = 28
		}
		sum += widths[i]
	}
	if sum >= avail {
		scale := float64(avail) / float64(sum+widths[cols-1])
		used := 0
		for i := 0; i < cols-1; i++ {
			w := int(float64(widths[i]) * scale)
			if w < 3 {
				w = 3
			}
			widths[i] = w
			used += w
		}
		rem := avail - used
		if rem < 1 {
			rem = 1
		}
		widths[cols-1] = rem
	} else {
		widths[cols-1] = avail - sum
	}
	return widths
}

func (t *PacketTable) displayHeaders() []string {
	out := make([]string, len(t.Headers))
	for i, h := range t.Headers {
		label := h
		if i == t.SortCol {
			if t.SortAsc {
				label += " ▲"
			} else {
				label += " ▼"
			}
		} else if i == t.ActiveCol && len(t.Headers) > 1 {
			label += " ·"
		}
		out[i] = label
	}
	return out
}

func formatTableLine(cells []string, widths []int) string {
	var b strings.Builder
	for i, w := range widths {
		if i > 0 {
			b.WriteByte(' ')
		}
		val := ""
		if i < len(cells) {
			val = cells[i]
		}
		b.WriteString(padRightPlain(val, w))
	}
	return b.String()
}

// RowAtRelY returns the visual row index corresponding to relY inside the table body
// (where relY == 0 is the column header line).
func (t *PacketTable) RowAtRelY(relY int) (int, bool) {
	if relY <= 0 || len(t.Rows) == 0 {
		return -1, false
	}
	vis := t.Offset + (relY - 1)
	if vis < 0 || vis >= len(t.Rows) {
		return -1, false
	}
	return vis, true
}

// Render renders the header line + virtualized visible rows within width x height.
func (t *PacketTable) Render(width, height int, focused bool, useColors bool) string {
	return t.RenderThemed(width, height, focused, useColors, DefaultTheme(true), false, -1, -1)
}

// RenderThemed renders the packet table using the provided ThemePalette and copy-mode selection range.
func (t *PacketTable) RenderThemed(width, height int, focused bool, useColors bool, pal ThemePalette, copyActive bool, copyStart, copyEnd int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	if len(t.Rows) == 0 && len(t.Headers) == 0 {
		msg := t.Message
		if msg == "" {
			msg = "Loading packets..."
		}
		return renderMessageLines(msg, width, height)
	}

	t.clampSelection(height)
	widths := t.computeColWidths(width)
	if len(widths) == 0 {
		return renderMessageLines("No columns.", width, height)
	}

	headerStyle := pal.ListHeader.MaxWidth(width).Inline(true)
	selFocusedStyle := pal.ListRowFocus.MaxWidth(width).Inline(true)
	selBlurStyle := pal.ListRowSelected.MaxWidth(width).Inline(true)
	copyStyle := pal.CopyHighlight.MaxWidth(width).Inline(true)
	normalStyle := lipgloss.NewStyle().MaxWidth(width).Inline(true)

	lines := make([]string, 0, height)
	headerLine := formatTableLine(t.displayHeaders(), widths)
	lines = append(lines, headerStyle.Render(padRightPlain(headerLine, width)))

	bodyHeight := height - 1
	if bodyHeight <= 0 {
		return strings.Join(lines, "\n")
	}

	end := t.Offset + bodyHeight
	if end > len(t.Rows) {
		end = len(t.Rows)
	}

	for vis := t.Offset; vis < end; vis++ {
		orig := t.OriginalRow(vis)
		line := formatTableLine(t.Rows[orig], widths)
		switch {
		case copyActive && vis >= copyStart && vis <= copyEnd:
			lines = append(lines, copyStyle.Render(padRightPlain(line, width)))
		case vis == t.Selected && focused:
			lines = append(lines, selFocusedStyle.Render(padRightPlain(line, width)))
		case vis == t.Selected:
			lines = append(lines, selBlurStyle.Render(padRightPlain(line, width)))
		case useColors && orig >= 0 && orig < len(t.Colors):
			st := normalStyle
			if t.Colors[orig].FG != "" {
				st = st.Foreground(lipgloss.Color(t.Colors[orig].FG))
			}
			if t.Colors[orig].BG != "" {
				st = st.Background(lipgloss.Color(t.Colors[orig].BG))
			}
			lines = append(lines, st.Render(padRightPlain(line, width)))
		default:
			lines = append(lines, normalStyle.Render(line))
		}
	}

	if len(t.Rows) == 0 && len(lines) < height {
		lines = append(lines, truncatePlain("No matching packets.", width))
	}
	for len(lines) < height {
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/pkg/pdmltree"
)

const hexBytesPerLine = 16

// HexPane manages the Packet Bytes hex/ASCII pane and highlights PDML layers.
type HexPane struct {
	Data       []byte
	Layers     []pdmltree.HexLayer
	Cursor     int
	OffsetLine int
	Message    string
}

func NewHexPane() HexPane {
	return HexPane{}
}

func (h *HexPane) Clear(msg string) {
	h.Data = nil
	h.Layers = nil
	h.Cursor = 0
	h.OffsetLine = 0
	h.Message = msg
}

func (h *HexPane) SetPacket(data []byte, layers []pdmltree.HexLayer, viewHeight int) {
	if len(data) == 0 {
		h.Clear("Packet bytes unavailable.")
		return
	}
	h.Message = ""
	h.Data = data
	if h.Cursor >= len(data) {
		h.Cursor = 0
	}
	if h.Cursor < 0 {
		h.Cursor = 0
	}
	h.SetLayers(layers, true, viewHeight)
}

func (h *HexPane) SetLayers(layers []pdmltree.HexLayer, moveCursorIfOutside bool, viewHeight int) {
	h.Layers = layers
	if len(h.Data) == 0 {
		return
	}
	if moveCursorIfOutside && len(layers) > 0 {
		smallest := layers[len(layers)-1]
		if smallest.Start >= 0 && smallest.Start < len(h.Data) {
			if !(smallest.Start <= h.Cursor && h.Cursor < smallest.End) {
				h.Cursor = smallest.Start
			}
		}
	}
	h.ensureCursorVisible(viewHeight)
}

func (h *HexPane) MoveByte(delta int, viewHeight int) bool {
	if len(h.Data) == 0 {
		return false
	}
	prev := h.Cursor
	next := h.Cursor + delta
	if next < 0 {
		next = 0
	}
	if next >= len(h.Data) {
		next = len(h.Data) - 1
	}
	h.Cursor = next
	h.ensureCursorVisible(viewHeight)
	return h.Cursor != prev
}

func (h *HexPane) JumpToByte(offset int, viewHeight int) bool {
	if len(h.Data) == 0 {
		return false
	}
	if offset < 0 {
		offset = 0
	}
	if offset >= len(h.Data) {
		offset = len(h.Data) - 1
	}
	prev := h.Cursor
	h.Cursor = offset
	h.ensureCursorVisible(viewHeight)
	return h.Cursor != prev
}

func (h *HexPane) GotoTop(viewHeight int) bool {
	if len(h.Data) == 0 || h.Cursor == 0 {
		return false
	}
	h.Cursor = 0
	h.ensureCursorVisible(viewHeight)
	return true
}

func (h *HexPane) GotoBottom(viewHeight int) bool {
	if len(h.Data) == 0 {
		return false
	}
	last := len(h.Data) - 1
	if h.Cursor == last {
		return false
	}
	h.Cursor = last
	h.ensureCursorVisible(viewHeight)
	return true
}

func (h *HexPane) GotoLineStart(viewHeight int) bool {
	if len(h.Data) == 0 {
		return false
	}
	target := (h.Cursor / hexBytesPerLine) * hexBytesPerLine
	if target == h.Cursor {
		return false
	}
	h.Cursor = target
	h.ensureCursorVisible(viewHeight)
	return true
}

func (h *HexPane) GotoLineEnd(viewHeight int) bool {
	if len(h.Data) == 0 {
		return false
	}
	target := ((h.Cursor / hexBytesPerLine) * hexBytesPerLine) + hexBytesPerLine - 1
	if target >= len(h.Data) {
		target = len(h.Data) - 1
	}
	if target == h.Cursor {
		return false
	}
	h.Cursor = target
	h.ensureCursorVisible(viewHeight)
	return true
}

func (h *HexPane) EnsureVisible(viewHeight int) {
	h.ensureCursorVisible(viewHeight)
}

func (h *HexPane) totalLines() int {
	if len(h.Data) == 0 {
		return 0
	}
	return (len(h.Data) + hexBytesPerLine - 1) / hexBytesPerLine
}

func (h *HexPane) ensureCursorVisible(viewHeight int) {
	if len(h.Data) == 0 {
		h.OffsetLine = 0
		return
	}
	if h.Cursor < 0 {
		h.Cursor = 0
	}
	if h.Cursor >= len(h.Data) {
		h.Cursor = len(h.Data) - 1
	}
	if viewHeight <= 0 {
		return
	}
	line := h.Cursor / hexBytesPerLine
	if line < h.OffsetLine {
		h.OffsetLine = line
	}
	if line >= h.OffsetLine+viewHeight {
		h.OffsetLine = line - viewHeight + 1
	}
	maxOff := h.totalLines() - viewHeight
	if maxOff < 0 {
		maxOff = 0
	}
	if h.OffsetLine > maxOff {
		h.OffsetLine = maxOff
	}
	if h.OffsetLine < 0 {
		h.OffsetLine = 0
	}
}

func (h *HexPane) layerForOffset(pos int) (inProto, inField bool) {
	for _, layer := range h.Layers {
		if layer.Start <= pos && pos < layer.End {
			if layer.Kind == pdmltree.HexLayerField {
				inField = true
			} else {
				inProto = true
			}
		}
	}
	return inProto, inField
}

// Render renders a hex+ASCII hexdump with active layer and cursor highlighting.
func (h *HexPane) Render(width, height int, focused bool) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	if len(h.Data) == 0 {
		msg := h.Message
		if msg == "" {
			msg = "Select a packet to inspect its bytes."
		}
		return renderMessageLines(msg, width, height)
	}

	h.ensureCursorVisible(height)

	offsetStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	protoStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("15")).Background(lipgloss.Color("24"))
	fieldStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("117"))
	cursorFocusedStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("214"))
	cursorBlurredStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("250"))

	total := h.totalLines()
	endLine := h.OffsetLine + height
	if endLine > total {
		endLine = total
	}

	lines := make([]string, 0, height)
	for lineIdx := h.OffsetLine; lineIdx < endLine; lineIdx++ {
		base := lineIdx * hexBytesPerLine
		var b strings.Builder
		b.WriteString(offsetStyle.Render(fmt.Sprintf("%04x  ", base)))

		// Hex bytes (16 columns, extra separator after column 7)
		var ascii strings.Builder
		for col := 0; col < hexBytesPerLine; col++ {
			pos := base + col
			if col == 8 {
				b.WriteByte(' ')
			}
			if pos >= len(h.Data) {
				b.WriteString("   ")
				ascii.WriteByte(' ')
				continue
			}

			val := h.Data[pos]
			hexStr := fmt.Sprintf("%02x", val)
			ch := '.'
			if val >= 0x20 && val <= 0x7e {
				ch = rune(val)
			}
			asciiStr := string(ch)

			inProto, inField := h.layerForOffset(pos)
			switch {
			case pos == h.Cursor && focused:
				b.WriteString(cursorFocusedStyle.Render(hexStr))
				ascii.WriteString(cursorFocusedStyle.Render(asciiStr))
			case pos == h.Cursor:
				b.WriteString(cursorBlurredStyle.Render(hexStr))
				ascii.WriteString(cursorBlurredStyle.Render(asciiStr))
			case inField:
				b.WriteString(fieldStyle.Render(hexStr))
				ascii.WriteString(fieldStyle.Render(asciiStr))
			case inProto:
				b.WriteString(protoStyle.Render(hexStr))
				ascii.WriteString(protoStyle.Render(asciiStr))
			default:
				b.WriteString(hexStr)
				ascii.WriteString(asciiStr)
			}
			b.WriteByte(' ')
		}

		b.WriteByte(' ')
		b.WriteString(offsetStyle.Render("|"))
		b.WriteString(ascii.String())
		b.WriteString(offsetStyle.Render("|"))
		lines = append(lines, b.String())
	}

	for len(lines) < height {
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

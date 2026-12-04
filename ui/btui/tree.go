// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"slices"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/pkg/pdmltree"
)

//======================================================================

// FlatTreeNode represents one visible line in the flattened PDML tree view.
type FlatTreeNode struct {
	Node        *pdmltree.Model
	IndexPath   []int
	Depth       int
	HasChildren bool
	Expanded    bool
	Label       string
}

// FlattenTree flattens root.Children_ according to each node's Expanded flag,
// matching the top-level view without displaying the synthetic <packet> root.
func FlattenTree(root *pdmltree.Model) []FlatTreeNode {
	if root == nil {
		return nil
	}
	var rows []FlatTreeNode
	var walk func(nodes []*pdmltree.Model, depth int, prefix []int)
	walk = func(nodes []*pdmltree.Model, depth int, prefix []int) {
		for i, ch := range nodes {
			path := make([]int, len(prefix)+1)
			copy(path, prefix)
			path[len(prefix)] = i

			hasChildren := ch.HasChildren()
			rows = append(rows, FlatTreeNode{
				Node:        ch,
				IndexPath:   path,
				Depth:       depth,
				HasChildren: hasChildren,
				Expanded:    ch.Expanded,
				Label:       ch.Leaf(),
			})
			if hasChildren && ch.Expanded {
				walk(ch.Children_, depth+1, path)
			}
		}
	}
	walk(root.Children_, 0, nil)
	return rows
}

//======================================================================

// TreePane manages the Bubble Tea state for the Packet Structure (PDML) pane.
type TreePane struct {
	Root          *pdmltree.Model
	Rows          []FlatTreeNode
	Cursor        int
	Offset        int
	ExpandedPaths pdmltree.ExpandedPaths
	SavedIndices  []int
	SavedPath     []string
	Message       string
}

func NewTreePane() TreePane {
	return TreePane{
		ExpandedPaths: make(pdmltree.ExpandedPaths, 0, 20),
	}
}

func (p *TreePane) Clear(msg string) {
	p.Root = nil
	p.Rows = nil
	p.Cursor = 0
	p.Offset = 0
	p.Message = msg
}

func (p *TreePane) SetPacket(root *pdmltree.Model) {
	if root == nil {
		p.Clear("Packet structure unavailable.")
		return
	}
	p.Message = ""
	root.ApplyExpandedPaths(&p.ExpandedPaths)
	root.Expanded = true
	p.Root = root
	p.Rows = FlattenTree(root)

	restored := false
	if len(p.SavedIndices) > 0 {
		if sub := root.SubtreeAtIndices(p.SavedIndices); sub != nil {
			if len(p.SavedPath) == 0 || slices.Equal(p.SavedPath, sub.PathToRoot()) {
				if idx := p.findRowByIndices(p.SavedIndices); idx >= 0 {
					p.Cursor = idx
					restored = true
				}
			}
		}
	}
	if !restored && len(p.Rows) > 0 {
		p.Cursor = 0
		p.Offset = 0
		p.captureSelection()
	} else {
		p.clampCursor(0)
	}
}

func (p *TreePane) Selected() (FlatTreeNode, bool) {
	if p.Cursor < 0 || p.Cursor >= len(p.Rows) {
		return FlatTreeNode{}, false
	}
	return p.Rows[p.Cursor], true
}

func (p *TreePane) Move(delta int, viewHeight int) bool {
	if len(p.Rows) == 0 {
		return false
	}
	prev := p.Cursor
	p.Cursor += delta
	p.clampCursor(viewHeight)
	if p.Cursor != prev {
		p.captureSelection()
		return true
	}
	return false
}

func (p *TreePane) GotoTop(viewHeight int) bool {
	if len(p.Rows) == 0 {
		return false
	}
	prev := p.Cursor
	p.Cursor = 0
	p.clampCursor(viewHeight)
	if p.Cursor != prev {
		p.captureSelection()
		return true
	}
	return false
}

func (p *TreePane) GotoBottom(viewHeight int) bool {
	if len(p.Rows) == 0 {
		return false
	}
	prev := p.Cursor
	p.Cursor = len(p.Rows) - 1
	p.clampCursor(viewHeight)
	if p.Cursor != prev {
		p.captureSelection()
		return true
	}
	return false
}

// ExpandOrRight expands the current node if collapsed; if already expanded with children,
// moves focus to its first child.
func (p *TreePane) ExpandOrRight(viewHeight int) bool {
	row, ok := p.Selected()
	if !ok || !row.HasChildren {
		return false
	}
	if !row.Expanded {
		row.Node.SetCollapsed(false)
		p.Rows = FlattenTree(p.Root)
		p.clampCursor(viewHeight)
		p.captureSelection()
		return true
	}
	return p.Move(1, viewHeight)
}

// CollapseOrLeft collapses the current node if expanded; otherwise jumps to its parent.
func (p *TreePane) CollapseOrLeft(viewHeight int) bool {
	row, ok := p.Selected()
	if !ok {
		return false
	}
	if row.HasChildren && row.Expanded {
		row.Node.SetCollapsed(true)
		p.Rows = FlattenTree(p.Root)
		p.clampCursor(viewHeight)
		p.captureSelection()
		return true
	}
	if len(row.IndexPath) > 1 {
		parentIdx := row.IndexPath[:len(row.IndexPath)-1]
		if target := p.findRowByIndices(parentIdx); target >= 0 {
			p.Cursor = target
			p.clampCursor(viewHeight)
			p.captureSelection()
			return true
		}
	}
	return false
}

// ToggleCurrent toggles expansion on the focused node.
func (p *TreePane) ToggleCurrent(viewHeight int) bool {
	row, ok := p.Selected()
	if !ok || !row.HasChildren {
		return false
	}
	row.Node.SetCollapsed(row.Expanded)
	p.Rows = FlattenTree(p.Root)
	p.clampCursor(viewHeight)
	p.captureSelection()
	return true
}

// SelectByteOffset expands and focuses the deepest PDML node covering offset.
func (p *TreePane) SelectByteOffset(offset int, viewHeight int) bool {
	if p.Root == nil {
		return false
	}
	finalPos, _ := p.Root.ExpandForByte(offset)
	if len(finalPos) == 0 {
		return false
	}
	p.Rows = FlattenTree(p.Root)
	if idx := p.findRowByIndices(finalPos); idx >= 0 {
		p.Cursor = idx
		p.clampCursor(viewHeight)
		p.captureSelection()
		return true
	}
	return false
}

// SelectIndexPath expands ancestors along path, selects the node at path, and returns true if found.
func (p *TreePane) SelectIndexPath(path []int, viewHeight int) bool {
	if p.Root == nil || len(path) == 0 {
		return false
	}
	p.Root.Expanded = true
	if len(path) > 1 {
		p.Root.ExpandByIndices(path[:len(path)-1])
	}
	p.Rows = FlattenTree(p.Root)
	if idx := p.findRowByIndices(path); idx >= 0 {
		p.Cursor = idx
		p.clampCursor(viewHeight)
		p.captureSelection()
		return true
	}
	return false
}

// CurrentLayers returns the PDML byte highlight layers for the focused tree node.
func (p *TreePane) CurrentLayers() []pdmltree.HexLayer {
	row, ok := p.Selected()
	if !ok || p.Root == nil {
		return nil
	}
	coverWholePacket := len(row.IndexPath) == 1 && row.IndexPath[0] == 0
	return p.Root.HexLayers(row.Node.Pos, coverWholePacket)
}

func (p *TreePane) EnsureVisible(viewHeight int) {
	p.clampCursor(viewHeight)
}

func (p *TreePane) captureSelection() {
	if row, ok := p.Selected(); ok {
		p.SavedIndices = append([]int(nil), row.IndexPath...)
		p.SavedPath = row.Node.PathToRoot()
	}
}

func (p *TreePane) findRowByIndices(indices []int) int {
	for i, row := range p.Rows {
		if slices.Equal(row.IndexPath, indices) {
			return i
		}
	}
	return -1
}

func (p *TreePane) clampCursor(viewHeight int) {
	if len(p.Rows) == 0 {
		p.Cursor = 0
		p.Offset = 0
		return
	}
	if p.Cursor < 0 {
		p.Cursor = 0
	}
	if p.Cursor >= len(p.Rows) {
		p.Cursor = len(p.Rows) - 1
	}
	if viewHeight <= 0 {
		return
	}
	if p.Cursor < p.Offset {
		p.Offset = p.Cursor
	}
	if p.Cursor >= p.Offset+viewHeight {
		p.Offset = p.Cursor - viewHeight + 1
	}
	maxOff := len(p.Rows) - viewHeight
	if maxOff < 0 {
		maxOff = 0
	}
	if p.Offset > maxOff {
		p.Offset = maxOff
	}
	if p.Offset < 0 {
		p.Offset = 0
	}
}

// Render renders the visible PDML tree rows within width x height.
func (p *TreePane) Render(width, height int, focused bool) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	if len(p.Rows) == 0 {
		msg := p.Message
		if msg == "" {
			msg = "Select a packet to inspect its protocol tree."
		}
		return renderMessageLines(msg, width, height)
	}

	p.clampCursor(height)

	end := p.Offset + height
	if end > len(p.Rows) {
		end = len(p.Rows)
	}

	selFocusedStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("39")).MaxWidth(width).Inline(true)
	selBlurStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("238")).MaxWidth(width).Inline(true)
	normalStyle := lipgloss.NewStyle().MaxWidth(width).Inline(true)
	markerStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("244"))

	lines := make([]string, 0, height)
	for i := p.Offset; i < end; i++ {
		row := p.Rows[i]
		marker := "   "
		if row.HasChildren {
			if row.Expanded {
				marker = "[-] "
			} else {
				marker = "[+] "
			}
		} else {
			marker = "    "
		}
		indent := strings.Repeat("  ", row.Depth)
		lineText := fmt.Sprintf("%s%s%s", indent, marker, row.Label)
		lineText = truncatePlain(lineText, width)

		switch {
		case i == p.Cursor && focused:
			lines = append(lines, selFocusedStyle.Render(padRightPlain(lineText, width)))
		case i == p.Cursor:
			lines = append(lines, selBlurStyle.Render(padRightPlain(lineText, width)))
		default:
			if row.HasChildren {
				styledMarker := markerStyle.Render(marker)
				prefix := indent + styledMarker
				rem := width - lipgloss.Width(indent+marker)
				if rem < 0 {
					rem = 0
				}
				lines = append(lines, prefix+normalStyle.Render(truncatePlain(row.Label, rem)))
			} else {
				lines = append(lines, normalStyle.Render(lineText))
			}
		}
	}
	for len(lines) < height {
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

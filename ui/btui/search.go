// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/pdmltree"
	"github.com/mattn/go-runewidth"
)

//======================================================================

type SearchTarget int

const (
	SearchTargetList SearchTarget = iota
	SearchTargetTree
	SearchTargetHex
)

func (t SearchTarget) String() string {
	switch t {
	case SearchTargetTree:
		return "Tree"
	case SearchTargetHex:
		return "Hex"
	default:
		return "List"
	}
}

// SearchBar manages Ctrl+F packet search across List, Tree, and Hex targets.
type SearchBar struct {
	Open   bool
	Query  string
	Cursor int
	Target SearchTarget
}

func NewSearchBar() SearchBar {
	return SearchBar{Target: SearchTargetList}
}

func (s *SearchBar) Toggle(active ActivePane) {
	if s.Open {
		s.Open = false
		return
	}
	s.Open = true
	switch active {
	case PaneTree:
		s.Target = SearchTargetTree
	case PaneHex:
		s.Target = SearchTargetHex
	default:
		s.Target = SearchTargetList
	}
	s.Cursor = len(s.Query)
}

func (s *SearchBar) HandleKey(msg tea.KeyPressMsg) (execute bool, closeBar bool) {
	switch msg.String() {
	case "esc":
		s.Open = false
		return false, true
	case "tab":
		s.Target = (s.Target + 1) % 3
		return false, false
	case "shift+tab":
		s.Target = (s.Target + 2) % 3
		return false, false
	case "enter":
		return s.Query != "", true
	case "left":
		if s.Cursor > 0 {
			r := []rune(s.Query[:s.Cursor])
			s.Cursor = len(string(r[:len(r)-1]))
		}
		return false, false
	case "right":
		if s.Cursor < len(s.Query) {
			r := []rune(s.Query[s.Cursor:])
			s.Cursor += len(string(r[:1]))
		}
		return false, false
	case "home", "ctrl+a":
		s.Cursor = 0
		return false, false
	case "end", "ctrl+e":
		s.Cursor = len(s.Query)
		return false, false
	case "ctrl+u":
		s.Query = ""
		s.Cursor = 0
		return false, false
	case "backspace":
		if s.Cursor > 0 {
			r := []rune(s.Query[:s.Cursor])
			before := string(r[:len(r)-1])
			s.Query = before + s.Query[s.Cursor:]
			s.Cursor = len(before)
		}
		return false, false
	case "delete":
		if s.Cursor < len(s.Query) {
			r := []rune(s.Query[s.Cursor:])
			s.Query = s.Query[:s.Cursor] + string(r[1:])
		}
		return false, false
	}

	if txt := msg.Key().Text; txt != "" {
		s.Query = s.Query[:s.Cursor] + txt + s.Query[s.Cursor:]
		s.Cursor += len(txt)
	}
	return false, false
}

func (s *SearchBar) Render(width int) string {
	if width <= 0 {
		return ""
	}
	prefix := fmt.Sprintf("Search [%s] (Tab target, Enter find, Esc close): ", s.Target.String())
	avail := width - runewidth.StringWidth(prefix)
	if avail < 6 {
		avail = 6
	}

	before := s.Query[:s.Cursor]
	curCh := " "
	after := ""
	if s.Cursor < len(s.Query) {
		rAfter := []rune(s.Query[s.Cursor:])
		curCh = string(rAfter[:1])
		after = string(rAfter[1:])
	}
	if runewidth.StringWidth(before)+1 > avail {
		keep := avail - 1
		rBefore := []rune(before)
		for len(rBefore) > 0 && runewidth.StringWidth(string(rBefore)) > keep {
			rBefore = rBefore[1:]
		}
		before = string(rBefore)
	}
	remAfter := avail - runewidth.StringWidth(before) - runewidth.StringWidth(curCh)
	if remAfter < 0 {
		remAfter = 0
	}
	after = truncatePlain(after, remAfter)
	padAfter := avail - runewidth.StringWidth(before) - runewidth.StringWidth(curCh) - runewidth.StringWidth(after)
	if padAfter < 0 {
		padAfter = 0
	}

	labelStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214"))
	curStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("214"))
	line := labelStyle.Render(prefix) + before + curStyle.Render(curCh) + after + strings.Repeat(" ", padAfter)
	return lipgloss.NewStyle().MaxWidth(width).Inline(true).Render(line)
}

// searchHit locates a match within the loaded packets and optional tree/hex position.
type searchHit struct {
	VisualRow int
	OrigRow   int
	TreePath  []int
	BytePos   int
}

func findSearchMatch(
	query string,
	target SearchTarget,
	forward bool,
	table *PacketTable,
	loader *pcap.PacketLoader,
	startTreePath []int,
	startBytePos int,
) (searchHit, bool) {
	if query == "" || table == nil || len(table.Rows) == 0 {
		return searchHit{}, false
	}
	n := len(table.Rows)
	needle := strings.ToLower(query)

	if target == SearchTargetList {
		step := 1
		if !forward {
			step = -1
		}
		for i := 1; i <= n; i++ {
			vis := ((table.Selected + i*step) % n + n) % n
			orig := table.OriginalRow(vis)
			for _, cell := range table.Rows[orig] {
				if strings.Contains(strings.ToLower(cell), needle) {
					return searchHit{VisualRow: vis, OrigRow: orig, BytePos: -1}, true
				}
			}
		}
		return searchHit{}, false
	}

	if loader == nil || loader.PsmlLoader == nil || loader.PdmlLoader == nil {
		return searchHit{}, false
	}
	pktsPerLoad := loader.PacketsPerLoad()
	if pktsPerLoad <= 0 {
		pktsPerLoad = 1000
	}

	var hexNeedle []byte
	hasHexNeedle := false
	if target == SearchTargetHex {
		hexNeedle, hasHexNeedle = parseHexNeedle(query)
	}

	step := 1
	if !forward {
		step = -1
	}
	// Start from current row (step=0) in case there is a later/earlier match inside the
	// current packet's tree or hex, then wrap around all remaining rows.
	for i := 0; i <= n; i++ {
		vis := ((table.Selected + i*step) % n + n) % n
		orig := table.OriginalRow(vis)
		batchKey := (orig / pktsPerLoad) * pktsPerLoad
		idx := orig % pktsPerLoad

		loader.PdmlLoader.Lock()
		entry, ok := loader.CacheAt(batchKey)
		if !ok {
			loader.PdmlLoader.Unlock()
			continue
		}

		switch target {
		case SearchTargetTree:
			if idx >= len(entry.Pdml) {
				loader.PdmlLoader.Unlock()
				continue
			}
			raw, err := xml.Marshal(entry.Pdml[idx].Packet())
			loader.PdmlLoader.Unlock()
			if err != nil {
				continue
			}
			root := pdmltree.DecodePacket(raw)
			if root == nil {
				continue
			}
			var minPath []int
			if i == 0 {
				minPath = startTreePath
			}
			if path, matched := findInPdmlTree(root, needle, forward, minPath); matched {
				return searchHit{VisualRow: vis, OrigRow: orig, TreePath: path, BytePos: -1}, true
			}

		case SearchTargetHex:
			if idx >= len(entry.Pcap) {
				loader.PdmlLoader.Unlock()
				continue
			}
			pktBytes := append([]byte(nil), entry.Pcap[idx]...)
			loader.PdmlLoader.Unlock()

			startOff := 0
			if !forward {
				startOff = len(pktBytes) - 1
			}
			if i == 0 {
				if forward {
					startOff = startBytePos + 1
				} else {
					startOff = startBytePos - 1
				}
			}
			if pos, matched := findInHexBytes(pktBytes, query, needle, hexNeedle, hasHexNeedle, forward, startOff); matched {
				return searchHit{VisualRow: vis, OrigRow: orig, BytePos: pos}, true
			}
		}
	}
	return searchHit{}, false
}

func findInPdmlTree(root *pdmltree.Model, needle string, forward bool, skipCur []int) ([]int, bool) {
	var paths [][]int
	var labels []string
	var walk func(nodes []*pdmltree.Model, prefix []int)
	walk = func(nodes []*pdmltree.Model, prefix []int) {
		for i, ch := range nodes {
			p := append(append([]int(nil), prefix...), i)
			txt := strings.ToLower(ch.UiName + " " + ch.Name + " " + ch.Show)
			paths = append(paths, p)
			labels = append(labels, txt)
			walk(ch.Children_, p)
		}
	}
	walk(root.Children_, nil)

	startIdx := -1
	if skipCur != nil {
		for i, p := range paths {
			if len(p) == len(skipCur) {
				same := true
				for j := range p {
					if p[j] != skipCur[j] {
						same = false
						break
					}
				}
				if same {
					startIdx = i
					break
				}
			}
		}
	}

	if forward {
		for i := startIdx + 1; i < len(paths); i++ {
			if strings.Contains(labels[i], needle) {
				return paths[i], true
			}
		}
		return nil, false
	}
	if startIdx < 0 {
		startIdx = len(paths)
	}
	for i := startIdx - 1; i >= 0; i-- {
		if strings.Contains(labels[i], needle) {
			return paths[i], true
		}
	}
	return nil, false
}

func parseHexNeedle(q string) ([]byte, bool) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(q), " ", "")
	cleaned = strings.ReplaceAll(cleaned, ":", "")
	if len(cleaned) < 2 || len(cleaned)%2 != 0 {
		return nil, false
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil || len(b) == 0 {
		return nil, false
	}
	return b, true
}

func findInHexBytes(data []byte, rawQuery, lowerQuery string, hexNeedle []byte, hasHex bool, forward bool, startOff int) (int, bool) {
	if len(data) == 0 {
		return -1, false
	}
	asciiIdx := func(hay []byte) int {
		return bytes.Index(bytes.ToLower(hay), []byte(lowerQuery))
	}
	_ = rawQuery

	if forward {
		if startOff < 0 {
			startOff = 0
		}
		if startOff >= len(data) {
			return -1, false
		}
		sub := data[startOff:]
		best := -1
		if hasHex {
			if idx := bytes.Index(sub, hexNeedle); idx >= 0 {
				best = startOff + idx
			}
		}
		if idx := asciiIdx(sub); idx >= 0 {
			if best < 0 || startOff+idx < best {
				best = startOff + idx
			}
		}
		return best, best >= 0
	}

	if startOff >= len(data) {
		startOff = len(data) - 1
	}
	if startOff < 0 {
		return -1, false
	}
	sub := data[:startOff+1]
	best := -1
	if hasHex {
		if idx := bytes.LastIndex(sub, hexNeedle); idx >= 0 {
			best = idx
		}
	}
	if idx := bytes.LastIndex(bytes.ToLower(sub), []byte(lowerQuery)); idx >= 0 {
		if idx > best {
			best = idx
		}
	}
	return best, best >= 0
}

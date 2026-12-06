// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/pkg/convs"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/mattn/go-runewidth"
)

//======================================================================

type convsDataMsg struct {
	gen  uint64
	data string
}

type convsEndMsg struct {
	gen     uint64
	success bool
}

type convsErrorMsg struct {
	gen uint64
	err error
}

type convsHandlers struct {
	gen  uint64
	emit func(tea.Msg)
}

var _ convs.Callbacks = (*convsHandlers)(nil)
var _ pcap.BeginHandler = (*convsHandlers)(nil)
var _ pcap.EndHandler = (*convsHandlers)(nil)
var _ pcap.ErrorHandler = (*convsHandlers)(nil)

func (h *convsHandlers) OnData(data string) {
	h.emit(convsDataMsg{gen: h.gen, data: data})
}

func (h *convsHandlers) AfterDataEnd(success bool) {
	h.emit(convsEndMsg{gen: h.gen, success: success})
}

func (h *convsHandlers) BeforeBegin(pcap.HandlerCode) {}
func (h *convsHandlers) AfterEnd(pcap.HandlerCode)    {}
func (h *convsHandlers) OnError(_ pcap.HandlerCode, err error) {
	h.emit(convsErrorMsg{gen: h.gen, err: err})
}

type convTabState struct {
	Section   convs.ProtocolSection
	Order     []int
	SortCol   int
	SortAsc   bool
	ActiveCol int
	Selected  int
	Offset    int
}

// ConvsView manages the `tshark -z conv,...` multi-protocol conversations screen.
type ConvsView struct {
	Gen          uint64
	Loader       *convs.Loader
	PcapFile     string
	CachedFile   string
	CachedMod    time.Time
	CachedFilter string
	UseFilter    bool
	ResolveNames bool
	AbsTime      bool

	Tabs      []convTabState
	ActiveTab int
	Loading   bool
	ErrorText string
}

func NewConvsView() ConvsView {
	return ConvsView{
		UseFilter: true,
	}
}

func (v *ConvsView) ResetCache() {
	v.Stop()
	v.Gen++
	v.CachedFile = ""
	v.CachedMod = time.Time{}
	v.CachedFilter = ""
	v.Tabs = nil
	v.ActiveTab = 0
	v.Loading = false
	v.ErrorText = ""
}

func (v *ConvsView) Stop() {
	if v.Loader != nil {
		if v.Loading {
			v.Loader.StopLoad()
			v.Loading = false
			v.Gen++
		}
		v.Loader = nil
	}
}

func (v *ConvsView) StartOrShow(pcapFile, displayFilter string, cmds convs.LoaderCmds, runner *Runner, parentLoader *pcap.ParentLoader) string {
	if pcapFile == "" {
		return "No pcap loaded."
	}
	effectiveFilter := ""
	if v.UseFilter {
		effectiveFilter = displayFilter
	}
	fi, err := os.Stat(pcapFile)
	if err == nil &&
		v.CachedFile == pcapFile &&
		!v.CachedMod.Before(fi.ModTime()) &&
		v.CachedFilter == effectiveFilter &&
		len(v.Tabs) > 0 {
		v.ErrorText = ""
		return ""
	}
	return v.Reload(pcapFile, displayFilter, cmds, runner, parentLoader)
}

func (v *ConvsView) Reload(pcapFile, displayFilter string, cmds convs.LoaderCmds, runner *Runner, parentLoader *pcap.ParentLoader) string {
	if pcapFile == "" {
		return "No pcap loaded."
	}
	v.Stop()
	v.Gen++
	v.PcapFile = pcapFile
	v.CachedFile = pcapFile
	if fi, err := os.Stat(pcapFile); err == nil {
		v.CachedMod = fi.ModTime()
	}
	effectiveFilter := ""
	if v.UseFilter {
		effectiveFilter = displayFilter
	}
	v.CachedFilter = effectiveFilter
	v.Tabs = nil
	v.ActiveTab = 0
	v.Loading = true
	v.ErrorText = ""

	if cmds == nil {
		cmds = convs.MakeCommands()
	}
	v.Loader = convs.NewLoader(cmds, parentLoader.Context(), parentLoader.Tracker())
	v.Loader.StartLoad(
		pcapFile,
		[]string{"eth", "ip", "ipv6", "udp", "tcp"},
		effectiveFilter,
		v.AbsTime,
		v.ResolveNames,
		runner,
		&convsHandlers{gen: v.Gen, emit: runner.emit},
	)
	return ""
}

func (v *ConvsView) SetSections(sections []convs.ProtocolSection) {
	v.Tabs = make([]convTabState, len(sections))
	firstNonEmpty := -1
	for i, sec := range sections {
		v.Tabs[i] = convTabState{
			Section: sec,
			SortCol: -1,
		}
		if firstNonEmpty < 0 && len(sec.Rows) > 0 {
			firstNonEmpty = i
		}
	}
	if firstNonEmpty >= 0 {
		v.ActiveTab = firstNonEmpty
	} else {
		v.ActiveTab = 0
	}
	v.Loading = false
}

func (v *ConvsView) activeTabPtr() *convTabState {
	if v.ActiveTab < 0 || v.ActiveTab >= len(v.Tabs) {
		return nil
	}
	return &v.Tabs[v.ActiveTab]
}

// ConvAction captures an action requested from the Conversations view.
type ConvAction struct {
	Close      bool
	Apply      bool
	Prepare    bool
	FilterExpr string
	Reload     bool
}

func (v *ConvsView) HandleKey(msg tea.KeyPressMsg, viewHeight int) ConvAction {
	key := msg.String()
	tab := v.activeTabPtr()
	bodyH := max(1, viewHeight-3) // tab bar + table header + blank guard

	switch key {
	case "esc", "q":
		v.Stop()
		return ConvAction{Close: true}
	case "tab", "right", "l":
		if len(v.Tabs) > 0 {
			v.ActiveTab = (v.ActiveTab + 1) % len(v.Tabs)
		}
	case "shift+tab", "left", "h":
		if len(v.Tabs) > 0 {
			v.ActiveTab = (v.ActiveTab + len(v.Tabs) - 1) % len(v.Tabs)
		}
	case "1", "2", "3", "4", "5":
		idx := int(key[0] - '1')
		if idx >= 0 && idx < len(v.Tabs) {
			v.ActiveTab = idx
		}
	case "t":
		v.UseFilter = !v.UseFilter
		return ConvAction{Reload: true}
	case "n":
		v.ResolveNames = !v.ResolveNames
		return ConvAction{Reload: true}
	case "up", "k":
		if tab != nil {
			tab.move(-1, bodyH)
		}
	case "down", "j":
		if tab != nil {
			tab.move(1, bodyH)
		}
	case "pgup", "ctrl+u":
		if tab != nil {
			tab.move(-max(1, bodyH/2), bodyH)
		}
	case "pgdown", "ctrl+d":
		if tab != nil {
			tab.move(max(1, bodyH/2), bodyH)
		}
	case "g", "home":
		if tab != nil {
			tab.Selected = 0
			tab.clamp(bodyH)
		}
	case "G", "end":
		if tab != nil && len(tab.Section.Rows) > 0 {
			tab.Selected = len(tab.Section.Rows) - 1
			tab.clamp(bodyH)
		}
	case "<", "[":
		if tab != nil && len(tab.Section.Headers) > 0 {
			tab.ActiveCol = (tab.ActiveCol + len(tab.Section.Headers) - 1) % len(tab.Section.Headers)
		}
	case ">", "]":
		if tab != nil && len(tab.Section.Headers) > 0 {
			tab.ActiveCol = (tab.ActiveCol + 1) % len(tab.Section.Headers)
		}
	case "s":
		if tab != nil {
			tab.toggleSort(bodyH)
		}
	case "enter":
		if f := v.buildFilter(convs.ConvBothAny); f != "" {
			v.Stop()
			return ConvAction{Close: true, Apply: true, FilterExpr: f}
		}
	case "a":
		if f := v.buildFilter(convs.ConvAtoB); f != "" {
			v.Stop()
			return ConvAction{Close: true, Apply: true, FilterExpr: f}
		}
	case "b":
		if f := v.buildFilter(convs.ConvBtoA); f != "" {
			v.Stop()
			return ConvAction{Close: true, Apply: true, FilterExpr: f}
		}
	case "p":
		if f := v.buildFilter(convs.ConvBothAny); f != "" {
			v.Stop()
			return ConvAction{Close: true, Prepare: true, FilterExpr: f}
		}
	}
	return ConvAction{}
}

func (v *ConvsView) buildFilter(mode convs.ConvFilterMode) string {
	tab := v.activeTabPtr()
	if tab == nil || len(tab.Section.Rows) == 0 {
		return ""
	}
	orig := tab.origRow(tab.Selected)
	return tab.Section.BuildFilter(orig, mode)
}

func (t *convTabState) origRow(vis int) int {
	if vis < 0 || vis >= len(t.Section.Rows) {
		return -1
	}
	if len(t.Order) == len(t.Section.Rows) {
		return t.Order[vis]
	}
	return vis
}

func (t *convTabState) move(delta int, bodyH int) {
	if len(t.Section.Rows) == 0 {
		return
	}
	t.Selected += delta
	t.clamp(bodyH)
}

func (t *convTabState) clamp(bodyH int) {
	n := len(t.Section.Rows)
	if n == 0 {
		t.Selected = 0
		t.Offset = 0
		return
	}
	if t.Selected < 0 {
		t.Selected = 0
	}
	if t.Selected >= n {
		t.Selected = n - 1
	}
	if bodyH <= 0 {
		return
	}
	if t.Selected < t.Offset {
		t.Offset = t.Selected
	}
	if t.Selected >= t.Offset+bodyH {
		t.Offset = t.Selected - bodyH + 1
	}
	maxOff := max(0, n-bodyH)
	if t.Offset > maxOff {
		t.Offset = maxOff
	}
	if t.Offset < 0 {
		t.Offset = 0
	}
}

func (t *convTabState) toggleSort(bodyH int) {
	if len(t.Section.Headers) == 0 {
		return
	}
	curOrig := t.origRow(t.Selected)
	switch {
	case t.SortCol != t.ActiveCol:
		t.SortCol = t.ActiveCol
		t.SortAsc = true
	case t.SortAsc:
		t.SortAsc = false
	default:
		t.SortCol = -1
	}

	n := len(t.Section.Rows)
	if t.SortCol < 0 || n == 0 {
		t.Order = nil
	} else {
		t.Order = make([]int, n)
		for i := 0; i < n; i++ {
			t.Order[i] = i
		}
		col := t.SortCol
		asc := t.SortAsc
		slices.SortStableFunc(t.Order, func(a, b int) int {
			cmp := compareCellValues(t.Section.Rows[a][col], t.Section.Rows[b][col])
			if !asc {
				return -cmp
			}
			return cmp
		})
	}
	if curOrig >= 0 {
		for vis, orig := range t.Order {
			if orig == curOrig {
				t.Selected = vis
				break
			}
		}
	}
	t.clamp(bodyH)
}

func (v *ConvsView) Render(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	if v.ErrorText != "" {
		return renderMessageLines(fmt.Sprintf("Error loading conversations:\n%s", v.ErrorText), width, height)
	}
	if v.Loading {
		return renderMessageLines(fmt.Sprintf("Loading conversations for %s...", v.PcapFile), width, height)
	}
	if len(v.Tabs) == 0 {
		return renderMessageLines("No conversations available.", width, height)
	}

	// Line 1: Protocol tabs + toggles
	activeTabStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("39"))
	inactiveTabStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("250")).Background(lipgloss.Color("236"))
	var tabParts []string
	for i, tb := range v.Tabs {
		lbl := fmt.Sprintf(" %d:%s(%d) ", i+1, tb.Section.Name, len(tb.Section.Rows))
		if i == v.ActiveTab {
			tabParts = append(tabParts, activeTabStyle.Render(lbl))
		} else {
			tabParts = append(tabParts, inactiveTabStyle.Render(lbl))
		}
		tabParts = append(tabParts, " ")
	}
	flagsInfo := fmt.Sprintf("[t]filter:%v [n]names:%v", v.UseFilter, v.ResolveNames)
	tabParts = append(tabParts, lipgloss.NewStyle().Foreground(lipgloss.Color("244")).Render(flagsInfo))
	tabLine := lipgloss.NewStyle().Width(width).MaxWidth(width).Inline(true).Render(strings.Join(tabParts, ""))

	lines := []string{tabLine}
	tab := v.activeTabPtr()
	if tab == nil || len(tab.Section.Rows) == 0 {
		msgLines := strings.Split(renderMessageLines("No conversations for this protocol.", width, max(1, height-1)), "\n")
		lines = append(lines, msgLines...)
		if len(lines) > height {
			lines = lines[:height]
		}
		return strings.Join(lines, "\n")
	}

	widths := computeConvWidths(tab.Section.Headers, tab.Section.Rows, width)
	hdrLabels := make([]string, len(tab.Section.Headers))
	for i, h := range tab.Section.Headers {
		lbl := h
		if i == tab.SortCol {
			if tab.SortAsc {
				lbl += " ▲"
			} else {
				lbl += " ▼"
			}
		} else if i == tab.ActiveCol {
			lbl += " ·"
		}
		hdrLabels[i] = lbl
	}

	hdrStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("252")).Background(lipgloss.Color("236")).MaxWidth(width).Inline(true)
	selStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("39")).MaxWidth(width).Inline(true)
	normStyle := lipgloss.NewStyle().MaxWidth(width).Inline(true)

	lines = append(lines, hdrStyle.Render(padRightPlain(formatTableLine(hdrLabels, widths), width)))

	bodyH := max(1, height-2)
	tab.clamp(bodyH)
	end := min(len(tab.Section.Rows), tab.Offset+bodyH)
	for vis := tab.Offset; vis < end; vis++ {
		orig := tab.origRow(vis)
		line := formatTableLine(tab.Section.Rows[orig], widths)
		if vis == tab.Selected {
			lines = append(lines, selStyle.Render(padRightPlain(line, width)))
		} else {
			lines = append(lines, normStyle.Render(truncatePlain(line, width)))
		}
	}
	for len(lines) < height {
		lines = append(lines, "")
	}
	return strings.Join(lines[:height], "\n")
}

func computeConvWidths(hdrs []string, rows [][]string, totalWidth int) []int {
	cols := len(hdrs)
	if cols == 0 {
		return nil
	}
	widths := make([]int, cols)
	for i, h := range hdrs {
		widths[i] = max(6, runewidth.StringWidth(h)+2)
	}
	sample := min(len(rows), 200)
	for r := 0; r < sample; r++ {
		for c := 0; c < cols && c < len(rows[r]); c++ {
			w := runewidth.StringWidth(rows[r][c]) + 1
			if w > widths[c] {
				widths[c] = w
			}
		}
	}
	avail := totalWidth - (cols - 1)
	if avail <= cols {
		for i := range widths {
			widths[i] = 1
		}
		return widths
	}
	total := 0
	for _, w := range widths {
		total += w
	}
	if total <= avail {
		return widths
	}
	scale := float64(avail) / float64(total)
	used := 0
	for i := range widths {
		w := max(3, int(float64(widths[i])*scale))
		widths[i] = w
		used += w
	}
	if used < avail {
		widths[0] += avail - used
	}
	return widths
}

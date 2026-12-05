// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"os"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/pkg/system"
	"github.com/mattn/go-runewidth"
)

//======================================================================

// IfacePickerModel is a Bubble Tea v2 full-screen interface selection UI.
type IfacePickerModel struct {
	All      []termshark.CaptureInterface
	Filtered []termshark.CaptureInterface
	Selected int
	Offset   int

	Filtering   bool
	FilterQuery string
	FilterCur   int

	Width  int
	Height int
	Theme  ThemePalette

	confirmed bool
	canceled  bool
	chosen    termshark.CaptureInterface
}

// NewIfacePickerModel constructs an interactive Bubble Tea interface picker styled with active theme.
func NewIfacePickerModel(interfaces []termshark.CaptureInterface, darkMode bool) *IfacePickerModel {
	all := make([]termshark.CaptureInterface, len(interfaces))
	copy(all, interfaces)
	m := &IfacePickerModel{
		All:      all,
		Filtered: append([]termshark.CaptureInterface(nil), all...),
		Width:    96,
		Height:   28,
		Theme:    LoadActiveThemePalette("", darkMode),
	}
	return m
}

// Init satisfies tea.Model.
func (m *IfacePickerModel) Init() tea.Cmd {
	return nil
}

// Update handles keyboard, mouse, and terminal resize messages.
func (m *IfacePickerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.Width = msg.Width
		}
		if msg.Height > 0 {
			m.Height = msg.Height
		}
		m.clampOffset(m.listBodyHeight())

	case tea.MouseWheelMsg:
		mouse := msg.Mouse()
		switch mouse.Button {
		case tea.MouseWheelUp:
			m.moveSelection(-1)
		case tea.MouseWheelDown:
			m.moveSelection(1)
		}

	case tea.MouseClickMsg:
		if msg.Button == tea.MouseLeft {
			return m, m.handleMouseClick(msg)
		}

	case tea.KeyPressMsg:
		return m, m.handleKey(msg)
	}
	return m, nil
}

func (m *IfacePickerModel) handleKey(msg tea.KeyPressMsg) tea.Cmd {
	key := msg.String()
	if key == "ctrl+c" {
		m.canceled = true
		return tea.Quit
	}

	if m.Filtering {
		switch key {
		case "esc":
			m.Filtering = false
			if m.FilterQuery != "" {
				m.FilterQuery = ""
				m.FilterCur = 0
				m.applyFilter()
			}
			return nil
		case "enter":
			m.Filtering = false
			if iface, ok := m.currentInterface(); ok {
				m.chosen = iface
				m.confirmed = true
				return tea.Quit
			}
			return nil
		case "up", "ctrl+p":
			m.moveSelection(-1)
			return nil
		case "down", "ctrl+n":
			m.moveSelection(1)
			return nil
		case "left":
			if m.FilterCur > 0 {
				m.FilterCur--
			}
			return nil
		case "right":
			if m.FilterCur < len([]rune(m.FilterQuery)) {
				m.FilterCur++
			}
			return nil
		case "ctrl+u":
			m.FilterQuery = ""
			m.FilterCur = 0
			m.applyFilter()
			return nil
		case "backspace":
			if m.FilterCur > 0 {
				runes := []rune(m.FilterQuery)
				if m.FilterCur > len(runes) {
					m.FilterCur = len(runes)
				}
				m.FilterQuery = string(append(runes[:m.FilterCur-1], runes[m.FilterCur:]...))
				m.FilterCur--
				m.applyFilter()
			}
			return nil
		default:
			if txt := msg.Text; txt != "" {
				runes := []rune(m.FilterQuery)
				if m.FilterCur > len(runes) {
					m.FilterCur = len(runes)
				}
				ins := []rune(txt)
				next := make([]rune, 0, len(runes)+len(ins))
				next = append(next, runes[:m.FilterCur]...)
				next = append(next, ins...)
				next = append(next, runes[m.FilterCur:]...)
				m.FilterQuery = string(next)
				m.FilterCur += len(ins)
				m.applyFilter()
			}
			return nil
		}
	}

	switch key {
	case "esc", "q", "Q":
		m.canceled = true
		return tea.Quit
	case "/":
		m.Filtering = true
		m.FilterCur = len([]rune(m.FilterQuery))
		return nil
	case "up", "k":
		m.moveSelection(-1)
	case "down", "j":
		m.moveSelection(1)
	case "pgup", "ctrl+b":
		m.moveSelection(-max(1, m.listBodyHeight()/2))
	case "pgdown", "ctrl+f":
		m.moveSelection(max(1, m.listBodyHeight()/2))
	case "home", "g":
		if len(m.Filtered) > 0 {
			m.Selected = 0
			m.clampOffset(m.listBodyHeight())
		}
	case "end", "G":
		if len(m.Filtered) > 0 {
			m.Selected = len(m.Filtered) - 1
			m.clampOffset(m.listBodyHeight())
		}
	case "enter", "space":
		if iface, ok := m.currentInterface(); ok {
			m.chosen = iface
			m.confirmed = true
			return tea.Quit
		}
	default:
		if len(key) == 1 && key[0] >= '1' && key[0] <= '9' {
			targetIdx := int(key[0] - '0')
			for i, iface := range m.Filtered {
				if iface.Index == targetIdx {
					m.Selected = i
					m.clampOffset(m.listBodyHeight())
					break
				}
			}
		}
	}
	return nil
}

func (m *IfacePickerModel) handleMouseClick(msg tea.MouseClickMsg) tea.Cmd {
	mouse := msg.Mouse()
	x, y := mouse.X, mouse.Y

	// Line 1: Filter bar
	if y == 1 {
		m.Filtering = true
		m.FilterCur = len([]rune(m.FilterQuery))
		return nil
	}

	listRect, detailRect := m.paneRects()
	// Inside table body (border + column header = +2 from listRect.Y)
	if listRect.Contains(x, y) {
		m.Filtering = false
		rowRel := y - (listRect.Y + 2)
		visRows := max(1, listRect.BodyHeight()-1)
		if rowRel >= 0 && rowRel < visRows {
			idx := m.Offset + rowRel
			if idx >= 0 && idx < len(m.Filtered) {
				if idx == m.Selected {
					m.chosen = m.Filtered[idx]
					m.confirmed = true
					return tea.Quit
				}
				m.Selected = idx
				m.clampOffset(m.listBodyHeight())
			}
		}
		return nil
	}

	// Clickable action buttons on last line inside details card
	if detailRect.H > 0 && y == detailRect.Y+detailRect.BodyHeight() {
		startBtn, cancelBtn := m.actionButtonLabels()
		startEnd := 2 + runewidth.StringWidth(startBtn)
		cancelStart := startEnd + 3
		cancelEnd := cancelStart + runewidth.StringWidth(cancelBtn)
		if x >= 2 && x < startEnd {
			if iface, ok := m.currentInterface(); ok {
				m.chosen = iface
				m.confirmed = true
				return tea.Quit
			}
		} else if x >= cancelStart && x < cancelEnd {
			m.canceled = true
			return tea.Quit
		}
	}
	return nil
}

func (m *IfacePickerModel) applyFilter() {
	prevName := ""
	if cur, ok := m.currentInterface(); ok {
		prevName = cur.Name
	}
	q := strings.ToLower(strings.TrimSpace(m.FilterQuery))
	if q == "" {
		m.Filtered = append(m.Filtered[:0], m.All...)
	} else {
		m.Filtered = m.Filtered[:0]
		for _, iface := range m.All {
			kind := classifyCaptureInterface(iface)
			hay := strings.ToLower(fmt.Sprintf("%d %s %s %s", iface.Index, iface.Name, iface.Description, kind))
			if strings.Contains(hay, q) {
				m.Filtered = append(m.Filtered, iface)
			}
		}
	}
	m.Selected = 0
	for i, iface := range m.Filtered {
		if iface.Name == prevName && prevName != "" {
			m.Selected = i
			break
		}
	}
	m.Offset = 0
	m.clampOffset(m.listBodyHeight())
}

func (m *IfacePickerModel) moveSelection(delta int) {
	n := len(m.Filtered)
	if n == 0 {
		m.Selected = 0
		m.Offset = 0
		return
	}
	m.Selected = (m.Selected + delta + n) % n
	m.clampOffset(m.listBodyHeight())
}

func (m *IfacePickerModel) clampOffset(visRows int) {
	if visRows <= 0 || len(m.Filtered) <= visRows {
		m.Offset = 0
		return
	}
	if m.Selected < m.Offset {
		m.Offset = m.Selected
	} else if m.Selected >= m.Offset+visRows {
		m.Offset = m.Selected - visRows + 1
	}
	m.Offset = clampInt(m.Offset, 0, len(m.Filtered)-visRows)
}

func (m *IfacePickerModel) currentInterface() (termshark.CaptureInterface, bool) {
	if m.Selected >= 0 && m.Selected < len(m.Filtered) {
		return m.Filtered[m.Selected], true
	}
	return termshark.CaptureInterface{}, false
}

func (m *IfacePickerModel) paneRects() (listRect PaneRect, detailRect PaneRect) {
	w := max(40, m.Width)
	h := max(12, m.Height)
	availH := h - 3 // header(1) + filter(1) + footer(1)

	detailBoxH := 6 // 4 body rows + 2 border
	if availH < 13 {
		detailBoxH = 0
	}
	listBoxH := availH - detailBoxH
	if listBoxH < 5 {
		listBoxH = availH
		detailBoxH = 0
	}
	listRect = PaneRect{X: 0, Y: 2, W: w, H: listBoxH}
	if detailBoxH > 0 {
		detailRect = PaneRect{X: 0, Y: 2 + listBoxH, W: w, H: detailBoxH}
	}
	return listRect, detailRect
}

func (m *IfacePickerModel) listBodyHeight() int {
	listRect, _ := m.paneRects()
	return max(1, listRect.BodyHeight()-1) // subtract 1 row for column header
}

func (m *IfacePickerModel) actionButtonLabels() (string, string) {
	return " Start Capture (Enter) ", " Cancel (Esc) "
}

// View renders the themed full-screen interface picker.
func (m *IfacePickerModel) View() tea.View {
	w := max(40, m.Width)

	rows := make([]string, 0, 5)
	rows = append(rows, m.renderHeader(w))
	rows = append(rows, m.renderFilterBar(w))

	listRect, detailRect := m.paneRects()
	listTitle := fmt.Sprintf("Capture Interfaces (%d/%d)", len(m.Filtered), len(m.All))
	if len(m.Filtered) > 0 && m.Selected >= 0 {
		listTitle = fmt.Sprintf("Capture Interfaces (%d/%d | #%d %s)", m.Selected+1, len(m.Filtered), m.Filtered[m.Selected].Index, m.Filtered[m.Selected].Name)
	}
	listBox := renderTitledBox(
		listTitle,
		m.renderTableBody(listRect.BodyWidth(), listRect.BodyHeight()),
		listRect.W,
		listRect.BodyHeight(),
		m.Theme.BorderFocus,
		m.Theme.TitleFocus,
	)
	rows = append(rows, listBox)

	if detailRect.H > 0 {
		detailBox := renderTitledBox(
			"Selected Interface Details",
			m.renderDetailsBody(detailRect.BodyWidth(), detailRect.BodyHeight()),
			detailRect.W,
			detailRect.BodyHeight(),
			m.Theme.Border,
			m.Theme.Title,
		)
		rows = append(rows, detailBox)
	}

	rows = append(rows, m.renderFooter(w))
	v := tea.NewView(lipgloss.JoinVertical(lipgloss.Left, rows...))
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion
	return v
}

func (m *IfacePickerModel) renderHeader(width int) string {
	left := "termshark | Live Capture Interface Picker"
	right := fmt.Sprintf("%d available", len(m.All))
	if m.Theme.Name != "" && m.Theme.Name != "default" {
		right = fmt.Sprintf("%s | %s", m.Theme.Name, right)
	}
	rw := runewidth.StringWidth(right)
	availLeft := max(8, width-rw-1)
	left = truncatePlain(left, availLeft)
	pad := max(1, width-runewidth.StringWidth(left)-rw)
	line := left + strings.Repeat(" ", pad) + right
	return m.Theme.Header.MaxWidth(width).Inline(true).Render(padRightPlain(line, width))
}

func (m *IfacePickerModel) renderFilterBar(width int) string {
	prefix := "Filter (/): "
	badge := " [all] "
	badgeStyle := m.Theme.FilterEmpty
	if m.Filtering {
		prefix = "Filter [edit]: "
	}
	if strings.TrimSpace(m.FilterQuery) != "" {
		badge = fmt.Sprintf(" [%d match] ", len(m.Filtered))
		if len(m.Filtered) == 0 {
			badgeStyle = m.Theme.FilterInvalid
		} else {
			badgeStyle = m.Theme.FilterValid
		}
	}

	avail := max(4, width-runewidth.StringWidth(prefix)-runewidth.StringWidth(badge))
	var textPart string
	if m.Filtering {
		runes := []rune(m.FilterQuery)
		cur := clampInt(m.FilterCur, 0, len(runes))
		before := string(runes[:cur])
		curCh := " "
		after := ""
		if cur < len(runes) {
			curCh = string(runes[cur : cur+1])
			after = string(runes[cur+1:])
		}
		used := runewidth.StringWidth(before) + runewidth.StringWidth(curCh) + runewidth.StringWidth(after)
		curStyle := lipgloss.NewStyle().Reverse(true).Bold(true)
		if used > avail {
			textPart = padRightPlain(truncatePlain(m.FilterQuery, avail), avail)
		} else {
			textPart = before + curStyle.Render(curCh) + after + strings.Repeat(" ", avail-used)
		}
	} else if m.FilterQuery == "" {
		textPart = m.Theme.TreeMarker.Render(padRightPlain("(press / to search interfaces by name, type, or description)", avail))
	} else {
		textPart = padRightPlain(truncatePlain(m.FilterQuery, avail), avail)
	}

	labelStyle := m.Theme.Title
	if m.Filtering {
		labelStyle = m.Theme.TitleFocus
	}
	line := labelStyle.Render(prefix) + textPart + badgeStyle.Render(badge)
	return lipgloss.NewStyle().MaxWidth(width).Inline(true).Render(line)
}

func (m *IfacePickerModel) renderTableBody(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	idxW := 4
	kindW := 12
	nameW := clampInt(width/4, 12, 26)
	descW := width - idxW - nameW - kindW - 4
	if descW < 8 {
		nameW = max(8, width-idxW-kindW-12)
		descW = max(4, width-idxW-nameW-kindW-4)
	}

	hdrText := fmt.Sprintf("%-*s %-*s %-*s %s",
		idxW, "#",
		nameW, truncatePlain("Interface", nameW),
		kindW, truncatePlain("Type", kindW),
		truncatePlain("Description", descW),
	)
	lines := make([]string, 0, height)
	lines = append(lines, m.Theme.ListHeader.MaxWidth(width).Inline(true).Render(padRightPlain(hdrText, width)))

	visRows := max(0, height-1)
	m.clampOffset(visRows)

	if len(m.Filtered) == 0 {
		if visRows > 0 {
			msg := "No capture interfaces match filter."
			lines = append(lines, m.Theme.TreeMarker.Render(padRightPlain(truncatePlain(msg, width), width)))
		}
		for len(lines) < height {
			lines = append(lines, "")
		}
		return strings.Join(lines[:height], "\n")
	}

	end := min(len(m.Filtered), m.Offset+visRows)
	for i := m.Offset; i < end; i++ {
		iface := m.Filtered[i]
		desc := iface.Description
		if desc == "" {
			desc = "-"
		}
		kind := classifyCaptureInterface(iface)
		rowText := fmt.Sprintf("%-*d %-*s %-*s %s",
			idxW, iface.Index,
			nameW, padRightPlain(truncatePlain(iface.Name, nameW), nameW),
			kindW, padRightPlain(truncatePlain(kind, kindW), kindW),
			truncatePlain(desc, descW),
		)
		rowText = padRightPlain(rowText, width)
		if i == m.Selected {
			lines = append(lines, m.Theme.ListRowFocus.MaxWidth(width).Inline(true).Render(rowText))
		} else {
			lines = append(lines, lipgloss.NewStyle().MaxWidth(width).Inline(true).Render(rowText))
		}
	}
	for len(lines) < height {
		lines = append(lines, "")
	}
	return strings.Join(lines[:height], "\n")
}

func (m *IfacePickerModel) renderDetailsBody(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	lines := make([]string, 0, height)
	if iface, ok := m.currentInterface(); ok {
		kind := classifyCaptureInterface(iface)
		desc := iface.Description
		if desc == "" {
			desc = "No extra description reported by TShark"
		}
		line1 := fmt.Sprintf("Device: %-16s  Index: #%-3d  Type: %s", iface.Name, iface.Index, kind)
		line2 := fmt.Sprintf("Notes:  %s", desc)
		lines = append(lines, truncatePlain(line1, width))
		if height >= 2 {
			lines = append(lines, m.Theme.TreeMarker.Render(truncatePlain(line2, width)))
		}
		if height >= 3 {
			lines = append(lines, "")
		}
	} else {
		lines = append(lines, m.Theme.TreeMarker.Render("Select an interface or clear the search filter (Esc)."))
		for len(lines) < height-1 {
			lines = append(lines, "")
		}
	}

	if len(lines) < height {
		startBtn, cancelBtn := m.actionButtonLabels()
		startStyled := m.Theme.DialogButtonSel.Render(startBtn)
		if _, ok := m.currentInterface(); !ok {
			startStyled = m.Theme.DialogButton.Render(startBtn)
		}
		cancelStyled := m.Theme.DialogButton.Render(cancelBtn)
		lines = append(lines, startStyled+"   "+cancelStyled)
	}
	for len(lines) < height {
		lines = append(lines, "")
	}
	return strings.Join(lines[:height], "\n")
}

func (m *IfacePickerModel) renderFooter(width int) string {
	help := "Up/Down/j/k: move | 1-9: quick jump | /: search | Enter / click: start capture | q/Esc: cancel"
	if m.Filtering {
		help = "Type to filter | Up/Down: move | Enter: capture selected | Ctrl+U: clear | Esc: done"
	}
	return m.Theme.Footer.MaxWidth(width).Inline(true).Render(padRightPlain(truncatePlain(help, width), width))
}

func classifyCaptureInterface(iface termshark.CaptureInterface) string {
	low := strings.ToLower(iface.Name + " " + iface.Description)
	switch {
	case iface.Name == "lo" || strings.HasPrefix(iface.Name, "lo0") || strings.Contains(low, "loopback"):
		return "Loopback"
	case strings.HasPrefix(iface.Name, "wlan") || strings.HasPrefix(iface.Name, "wlp") || strings.Contains(low, "wi-fi") || strings.Contains(low, "wireless"):
		return "Wi-Fi"
	case strings.HasPrefix(iface.Name, "eth") || strings.HasPrefix(iface.Name, "enp") || strings.HasPrefix(iface.Name, "eno") || strings.HasPrefix(iface.Name, "ens") || strings.Contains(low, "ethernet"):
		return "Ethernet"
	case strings.Contains(low, "bluetooth"):
		return "Bluetooth"
	case strings.HasPrefix(iface.Name, "usbmon") || strings.Contains(low, "usb") || strings.Contains(low, "dbus") || strings.Contains(low, "nflog") || strings.Contains(low, "nfqueue") || strings.Contains(low, "dump") || strings.Contains(low, "randpkt"):
		return "Extcap/Bus"
	case strings.HasPrefix(iface.Name, "docker") || strings.HasPrefix(iface.Name, "br-") || strings.HasPrefix(iface.Name, "veth") || strings.HasPrefix(iface.Name, "virbr") || strings.HasPrefix(iface.Name, "tun") || strings.HasPrefix(iface.Name, "tap") || strings.HasPrefix(iface.Name, "wg") || strings.HasPrefix(iface.Name, "utun") || strings.Contains(low, "virtual") || strings.Contains(low, "bridge") || strings.Contains(low, "tailscale"):
		return "Virtual"
	default:
		return "Network"
	}
}

// forwardSignalsToProgram terminates p if a non-ignored OS signal arrives and returns a stop func.
func forwardSignalsToProgram(p *tea.Program, signals <-chan os.Signal) func() {
	stopSig := make(chan struct{})
	if signals != nil {
		go func() {
			for {
				select {
				case <-stopSig:
					return
				case sig, ok := <-signals:
					if !ok {
						return
					}
					if !system.IsSigCont(sig) && !system.IsSigUSR1(sig) && !system.IsSigUSR2(sig) {
						p.Quit()
						return
					}
				}
			}
		}()
	}
	return func() { close(stopSig) }
}

// PickCaptureInterface launches the interactive Bubble Tea interface selector and
// returns the chosen interface, or ok=false if the user canceled or received a signal.
func PickCaptureInterface(tty string, interfaces []termshark.CaptureInterface, darkMode bool, signals <-chan os.Signal) (termshark.CaptureInterface, bool, error) {
	if len(interfaces) == 0 {
		return termshark.CaptureInterface{}, false, fmt.Errorf("no capture interfaces available")
	}

	progOpts, cleanupTTY, err := openTTYProgramOpts(tty)
	if err != nil {
		return termshark.CaptureInterface{}, false, err
	}
	defer cleanupTTY()

	m := NewIfacePickerModel(interfaces, darkMode)
	p := tea.NewProgram(m, progOpts...)
	stopSignals := forwardSignalsToProgram(p, signals)
	defer stopSignals()

	finalModel, err := p.Run()
	if err != nil {
		return termshark.CaptureInterface{}, false, err
	}
	res, ok := finalModel.(*IfacePickerModel)
	if !ok || res.canceled || !res.confirmed {
		return termshark.CaptureInterface{}, false, nil
	}
	return res.chosen, true, nil
}

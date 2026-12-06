// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

//======================================================================

// ModalKind selects an optional floating modal dialog over the workspace.
type ModalKind int

const (
	ModalNone ModalKind = iota
	ModalConfirm
	ModalCopyChoice
	ModalHelp
	ModalMarks
	ModalKeyMaps
	ModalColumns
	ModalWormhole
	ModalProfileCreate
	ModalTextViewer
)

// ConfirmDialog stores state for an interactive button confirmation prompt.
type ConfirmDialog struct {
	Title    string
	Message  string
	Buttons  []string
	Selected int
	OnSelect func(m *Model, btnIdx int) (quit bool, cmd tea.Cmd)
}

// CopyChoiceModal stores state for choosing among multiple clipboard formats.
type CopyChoiceModal struct {
	Choices  []CopyChoice
	Selected int
}

// HelpModal stores scrollable help pages (main/vim/cmdline/set/map/copymode).
type HelpModal struct {
	Topic  string
	Lines  []string
	Offset int
}

// MarksModal stores selectable rows for local and global marks.
type MarksModal struct {
	Lines     []string
	Targets   []markModalTarget
	Selected  int
	Offset    int
}

type markModalTarget struct {
	IsGlobal bool
	Rune     rune
	Frame    int
	Filename string
}

// TextViewerModal renders scrollable plain-text content (e.g., logs/config fallback).
type TextViewerModal struct {
	Title  string
	Lines  []string
	Offset int
}

// ProfileCreateModal stores inputs for `:profile create`.
type ProfileCreateModal struct {
	Name          string
	Cursor        int
	LinkWireshark string
	WSProfiles    []string
	WSIdx         int
	FocusField    int // 0: name, 1: ws profile selector, 2: Create button, 3: Cancel
	Error         string
}

func (m *Model) openHelpModal(topic string) {
	lines := buildHelpLines(topic)
	m.Help = HelpModal{
		Topic:  topic,
		Lines:  lines,
		Offset: 0,
	}
	m.Modal = ModalHelp
}

func buildHelpLines(topic string) []string {
	switch strings.ToLower(strings.TrimSpace(topic)) {
	case "cmdline":
		return []string{
			"Command-Line Mode (:)",
			"",
			"Hit Tab to see and cycle completions.",
			"",
			"  capinfo       - Capture file properties",
			"  clear-filter  - Clear the display filter and apply",
			"  clear-packets - Clear the current pcap",
			"  columns       - Choose the columns to display",
			"  config        - Show termshark's config file (Unix)",
			"  convs         - Open conversations view",
			"  filter        - Choose a recently-used display filter",
			"  help [topic]  - Help (ui, vim, cmdline, set, map, copy)",
			"  load / e / r  - Load a pcap file from disk",
			"  logs          - Show termshark's log file (Unix)",
			"  map [k seq]   - Map a keypress to a key sequence",
			"  marks         - Show local and global packet marks",
			"  no-theme      - Clear theme for current color mode",
			"  profile ...   - create, use, delete, link, unlink",
			"  q / quit / q! - Quit termshark",
			"  recents       - Load a recently-used pcap",
			"  set <k> <v>   - Set config property (see :help set)",
			"  streams       - Open stream reassembly view",
			"  theme <name>  - Load a theme",
			"  unmap <k>     - Remove a keypress mapping",
			"  wormhole      - Transfer current pcap via magic-wormhole",
			"  :<number>     - Jump to packet row number",
		}
	case "set":
		return []string{
			"Configuration (:set)",
			"",
			"  auto-scroll <on|off>             - Scroll during live captures",
			"  copy-command <preset|cmd...>     - auto | wl-copy | xclip | xsel | osc52 | cmd",
			"  copy-command-timeout <sec>       - Copy command timeout (alias: copy-timeout)",
			"  dark-mode <on|off>               - Enable/disable dark mode",
			"  disable-shark-fin <true|false>   - Disable shark-fin screensaver",
			"  disk-cache-size-mb <mb>          - Max pcap cache size in MB",
			"  packet-colors <on|off>           - Colorize packet list rows",
			"  pager <cmd> / nopager            - External pager for logs/config",
			"  suppress-tshark-errors <on|off>  - Suppress tshark errors in UI",
			"  term <TERM> / noterm             - Override TERM setting",
		}
	case "map":
		return []string{
			"Key Mappings (:map / :unmap)",
			"",
			"Examples:",
			"  :map <f1> ZZ",
			"  :map <C-s> :streams<enter>",
			"  :unmap <f1>",
			"",
			"Supported tokens:",
			"  <space>, <esc>, <enter>, <tab>, <f1>-<f12>,",
			"  <C-x>, <A-x>, <up>, <down>, <left>, <right>, <pgup>, <pgdn>, <home>, <end>",
		}
	case "vim":
		return []string{
			"Vim Navigation & Marks",
			"",
			"  h/j/k/l       - Move left/down/up/right",
			"  gg / G        - Go to top / bottom",
			"  :<number>     - Jump to row/packet N",
			"  Tab / C-w C-w - Switch panes (also 1/2/3)",
			"  | / \\         - Cycle 4 layouts / toggle pane zoom",
			"  +/- and </>   - Adjust horizontal/vertical splits",
			"  C-w =         - Reset split offsets",
			"  m<a-z> / '<a-z> - Set / jump to local mark",
			"  m<A-Z> / '<A-Z> - Set / jump to cross-file global mark",
			"  ''            - Jump back to prior packet",
			"  ZZ            - Quit without confirmation",
		}
	case "copy":
		return []string{
			"Copy Mode (y)",
			"",
			"  y             - Enter Copy Mode in active pane",
			"  j / k / click - (Packet List) Select range of 1..N packets",
			"  o / v         - (Packet List) Swap range anchor / cursor",
			"  a / Left      - (Packet List) Toggle select all loaded rows",
			"  Left / Right  - (Tree / Hex) Widen / narrow subtree or byte layer",
			"  Ctrl+C / Enter- Copy selected scope to clipboard",
			"  q / Esc       - Exit Copy Mode",
		}
	default:
		return []string{
			"Termshark (Bubble Tea v2)",
			"",
			"  /             - Focus display filter",
			"  :             - Open command minibuffer (:help cmdline)",
			"  Tab / 1 / 2 / 3 - Switch panes (List / Tree / Hex)",
			"  | / \\         - Cycle 4 layouts / zoom active pane",
			"  +/- and </>   - Resize pane splits (C-w = resets)",
			"  Ctrl+F, n/N   - Packet search (List / Tree / Hex)",
			"  y             - Copy Mode (select & copy formats)",
			"  I / V / F     - Capinfos / Conversations / Follow Stream",
			"  x / c / R / a - Pause|Resume / Clear / Restart / AutoScroll capture",
			"  m / '         - Set / jump to packet marks (:marks)",
			"  q / ZZ        - Quit (prompts to keep/delete unsaved live pcap)",
			"  ?             - This help (:help vim | cmdline | set | map | copy)",
		}
	}
}

func (m *Model) openMarksModal() {
	var lines []string
	var targets []markModalTarget

	lines = append(lines, "Local Marks:")
	if len(m.Marks.Local) == 0 {
		lines = append(lines, "  (none)")
	} else {
		for _, line := range m.Marks.FormatLines() {
			if strings.HasPrefix(line, "Local Marks") || strings.HasPrefix(line, "  Mark ") {
				continue
			}
			if line == "" {
				break
			}
			lines = append(lines, line)
		}
		// Match sorted local marks order for target resolution.
		for _, r := range sortedRunesLocal(m.Marks.Local) {
			targets = append(targets, markModalTarget{
				Rune:  r,
				Frame: m.Marks.Local[r].Pos,
			})
		}
	}

	lines = append(lines, "", "Global Cross-File Marks:")
	if len(m.Marks.Global) == 0 {
		lines = append(lines, "  (none)")
	} else {
		for _, r := range sortedRunesGlobal(m.Marks.Global) {
			v := m.Marks.Global[r]
			lines = append(lines, fmt.Sprintf("  %-4c %-8d %-20s %s", r, v.Pos, v.Base(), v.Summary))
			targets = append(targets, markModalTarget{
				IsGlobal: true,
				Rune:     r,
				Frame:    v.Pos,
				Filename: v.Filename,
			})
		}
	}

	m.MarksView = MarksModal{
		Lines:   lines,
		Targets: targets,
	}
	m.Modal = ModalMarks
}

func sortedRunesLocal[V any](mp map[rune]V) []rune {
	keys := make([]rune, 0, len(mp))
	for k := range mp {
		keys = append(keys, k)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}

func sortedRunesGlobal[V any](mp map[rune]V) []rune {
	return sortedRunesLocal(mp)
}

func (m *Model) renderModal(totalW, totalH int) string {
	maxW := totalW - 6
	if maxW < 28 {
		maxW = totalW - 2
	}
	if maxW > 86 {
		maxW = 86
	}
	maxH := totalH - 6
	if maxH < 6 {
		maxH = totalH - 2
	}

	var title string
	var body string

	switch m.Modal {
	case ModalConfirm:
		title = m.Confirm.Title
		if title == "" {
			title = "Confirm"
		}
		var btns []string
		for i, b := range m.Confirm.Buttons {
			lbl := " " + b + " "
			if i == m.Confirm.Selected {
				btns = append(btns, m.Theme.DialogButtonSel.Render(lbl))
			} else {
				btns = append(btns, m.Theme.DialogButton.Render(lbl))
			}
		}
		body = m.Confirm.Message + "\n\n" + strings.Join(btns, "  ")
		w := lipgloss.Width(m.Confirm.Message) + 6
		if w < 38 {
			w = 38
		}
		if w > maxW {
			w = maxW
		}
		return m.renderModalBox(title, body, w, 6)

	case ModalCopyChoice:
		title = "Select Copy Format (Enter to copy, Esc to cancel)"
		var rows []string
		for i, ch := range m.CopyModal.Choices {
			line := fmt.Sprintf("%s  [%s]", ch.Name, truncatePlain(previewClip(ch.Value), maxW-len(ch.Name)-8))
			line = truncatePlain(line, maxW-4)
			if i == m.CopyModal.Selected {
				rows = append(rows, m.Theme.ListRowFocus.Render(padRightPlain(line, maxW-4)))
			} else {
				rows = append(rows, line)
			}
		}
		body = strings.Join(rows, "\n")
		return m.renderModalBox(title, body, maxW, len(rows)+2)

	case ModalHelp:
		title = "Help (j/k scroll, 1-5 topics, Esc/q close)"
		bodyH := clampInt(maxH-2, 6, 22)
		body = renderScrollLines(m.Help.Lines, m.Help.Offset, maxW-4, bodyH)
		return m.renderModalBox(title, body, maxW, bodyH+2)

	case ModalMarks:
		title = "Packet Marks (j/k select, Enter jump, Esc close)"
		bodyH := clampInt(maxH-2, 6, 18)
		body = renderScrollLines(m.MarksView.Lines, m.MarksView.Offset, maxW-4, bodyH)
		return m.renderModalBox(title, body, maxW, bodyH+2)

	case ModalKeyMaps:
		title = "Key Mappings (:map / :unmap)"
		var lines []string
		if len(m.KeyMaps) == 0 {
			lines = append(lines, "No key mappings configured.")
		} else {
			lines = append(lines, fmt.Sprintf("%-16s %s", "From", "To"))
			for _, km := range m.KeyMaps {
				lines = append(lines, fmt.Sprintf("%-16s %s", km.FromStr, km.ToStr))
			}
		}
		bodyH := clampInt(len(lines)+1, 4, 16)
		body = renderScrollLines(lines, 0, maxW-4, bodyH)
		return m.renderModalBox(title, body, maxW, bodyH+2)

	case ModalColumns:
		title = "Edit Columns (Space: visible, j/k: row, a/d/e/w/r, Enter: save, Esc: cancel)"
		bodyH := clampInt(maxH-2, 8, 22)
		body = m.Columns.Render(maxW-4, bodyH, m.Theme)
		return m.renderModalBox(title, body, maxW, bodyH+2)

	case ModalWormhole:
		title = "Magic Wormhole Send"
		body = m.Wormhole.Render(maxW-4, 8, m.Theme)
		return m.renderModalBox(title, body, maxW, 10)

	case ModalProfileCreate:
		title = "Create Profile"
		body = m.renderProfileCreateBody(maxW - 4)
		return m.renderModalBox(title, body, maxW, 11)

	case ModalTextViewer:
		title = m.Viewer.Title
		bodyH := clampInt(maxH-2, 6, 24)
		body = renderScrollLines(m.Viewer.Lines, m.Viewer.Offset, maxW-4, bodyH)
		return m.renderModalBox(title, body, maxW, bodyH+2)
	}
	return ""
}

func (m *Model) renderModalBox(title, body string, totalW, totalH int) string {
	innerH := totalH - 2
	if innerH < 2 {
		innerH = 2
	}
	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(m.Theme.BorderFocus).
		Padding(0, 1).
		Width(totalW).
		Height(totalH).
		Render(body)

	lines := strings.Split(box, "\n")
	if len(lines) > 0 && totalW > 6 {
		rt := " " + truncatePlain(title, totalW-6) + " "
		fillLen := totalW - 3 - lipgloss.Width(rt)
		if fillLen >= 1 {
			bs := lipgloss.NewStyle().Foreground(m.Theme.BorderFocus)
			lines[0] = bs.Render("╭─") +
				m.Theme.TitleFocus.Render(rt) +
				bs.Render(strings.Repeat("─", fillLen)+"╮")
		}
	}
	return strings.Join(lines, "\n")
}

func renderScrollLines(lines []string, offset, width, height int) string {
	if offset < 0 {
		offset = 0
	}
	if len(lines) > height && offset > len(lines)-height {
		offset = len(lines) - height
	}
	end := offset + height
	if end > len(lines) {
		end = len(lines)
	}
	out := make([]string, 0, height)
	for i := offset; i < end; i++ {
		out = append(out, truncatePlain(lines[i], width))
	}
	for len(out) < height {
		out = append(out, "")
	}
	return strings.Join(out, "\n")
}

func (m *Model) renderProfileCreateBody(width int) string {
	ws := "(none)"
	if m.ProfileCreate.LinkWireshark != "" {
		ws = m.ProfileCreate.LinkWireshark
	}
	f0 := fmt.Sprintf("Profile name:       [%s]", m.ProfileCreate.Name)
	f1 := fmt.Sprintf("Link Wireshark:     < %s >", ws)
	if m.ProfileCreate.FocusField == 0 {
		f0 = m.Theme.ListRowFocus.Render(padRightPlain(f0, width))
	}
	if m.ProfileCreate.FocusField == 1 {
		f1 = m.Theme.ListRowFocus.Render(padRightPlain(f1, width))
	}
	bCreate := " Create "
	bCancel := " Cancel "
	if m.ProfileCreate.FocusField == 2 {
		bCreate = m.Theme.DialogButtonSel.Render(bCreate)
	} else {
		bCreate = m.Theme.DialogButton.Render(bCreate)
	}
	if m.ProfileCreate.FocusField == 3 {
		bCancel = m.Theme.DialogButtonSel.Render(bCancel)
	} else {
		bCancel = m.Theme.DialogButton.Render(bCancel)
	}
	errLine := ""
	if m.ProfileCreate.Error != "" {
		errLine = m.Theme.ErrorFooter.Render(truncatePlain(m.ProfileCreate.Error, width))
	}
	return strings.Join([]string{
		"Tab/Shift+Tab to move, Enter to confirm, Esc to cancel",
		"",
		f0,
		f1,
		"",
		bCreate + "   " + bCancel,
		errLine,
	}, "\n")
}

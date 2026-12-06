// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/0x0FACED/termshark/v2/pkg/system"
	"github.com/kballard/go-shellquote"
	"github.com/mattn/go-runewidth"
	"github.com/spf13/viper"
)

//======================================================================

const paletteMaxVisible = 10

// MinibufferBar handles `:` command-line input, history, and the Command Palette.
type MinibufferBar struct {
	Open        bool
	Text        string
	Cursor      int
	Completions []string
	CompDescs   []string
	CompIdx     int
	CompOffset  int
	History     []string
	HistIdx     int
}

func NewMinibufferBar() MinibufferBar {
	return MinibufferBar{
		CompIdx: -1,
		HistIdx: -1,
	}
}

func (b *MinibufferBar) OpenBar(initial string) {
	b.Open = true
	b.Text = initial
	b.Cursor = len([]rune(initial))
	b.Completions = nil
	b.CompDescs = nil
	b.CompIdx = -1
	b.CompOffset = 0
	b.HistIdx = -1
	b.refreshCompletions()
}

func (b *MinibufferBar) CloseBar() {
	b.Open = false
	b.Text = ""
	b.Cursor = 0
	b.Completions = nil
	b.CompDescs = nil
	b.CompIdx = -1
	b.CompOffset = 0
	b.HistIdx = -1
}

type minibufferCommandSpec struct {
	name      string
	desc      string
	needsArgs bool
}

var minibufferCommandSpecs = []minibufferCommandSpec{
	{name: "capinfo", desc: "Show capture file properties (capinfos)"},
	{name: "clear-filter", desc: "Clear active display filter"},
	{name: "clear-packets", desc: "Clear captured packets"},
	{name: "columns", desc: "Configure visible packet list columns"},
	{name: "config", desc: "Open termshark.toml configuration file"},
	{name: "convs", desc: "Inspect endpoint conversations"},
	{name: "e", desc: "Load pcap file (<path>)", needsArgs: true},
	{name: "filter", desc: "Apply display filter (<expr>)", needsArgs: true},
	{name: "help", desc: "Open help reference (<topic>)"},
	{name: "load", desc: "Load pcap file (<path>)", needsArgs: true},
	{name: "logs", desc: "View termshark session logs"},
	{name: "map", desc: "Bind key sequence (<keys> <cmd>)", needsArgs: true},
	{name: "marks", desc: "List packet marks"},
	{name: "no-theme", desc: "Reset color theme to default"},
	{name: "profile", desc: "Manage config profiles (use/create/delete/link)", needsArgs: true},
	{name: "q", desc: "Quit termshark (asks confirmation)"},
	{name: "q!", desc: "Quit immediately without confirmation"},
	{name: "quit", desc: "Quit termshark (asks confirmation)"},
	{name: "r", desc: "Load pcap file (<path>)", needsArgs: true},
	{name: "recents", desc: "Browse recent pcap files"},
	{name: "set", desc: "Set runtime option (<key> <value>)", needsArgs: true},
	{name: "streams", desc: "Follow TCP/UDP stream payload"},
	{name: "theme", desc: "Switch color theme (<name>)", needsArgs: true},
	{name: "unmap", desc: "Remove key mapping (<keys>)", needsArgs: true},
	{name: "wormhole", desc: "Share pcap via magic-wormhole"},
}

var setOptionDescs = map[string]string{
	"auto-scroll":            "Follow live capture packets (on/off)",
	"copy-command":           "Clipboard tool (auto, wl-copy, xclip, xsel, osc52, custom)",
	"copy-command-timeout":   "External copy command timeout (sec)",
	"copy-timeout":           "Copy confirmation badge timeout (sec)",
	"dark-mode":              "Toggle dark/light theme variant (on/off)",
	"disable-shark-fin":      "Disable animated shark fin icon (true/false)",
	"disk-cache-size-mb":     "Max PDML disk cache size in MB",
	"nopager":                "Clear custom pager command",
	"noterm":                 "Clear custom TERM override",
	"packet-colors":          "Colorize packet rows using Wireshark rules (on/off)",
	"pager":                  "Pager command for :logs and :config",
	"suppress-tshark-errors": "Hide transient tshark stderr popups (on/off)",
	"term":                   "Override TERM setting (requires restart)",
}

func findCommandSpec(name string) (minibufferCommandSpec, bool) {
	for _, spec := range minibufferCommandSpecs {
		if spec.name == name {
			return spec, true
		}
	}
	return minibufferCommandSpec{}, false
}

func (b *MinibufferBar) isCommandLevel() bool {
	hasTrailSpace := strings.HasSuffix(b.Text, " ")
	toks := splitMinibufferArgs(b.Text)
	return len(toks) == 0 || (len(toks) == 1 && !hasTrailSpace)
}

func (b *MinibufferBar) refreshCompletions() {
	b.Completions = nil
	b.CompDescs = nil
	b.CompIdx = -1
	b.CompOffset = 0

	txt := b.Text
	hasTrailSpace := strings.HasSuffix(txt, " ")
	toks := splitMinibufferArgs(txt)
	if len(toks) == 0 || (len(toks) == 1 && !hasTrailSpace) {
		pref := ""
		if len(toks) == 1 {
			pref = toks[0]
		}
		prefLow := strings.ToLower(pref)
		// Prefix matches first, then substring matches so filtering stays intuitive.
		for _, spec := range minibufferCommandSpecs {
			if prefLow == "" || strings.HasPrefix(strings.ToLower(spec.name), prefLow) {
				b.Completions = append(b.Completions, spec.name)
				b.CompDescs = append(b.CompDescs, spec.desc)
			}
		}
		if prefLow != "" {
			for _, spec := range minibufferCommandSpecs {
				low := strings.ToLower(spec.name)
				if !strings.HasPrefix(low, prefLow) && strings.Contains(low, prefLow) {
					b.Completions = append(b.Completions, spec.name)
					b.CompDescs = append(b.CompDescs, spec.desc)
				}
			}
		}
		return
	}

	cmd := toks[0]
	argIdx := len(toks) - 1
	pref := toks[len(toks)-1]
	if hasTrailSpace {
		argIdx = len(toks)
		pref = ""
	}

	type argCand struct {
		name string
		desc string
	}
	var candidates []argCand
	switch cmd {
	case "set":
		if argIdx == 1 {
			keys := []string{
				"auto-scroll",
				"copy-command",
				"copy-command-timeout",
				"copy-timeout",
				"dark-mode",
				"disable-shark-fin",
				"disk-cache-size-mb",
				"nopager",
				"noterm",
				"packet-colors",
				"pager",
				"suppress-tshark-errors",
				"term",
			}
			for _, k := range keys {
				candidates = append(candidates, argCand{name: k, desc: setOptionDescs[k]})
			}
		} else if argIdx == 2 {
			switch toks[1] {
			case "auto-scroll", "dark-mode", "packet-colors", "suppress-tshark-errors":
				candidates = []argCand{{name: "on", desc: "Enable option"}, {name: "off", desc: "Disable option"}}
			case "disable-shark-fin":
				candidates = []argCand{{name: "true", desc: "Disable fin"}, {name: "false", desc: "Enable fin"}}
			case "copy-command":
				candidates = []argCand{
					{name: "auto", desc: "Auto-detect Wayland (wl-copy) / X11 (xclip/xsel)"},
					{name: "wl-copy", desc: "Wayland clipboard (wl-copy)"},
					{name: "xclip", desc: "X11 clipboard (xclip -selection clipboard)"},
					{name: "xsel", desc: "X11 clipboard (xsel -i -b)"},
					{name: "osc52", desc: "Built-in terminal OSC 52 (works over SSH/tmux)"},
					{name: "pbcopy", desc: "macOS clipboard"},
					{name: "clip", desc: "Windows clipboard"},
				}
			}
		}
	case "r", "e", "load":
		if argIdx == 1 {
			matches, _ := filepath.Glob(pref + "*")
			for _, c := range matches {
				if c != "" {
					desc := "file"
					if info, err := os.Stat(c); err == nil && info.IsDir() {
						desc = "dir"
					}
					b.Completions = append(b.Completions, c)
					b.CompDescs = append(b.CompDescs, desc)
				}
			}
			return
		}
	case "recents":
		if argIdx == 1 {
			for _, f := range profiles.ConfStringSlice("main.recent-files", []string{}) {
				candidates = append(candidates, argCand{name: f, desc: "recent pcap"})
			}
		}
	case "filter":
		if argIdx == 1 {
			for _, f := range profiles.ConfStringSlice("main.recent-filters", []string{}) {
				candidates = append(candidates, argCand{name: f, desc: "recent filter"})
			}
		}
	case "theme":
		if argIdx == 1 {
			for _, t := range AvailableThemes([]string{"truecolor", "256", "16"}) {
				candidates = append(candidates, argCand{name: t, desc: "theme"})
			}
		}
	case "profile":
		if argIdx == 1 {
			candidates = []argCand{
				{name: "create", desc: "Create a new profile (<name>)"},
				{name: "delete", desc: "Delete a profile (<name>)"},
				{name: "link", desc: "Link profile to Wireshark profile"},
				{name: "unlink", desc: "Unlink Wireshark profile"},
				{name: "use", desc: "Switch active profile (<name>)"},
			}
		} else if argIdx == 2 {
			switch toks[1] {
			case "use":
				for _, p := range profiles.AllNames() {
					candidates = append(candidates, argCand{name: p, desc: "profile"})
				}
			case "delete":
				for _, p := range profiles.AllNonDefaultNames() {
					candidates = append(candidates, argCand{name: p, desc: "profile"})
				}
			case "link":
				for _, p := range termshark.WiresharkProfileNames() {
					candidates = append(candidates, argCand{name: p, desc: "Wireshark profile"})
				}
			}
		}
	case "help":
		if argIdx == 1 {
			candidates = []argCand{
				{name: "cmdline", desc: "Ex-style : commands"},
				{name: "copy", desc: "Copy mode & clipboard ranges"},
				{name: "map", desc: "Custom keybindings"},
				{name: "set", desc: "Runtime settings (:set)"},
				{name: "ui", desc: "General UI & keybindings"},
				{name: "vim", desc: "Vim motions & navigation"},
			}
		}
	}

	prefLow := strings.ToLower(pref)
	for _, cand := range candidates {
		if prefLow == "" || strings.Contains(strings.ToLower(cand.name), prefLow) {
			b.Completions = append(b.Completions, cand.name)
			b.CompDescs = append(b.CompDescs, cand.desc)
		}
	}
}

func (b *MinibufferBar) clampCompOffset(visCount int) {
	if visCount <= 0 || len(b.Completions) <= visCount {
		b.CompOffset = 0
		return
	}
	if b.CompIdx < 0 {
		b.CompOffset = clampInt(b.CompOffset, 0, len(b.Completions)-visCount)
		return
	}
	if b.CompIdx < b.CompOffset {
		b.CompOffset = b.CompIdx
	} else if b.CompIdx >= b.CompOffset+visCount {
		b.CompOffset = b.CompIdx - visCount + 1
	}
	b.CompOffset = clampInt(b.CompOffset, 0, len(b.Completions)-visCount)
}

func (b *MinibufferBar) moveSelection(delta, totalH int) {
	n := len(b.Completions)
	if n == 0 {
		return
	}
	if b.CompIdx < 0 {
		if delta >= 0 {
			b.CompIdx = 0
		} else {
			b.CompIdx = n - 1
		}
	} else {
		b.CompIdx = (b.CompIdx + delta + n) % n
	}
	vis := clampInt(totalH-5, 4, paletteMaxVisible)
	b.clampCompOffset(vis)
}

func (b *MinibufferBar) applyCompletionIdx(idx int) {
	if idx < 0 || idx >= len(b.Completions) {
		return
	}
	b.CompIdx = idx
	chosen := b.Completions[idx]
	if strings.ContainsAny(chosen, " \t") {
		chosen = shellquote.Join(chosen)
	}

	hasTrailSpace := strings.HasSuffix(b.Text, " ")
	if hasTrailSpace || strings.TrimSpace(b.Text) == "" {
		b.Text += chosen
	} else {
		lastSpace := strings.LastIndexAny(b.Text, " \t")
		if lastSpace < 0 {
			b.Text = chosen
		} else {
			b.Text = b.Text[:lastSpace+1] + chosen
		}
	}
	b.Cursor = len([]rune(b.Text))
}

func (b *MinibufferBar) applyCompletion() {
	if len(b.Completions) == 0 {
		return
	}
	next := (b.CompIdx + 1) % len(b.Completions)
	b.applyCompletionIdx(next)
}

func (b *MinibufferBar) applyPrevCompletion() {
	if len(b.Completions) == 0 {
		return
	}
	n := len(b.Completions)
	prev := (b.CompIdx - 1 + n) % n
	if b.CompIdx < 0 {
		prev = n - 1
	}
	b.applyCompletionIdx(prev)
}

func (b *MinibufferBar) Render(width int, pal ThemePalette) string {
	if width <= 0 {
		return ""
	}
	runes := []rune(b.Text)
	cur := clampInt(b.Cursor, 0, len(runes))

	before := ":" + string(runes[:cur])
	curCh := " "
	after := ""
	if cur < len(runes) {
		curCh = string(runes[cur : cur+1])
		after = string(runes[cur+1:])
	}

	rightHint := "Tab: fill | Ctrl+N/P: select | Enter: run"
	hintW := runewidth.StringWidth(rightHint) + 1
	promptW := runewidth.StringWidth(before) + runewidth.StringWidth(curCh) + runewidth.StringWidth(after)

	var leftRendered string
	if promptW >= width {
		clipped := truncatePlain(":"+b.Text, width)
		leftRendered = pal.Cmdline.Render(padRightPlain(clipped, width))
		return lipgloss.NewStyle().MaxWidth(width).Inline(true).Render(leftRendered)
	}

	curStyle := lipgloss.NewStyle().
		Foreground(pal.Cmdline.GetBackground()).
		Background(pal.Cmdline.GetForeground()).
		Bold(true)
	leftRendered = pal.Cmdline.Render(before) + curStyle.Render(curCh) + pal.Cmdline.Render(after)

	rem := width - promptW
	if rem >= hintW+4 && b.Text == "" {
		pad := rem - hintW
		leftRendered += pal.Cmdline.Render(strings.Repeat(" ", pad) + rightHint + " ")
	} else {
		leftRendered += pal.Cmdline.Render(strings.Repeat(" ", rem))
	}
	return lipgloss.NewStyle().MaxWidth(width).Inline(true).Render(leftRendered)
}

// PaletteRect computes the floating Command Palette rectangle anchored right above the `:` bar.
func (b *MinibufferBar) PaletteRect(totalW, totalH int) PaneRect {
	if !b.Open || len(b.Completions) == 0 || totalW < 24 || totalH < 7 {
		return PaneRect{}
	}
	maxVis := clampInt(totalH-5, 4, paletteMaxVisible)
	visCount := min(len(b.Completions), maxVis)

	maxNameW := 10
	maxRowW := 36
	for i, c := range b.Completions {
		nw := runewidth.StringWidth(c)
		if nw > maxNameW {
			maxNameW = min(nw, 24)
		}
		rw := nw + 2
		if i < len(b.CompDescs) && b.CompDescs[i] != "" {
			rw += runewidth.StringWidth(b.CompDescs[i]) + 2
		}
		if rw > maxRowW {
			maxRowW = rw
		}
	}
	boxW := clampInt(max(maxRowW, maxNameW+32)+4, 46, min(80, totalW-2))
	boxH := visCount + 2
	startY := max(1, totalH-2-boxH)
	return PaneRect{X: 0, Y: startY, W: boxW, H: boxH}
}

// RenderPalette renders the floating Command Palette popup above the minibuffer.
func (b *MinibufferBar) RenderPalette(totalW, totalH int, pal ThemePalette) string {
	rect := b.PaletteRect(totalW, totalH)
	if rect.W == 0 || rect.H == 0 {
		return ""
	}
	visCount := rect.BodyHeight()
	b.clampCompOffset(visCount)

	pos := 1
	if b.CompIdx >= 0 {
		pos = b.CompIdx + 1
	}
	label := "Command Palette"
	if !b.isCommandLevel() {
		label = "Arguments"
	}
	title := fmt.Sprintf(" %s (%d/%d) ", label, pos, len(b.Completions))
	footer := ""
	if b.isCommandLevel() {
		footer = " :<N> jump | Tab: fill | Ctrl+N/P: move "
	} else if len(b.Completions) > visCount {
		footer = " Tab: fill | Ctrl+N/P: move "
	}

	leftColW := 14
	for _, c := range b.Completions {
		if w := runewidth.StringWidth(c) + 1; w > leftColW {
			leftColW = w
		}
	}
	leftColW = min(leftColW, max(10, rect.BodyWidth()/2))
	return renderPopupListBox(rect, title, footer, b.Completions, b.CompDescs, b.CompIdx, b.CompOffset, leftColW, pal)
}

func (b *MinibufferBar) RenderCompletions(width int, pal ThemePalette) string {
	if len(b.Completions) == 0 || width <= 0 {
		return ""
	}
	return b.RenderPalette(width, 20, pal)
}

func splitMinibufferArgs(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	toks, err := shellquote.Split(s)
	if err != nil {
		return strings.Fields(s)
	}
	return toks
}

//======================================================================

func (m *Model) handleMinibufferKey(msg tea.KeyPressMsg) (quit bool, cmd tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.Minibuffer.CloseBar()
		m.ActivePane = PaneList
		return false, nil
	case "tab":
		m.Minibuffer.applyCompletion()
		m.Minibuffer.clampCompOffset(clampInt(m.Height-5, 4, paletteMaxVisible))
		return false, nil
	case "shift+tab":
		m.Minibuffer.applyPrevCompletion()
		m.Minibuffer.clampCompOffset(clampInt(m.Height-5, 4, paletteMaxVisible))
		return false, nil
	case "ctrl+n":
		m.Minibuffer.HistIdx = -1
		m.Minibuffer.moveSelection(1, m.Height)
		return false, nil
	case "ctrl+p":
		m.Minibuffer.HistIdx = -1
		m.Minibuffer.moveSelection(-1, m.Height)
		return false, nil
	case "up":
		if m.Minibuffer.HistIdx == -1 && m.Minibuffer.CompIdx >= 0 {
			m.Minibuffer.moveSelection(-1, m.Height)
			return false, nil
		}
		if len(m.Minibuffer.History) > 0 {
			if m.Minibuffer.HistIdx == -1 {
				m.Minibuffer.HistIdx = len(m.Minibuffer.History) - 1
			} else if m.Minibuffer.HistIdx > 0 {
				m.Minibuffer.HistIdx--
			}
			m.Minibuffer.Text = m.Minibuffer.History[m.Minibuffer.HistIdx]
			m.Minibuffer.Cursor = len([]rune(m.Minibuffer.Text))
			m.Minibuffer.refreshCompletions()
		} else {
			m.Minibuffer.moveSelection(-1, m.Height)
		}
		return false, nil
	case "down":
		if m.Minibuffer.HistIdx != -1 {
			if m.Minibuffer.HistIdx < len(m.Minibuffer.History)-1 {
				m.Minibuffer.HistIdx++
				m.Minibuffer.Text = m.Minibuffer.History[m.Minibuffer.HistIdx]
			} else {
				m.Minibuffer.HistIdx = -1
				m.Minibuffer.Text = ""
			}
			m.Minibuffer.Cursor = len([]rune(m.Minibuffer.Text))
			m.Minibuffer.refreshCompletions()
		} else {
			m.Minibuffer.moveSelection(1, m.Height)
		}
		return false, nil
	case "backspace":
		m.Minibuffer.HistIdx = -1
		if m.Minibuffer.Cursor > 0 {
			runes := []rune(m.Minibuffer.Text)
			if m.Minibuffer.Cursor > len(runes) {
				m.Minibuffer.Cursor = len(runes)
			}
			m.Minibuffer.Text = string(append(runes[:m.Minibuffer.Cursor-1], runes[m.Minibuffer.Cursor:]...))
			m.Minibuffer.Cursor--
			m.Minibuffer.refreshCompletions()
		} else if m.Minibuffer.Text == "" {
			m.Minibuffer.CloseBar()
			m.ActivePane = PaneList
		}
		return false, nil
	case "left":
		if m.Minibuffer.Cursor > 0 {
			m.Minibuffer.Cursor--
		}
		return false, nil
	case "right":
		if m.Minibuffer.Cursor < len([]rune(m.Minibuffer.Text)) {
			m.Minibuffer.Cursor++
		}
		return false, nil
	case "enter":
		return m.acceptOrExecuteMinibuffer()
	default:
		if msg.Text != "" {
			m.Minibuffer.HistIdx = -1
			runes := []rune(m.Minibuffer.Text)
			if m.Minibuffer.Cursor > len(runes) {
				m.Minibuffer.Cursor = len(runes)
			}
			ins := []rune(msg.Text)
			next := make([]rune, 0, len(runes)+len(ins))
			next = append(next, runes[:m.Minibuffer.Cursor]...)
			next = append(next, ins...)
			next = append(next, runes[m.Minibuffer.Cursor:]...)
			m.Minibuffer.Text = string(next)
			m.Minibuffer.Cursor += len(ins)
			m.Minibuffer.refreshCompletions()
		}
	}
	return false, nil
}

func (m *Model) acceptOrExecuteMinibuffer() (quit bool, cmd tea.Cmd) {
	if idx := m.Minibuffer.CompIdx; idx >= 0 && idx < len(m.Minibuffer.Completions) {
		atCmdLevel := m.Minibuffer.isCommandLevel()
		chosen := m.Minibuffer.Completions[idx]
		m.Minibuffer.applyCompletionIdx(idx)
		if atCmdLevel {
			if spec, ok := findCommandSpec(chosen); ok && spec.needsArgs {
				m.Minibuffer.Text += " "
				m.Minibuffer.Cursor = len([]rune(m.Minibuffer.Text))
				m.Minibuffer.refreshCompletions()
				return false, nil
			}
		}
	}

	cmdline := strings.TrimSpace(m.Minibuffer.Text)
	if cmdline != "" {
		m.Minibuffer.History = append(m.Minibuffer.History, cmdline)
	}
	m.Minibuffer.CloseBar()
	m.ActivePane = PaneList
	if cmdline == "" {
		return false, nil
	}
	return m.executeMinibufferCommand(cmdline)
}

func (m *Model) executeMinibufferCommand(cmdline string) (quit bool, cmd tea.Cmd) {
	// Numeric goto: `:<number>` jumps directly to packet/row N (1-based).
	if n, err := strconv.Atoi(strings.TrimSpace(cmdline)); err == nil && n > 0 {
		m.jumpToRowOrFrame(n)
		return false, nil
	}

	args := splitMinibufferArgs(cmdline)
	if len(args) == 0 {
		return false, nil
	}

	switch args[0] {
	case "q", "quit":
		return m.requestQuit()

	case "q!":
		m.Close()
		return true, tea.Quit

	case "r", "e", "load":
		if len(args) != 2 {
			m.ErrorText = "Invalid read command: usage :load <file>"
			return false, nil
		}
		return false, m.loadPcapFileCmd(args[1], true)

	case "recents":
		if len(args) != 2 {
			m.ErrorText = "Invalid recents command: usage :recents <file>"
			return false, nil
		}
		return false, m.loadPcapFileCmd(args[1], true)

	case "filter":
		if len(args) != 2 {
			m.ErrorText = "Invalid filter command: usage :filter <expr>"
			return false, nil
		}
		m.Filter.SetInitialText(args[1])
		m.ActivePane = PaneFilter
		return false, nil

	case "clear-filter":
		m.Filter.SetInitialText("")
		return false, m.applyFilterCmd("")

	case "clear-packets":
		m.Confirm = ConfirmDialog{
			Title:   "Clear Packets",
			Message: "Do you want to clear current capture?",
			Buttons: []string{"Ok", "Cancel"},
			OnSelect: func(m *Model, idx int) (bool, tea.Cmd) {
				m.Modal = ModalNone
				if idx == 0 {
					return false, m.clearCaptureCmd()
				}
				return false, nil
			},
		}
		m.Modal = ModalConfirm
		return false, nil

	case "set":
		m.execSetCommand(args)
		return false, nil

	case "theme":
		if len(args) != 2 {
			m.ErrorText = "Invalid theme command: usage :theme <name>"
			return false, nil
		}
		m.applyTheme(args[1], true)
		return false, nil

	case "no-theme":
		m.clearTheme(true)
		return false, nil

	case "profile":
		return false, m.execProfileCommand(args)

	case "columns":
		m.Columns = NewColumnsModal()
		m.Modal = ModalColumns
		return false, nil

	case "marks":
		m.openMarksModal()
		return false, nil

	case "wormhole":
		pcapf := m.activePcapFile()
		if pcapf == "" {
			m.ErrorText = "No pcap file loaded to send."
			return false, nil
		}
		m.Wormhole = NewWormholeModal(pcapf)
		m.Modal = ModalWormhole
		if err := m.Wormhole.Start(m.ctx, m.runner); err != nil {
			m.Wormhole.State = wormholeFailed
			m.Wormhole.ErrorText = err.Error()
		}
		return false, nil

	case "convs":
		m.openConvsOverlay()
		return false, nil

	case "streams":
		return false, m.openStreamOverlayCmd()

	case "capinfo":
		m.openCapinfoOverlay()
		return false, nil

	case "map":
		if len(args) == 1 {
			m.Modal = ModalKeyMaps
			return false, nil
		}
		if len(args) != 3 {
			m.ErrorText = "Invalid map command: usage :map <from> <to>"
			return false, nil
		}
		entries, err := AddBtuiKeyMapping(args[1], args[2])
		if err != nil {
			m.ErrorText = err.Error()
			return false, nil
		}
		m.KeyMaps = entries
		m.StatusText = fmt.Sprintf("Mapped %s -> %s", args[1], args[2])
		return false, nil

	case "unmap":
		if len(args) != 2 {
			m.ErrorText = "Invalid unmap command: usage :unmap <from>"
			return false, nil
		}
		entries, err := RemoveBtuiKeyMapping(args[1])
		if err != nil {
			m.ErrorText = err.Error()
			return false, nil
		}
		m.KeyMaps = entries
		m.StatusText = fmt.Sprintf("Unmapped %s", args[1])
		return false, nil

	case "logs":
		if runtime.GOOS == "windows" {
			m.ErrorText = "Logs viewer is not supported on Windows."
			return false, nil
		}
		return false, m.openFileWithPagerCmd("Logs", termshark.CacheFile("termshark.log"), false)

	case "config":
		if runtime.GOOS == "windows" {
			m.ErrorText = "Config viewer is not supported on Windows."
			return false, nil
		}
		tmp, err := os.CreateTemp("", "termshark-*.toml")
		if err != nil {
			m.ErrorText = fmt.Sprintf("Could not create temp config file: %v", err)
			return false, nil
		}
		tmp.Close()
		if err := profiles.WriteConfigAs(tmp.Name()); err != nil {
			_ = os.Remove(tmp.Name())
			m.ErrorText = fmt.Sprintf("Could not write config: %v", err)
			return false, nil
		}
		return false, m.openFileWithPagerCmd("Config", tmp.Name(), true)

	case "help":
		topic := "ui"
		if len(args) >= 2 {
			topic = args[1]
		}
		m.openHelpModal(topic)
		return false, nil

	default:
		m.ErrorText = fmt.Sprintf("Unknown command: %s", args[0])
		return false, nil
	}
}

func (m *Model) execSetCommand(args []string) {
	save := func(key string, val interface{}) bool {
		if err := profiles.SetConfErr(key, val); err != nil {
			m.ErrorText = fmt.Sprintf("Could not save %s: %v", key, err)
			return false
		}
		return true
	}
	del := func(key string) bool {
		if err := profiles.DeleteConfErr(key); err != nil {
			m.ErrorText = fmt.Sprintf("Could not clear %s: %v", key, err)
			return false
		}
		return true
	}

	if len(args) >= 3 && args[1] == "copy-command" {
		if len(args) == 3 {
			if preset, ok := system.CopyCommandPreset(args[2]); ok {
				if preset == nil {
					if del("main.copy-command") {
						resolved := system.ResolveCopyCommand(nil)
						m.StatusText = fmt.Sprintf("Copy command set to auto (%s)", strings.Join(resolved, " "))
					}
					return
				}
				if save("main.copy-command", preset) {
					m.StatusText = fmt.Sprintf("Copy command is now %s", strings.Join(preset, " "))
				}
				return
			}
		}
		custom := append([]string(nil), args[2:]...)
		if save("main.copy-command", custom) {
			m.StatusText = fmt.Sprintf("Copy command is now %s", strings.Join(custom, " "))
		}
		return
	}

	switch len(args) {
	case 3:
		switch args[1] {
		case "auto-scroll":
			if b, err := parseOnOffBool(args[2]); err == nil {
				m.Table.AutoScroll = b
				if save("main.auto-scroll", b) {
					m.StatusText = fmt.Sprintf("Packet auto-scroll is now %s", onOffStr(b))
				}
			} else {
				m.ErrorText = fmt.Sprintf("Invalid value %q for auto-scroll (expected on/off)", args[2])
			}
		case "copy-timeout", "copy-command-timeout":
			if n, err := strconv.ParseUint(args[2], 10, 32); err == nil {
				if save("main.copy-command-timeout", int(n)) {
					m.StatusText = fmt.Sprintf("Copy timeout is now %ds", n)
				}
			} else {
				m.ErrorText = fmt.Sprintf("Invalid integer %q for copy-command-timeout", args[2])
			}
		case "disk-cache-size-mb":
			if n, err := strconv.ParseUint(args[2], 10, 32); err == nil {
				if save("main.disk-cache-size-mb", int(n)) {
					m.StatusText = fmt.Sprintf("Disk cache limit is now %d MB", n)
				}
			} else {
				m.ErrorText = fmt.Sprintf("Invalid integer %q for disk-cache-size-mb", args[2])
			}
		case "dark-mode":
			if b, err := parseOnOffBool(args[2]); err == nil {
				if save("main.dark-mode", b) {
					m.opts.DarkMode = b
					m.reloadActiveTheme()
					m.StatusText = fmt.Sprintf("Dark mode is now %s", onOffStr(b))
				}
			} else {
				m.ErrorText = fmt.Sprintf("Invalid value %q for dark-mode (expected on/off)", args[2])
			}
		case "disable-shark-fin":
			if b, err := strconv.ParseBool(args[2]); err == nil {
				if save("main.disable-shark-fin", b) {
					m.StatusText = fmt.Sprintf("Shark-saver is now %s", onOffStr(!b))
				}
			} else {
				m.ErrorText = fmt.Sprintf("Invalid boolean %q for disable-shark-fin", args[2])
			}
		case "packet-colors":
			if b, err := parseOnOffBool(args[2]); err == nil {
				m.opts.UseColors = b
				if save("main.packet-colors", b) {
					m.StatusText = fmt.Sprintf("Packet colors are now %s", onOffStr(b))
				}
			} else {
				m.ErrorText = fmt.Sprintf("Invalid value %q for packet-colors (expected on/off)", args[2])
			}
		case "suppress-tshark-errors":
			if b, err := parseOnOffBool(args[2]); err == nil {
				if save("main.suppress-tshark-errors", b) {
					if b {
						m.StatusText = "tshark errors will be suppressed"
					} else {
						m.StatusText = "tshark errors will be displayed"
					}
				}
			} else {
				m.ErrorText = fmt.Sprintf("Invalid value %q for suppress-tshark-errors", args[2])
			}
		case "term":
			if err := termshark.ValidateTerm(args[2]); err == nil {
				if save("main.term", args[2]) {
					m.StatusText = fmt.Sprintf("Terminal type is now %s (requires restart)", args[2])
				}
			} else {
				m.ErrorText = err.Error()
			}
		case "pager":
			if save("main.pager", args[2]) {
				m.StatusText = fmt.Sprintf("Pager is now %s", args[2])
			}
		default:
			m.ErrorText = fmt.Sprintf("Invalid set option: %s", args[1])
		}
	case 2:
		switch args[1] {
		case "copy-command":
			configured := profiles.ConfStringSlice("main.copy-command", nil)
			resolved := system.ResolveCopyCommand(configured)
			if len(configured) == 0 {
				m.StatusText = fmt.Sprintf("Copy command: auto (%s)", strings.Join(resolved, " "))
			} else {
				m.StatusText = fmt.Sprintf("Copy command: %s", strings.Join(resolved, " "))
			}
		case "noterm":
			if del("main.term") {
				m.StatusText = "Terminal type is now unset (requires restart)"
			}
		case "nopager":
			if del("main.pager") {
				m.StatusText = "Pager is now unset"
			}
		default:
			m.ErrorText = fmt.Sprintf("Invalid set command: %s", strings.Join(args, " "))
		}
	default:
		m.ErrorText = "Invalid set command: usage :set <option> [value]"
	}
}

func (m *Model) execProfileCommand(args []string) tea.Cmd {
	switch len(args) {
	case 3:
		switch args[1] {
		case "use":
			if !termshark.StringInSlice(args[2], profiles.AllNames()) {
				m.ErrorText = fmt.Sprintf("%s is not a valid termshark profile", args[2])
				return nil
			}
			prev := profiles.Current()
			if err := profiles.Use(args[2]); err != nil {
				m.ErrorText = err.Error()
				return nil
			}
			m.StatusText = fmt.Sprintf("Now using profile %s", args[2])
			return m.applyProfileChangeCmd(prev, profiles.Current())

		case "link":
			if !termshark.StringInSlice(args[2], termshark.WiresharkProfileNames()) {
				m.ErrorText = fmt.Sprintf("%s is not a valid Wireshark profile", args[2])
				return nil
			}
			curLink := profiles.ConfString("main.wireshark-profile", "")
			if err := profiles.SetConfErr("main.wireshark-profile", args[2]); err != nil {
				m.ErrorText = fmt.Sprintf("Could not save profile link: %v", err)
				return nil
			}
			m.StatusText = fmt.Sprintf("Linked Wireshark profile %s", args[2])
			if curLink != args[2] {
				return m.reloadCurrentCaptureCmd()
			}

		case "delete":
			if !termshark.StringInSlice(args[2], profiles.AllNonDefaultNames()) {
				m.ErrorText = fmt.Sprintf("%s is not a valid deletable profile", args[2])
				return nil
			}
			profName := args[2]
			m.Confirm = ConfirmDialog{
				Title:   "Delete Profile",
				Message: fmt.Sprintf("Really delete profile %s?", profName),
				Buttons: []string{"Ok", "Cancel"},
				OnSelect: func(m *Model, idx int) (bool, tea.Cmd) {
					m.Modal = ModalNone
					if idx != 0 {
						return false, nil
					}
					var cmd tea.Cmd
					prev := profiles.Current()
					if profiles.CurrentName() == profName {
						if err := profiles.Use("default"); err != nil {
							m.ErrorText = err.Error()
							return false, nil
						}
						cmd = m.applyProfileChangeCmd(prev, profiles.Current())
					}
					if err := profiles.Delete(profName); err != nil {
						m.ErrorText = err.Error()
						return false, cmd
					}
					m.StatusText = fmt.Sprintf("Profile %s deleted", profName)
					return false, cmd
				},
			}
			m.Modal = ModalConfirm
		default:
			m.ErrorText = "Invalid profile subcommand"
		}

	case 2:
		switch args[1] {
		case "create":
			m.ProfileCreate = ProfileCreateModal{
				WSProfiles: append([]string{""}, termshark.WiresharkProfileNames()...),
			}
			m.Modal = ModalProfileCreate
		case "unlink":
			curLink := profiles.ConfString("main.wireshark-profile", "")
			if err := profiles.SetConfErr("main.wireshark-profile", ""); err != nil {
				m.ErrorText = fmt.Sprintf("Could not unlink profile: %v", err)
				return nil
			}
			m.StatusText = "Unlinked Wireshark profile"
			if curLink != "" {
				return m.reloadCurrentCaptureCmd()
			}
		default:
			m.ErrorText = "Invalid profile command"
		}
	default:
		m.ErrorText = "Invalid profile command"
	}
	return nil
}

func (m *Model) applyProfileChangeCmd(prev, next *viper.Viper) tea.Cmd {
	m.opts.DarkMode = profiles.ConfBool("main.dark-mode", m.opts.DarkMode)
	m.opts.UseColors = profiles.ConfBool("main.packet-colors", m.opts.UseColors)
	m.Table.AutoScroll = profiles.ConfBool("main.auto-scroll", m.Table.AutoScroll)
	m.Layout = ParseLayoutMode(profiles.ConfString("main.layout", m.Layout.ConfigName()))
	m.KeyMaps = LoadBtuiKeyMappings()
	m.reloadActiveTheme()

	_ = prev
	_ = next
	if m.Loader != nil && m.Loader.ParentLoader != nil && !m.Loader.Empty() {
		return m.reloadCurrentCaptureCmd()
	}
	return nil
}

func (m *Model) openFileWithPagerCmd(title, path string, removeAfter bool) tea.Cmd {
	pagerCmd := profiles.ConfString("main.pager", "")
	if pagerCmd == "" {
		pagerCmd = os.Getenv("PAGER")
	}
	if pagerCmd != "" && m.opts.UsePagerExec {
		c := exec.Command(pagerCmd, path)
		return tea.ExecProcess(c, func(err error) tea.Msg {
			if removeAfter {
				_ = os.Remove(path)
			}
			if err != nil {
				return pagerFinishedMsg{err: err}
			}
			return pagerFinishedMsg{}
		})
	}

	raw, err := os.ReadFile(path)
	if removeAfter {
		_ = os.Remove(path)
	}
	if err != nil {
		m.ErrorText = fmt.Sprintf("Could not read %s: %v", path, err)
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	off := 0
	if title == "Logs" && len(lines) > 20 {
		off = len(lines) - 20
	}
	m.Viewer = TextViewerModal{
		Title:  title + " (j/k/PgUp/PgDn scroll, Esc/q close)",
		Lines:  lines,
		Offset: off,
	}
	m.Modal = ModalTextViewer
	return nil
}

type pagerFinishedMsg struct {
	err error
}

func parseOnOffBool(str string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(str)) {
	case "on", "true":
		return true, nil
	case "off", "false":
		return false, nil
	default:
		return false, strconv.ErrSyntax
	}
}

func onOffStr(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

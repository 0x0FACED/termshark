// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/flytam/filenamify"
)

//======================================================================

func (m *Model) requestQuit() (bool, tea.Cmd) {
	if m.Loader != nil && m.Loader.ParentLoader != nil &&
		m.Loader.InterfaceFile() != "" &&
		!m.opts.WriteToSelected &&
		!profiles.ConfBool("main.always-keep-pcap", false) {
		ifaceFile := m.Loader.InterfaceFile()
		m.Confirm = ConfirmDialog{
			Title:   "Save Capture",
			Message: fmt.Sprintf("Current capture saved to %s", ifaceFile),
			Buttons: []string{"Keep", "Delete", "Cancel"},
			OnSelect: func(m *Model, idx int) (bool, tea.Cmd) {
				m.Modal = ModalNone
				switch idx {
				case 0: // Keep
					m.Close()
					return true, tea.Quit
				case 1: // Delete
					m.Close()
					_ = os.Remove(ifaceFile)
					if m.opts.OnCaptureDelete != nil {
						m.opts.OnCaptureDelete()
					}
					return true, tea.Quit
				default:
					return false, nil
				}
			},
		}
		m.Modal = ModalConfirm
		return false, nil
	}

	m.Confirm = ConfirmDialog{
		Title:   "Quit",
		Message: "Do you want to quit?",
		Buttons: []string{"Ok", "Cancel"},
		OnSelect: func(m *Model, idx int) (bool, tea.Cmd) {
			m.Modal = ModalNone
			if idx == 0 {
				m.Close()
				return true, tea.Quit
			}
			return false, nil
		},
	}
	m.Modal = ModalConfirm
	return false, nil
}

func (m *Model) handlePendingChord(msg tea.KeyPressMsg, listH, treeH, hexH int) (bool, tea.Cmd) {
	key := msg.String()
	chords := m.Chords
	m.Chords.Clear()

	if chords.PartialZCmd {
		if key == "Z" {
			m.Close()
			return true, tea.Quit
		}
		return false, nil
	}

	if chords.PartialgCmd {
		if key == "g" {
			switch m.ActivePane {
			case PaneList:
				if m.Table.GotoTop(listH) {
					m.syncSelectedDetails()
				}
			case PaneTree:
				if m.Tree.GotoTop(treeH) {
					m.Hex.SetLayers(m.Tree.CurrentLayers(), true, hexH)
				}
			case PaneHex:
				if m.Hex.GotoTop(hexH) {
					m.Tree.SelectByteOffset(m.Hex.Cursor, treeH)
					m.Hex.SetLayers(m.Tree.CurrentLayers(), false, hexH)
				}
			}
		}
		return false, nil
	}

	if chords.PartialCtrlWCmd {
		switch key {
		case "ctrl+w":
			m.ActivePane = (m.ActivePane + 1) % 3
		case "=":
			m.Splits.Reset()
			m.StatusText = "Reset pane splits"
		case "+":
			m.adjustVerticalSplit(1)
		case "-":
			m.adjustVerticalSplit(-1)
		case "<":
			m.adjustHorizontalSplit(-2)
		case ">":
			m.adjustHorizontalSplit(2)
		case "h", "left":
			if m.Layout == LayoutAlt2 && m.ActivePane == PaneHex {
				m.ActivePane = PaneTree
			} else {
				m.ActivePane = PaneList
			}
		case "j", "down":
			if m.Layout == LayoutAlt3 {
				if m.ActivePane == PaneList {
					m.ActivePane = PaneHex
				}
			} else if m.ActivePane == PaneList {
				m.ActivePane = PaneTree
			} else {
				m.ActivePane = PaneHex
			}
		case "k", "up":
			if m.Layout == LayoutAlt3 {
				if m.ActivePane == PaneHex {
					m.ActivePane = PaneList
				}
			} else if m.ActivePane == PaneHex {
				m.ActivePane = PaneTree
			} else {
				m.ActivePane = PaneList
			}
		case "l", "right":
			if m.Layout == LayoutAlt1 && m.ActivePane == PaneList {
				m.ActivePane = PaneTree
			} else if m.Layout == LayoutAlt2 && m.ActivePane == PaneTree {
				m.ActivePane = PaneHex
			} else if m.Layout == LayoutAlt3 && (m.ActivePane == PaneList || m.ActivePane == PaneHex) {
				m.ActivePane = PaneTree
			}
		}
		return false, nil
	}

	if chords.PartialmCmd {
		runes := []rune(msg.Text)
		if len(runes) == 1 {
			r := runes[0]
			if len(m.Table.Rows) == 0 {
				m.ErrorText = "No packet in focus."
				return false, nil
			}
			frame := m.Table.SelectedFrame()
			orig := m.Table.OriginalRow(m.Table.Selected)
			sum := ""
			if orig >= 0 && orig < len(m.Table.Rows) {
				sum = strings.Join(m.Table.Rows[orig], " ")
			}
			switch {
			case r >= 'a' && r <= 'z':
				m.Marks.SetLocal(r, frame, sum)
				m.StatusText = fmt.Sprintf("Local mark '%c' set to packet %d", r, frame)
			case r >= 'A' && r <= 'Z':
				pcapf := m.activePcapFile()
				if pcapf == "" {
					m.ErrorText = "No pcap file active for global mark."
					return false, nil
				}
				m.Marks.SetGlobal(r, frame, pcapf, sum)
				m.StatusText = fmt.Sprintf("Global mark '%c' set to packet %d", r, frame)
			}
		}
		return false, nil
	}

	if chords.PartialQuoteCmd {
		runes := []rune(msg.Text)
		if len(runes) == 1 {
			r := runes[0]
			switch {
			case r == '\'':
				if m.Marks.LastJumpPos > 0 {
					m.jumpToFrame(m.Marks.LastJumpPos)
				}
			case r >= 'a' && r <= 'z':
				jm, ok := m.Marks.Local[r]
				if !ok {
					m.ErrorText = fmt.Sprintf("Mark '%c' not set.", r)
					return false, nil
				}
				m.jumpToFrame(jm.Pos)
			case r >= 'A' && r <= 'Z':
				gm, ok := m.Marks.Global[r]
				if !ok {
					m.ErrorText = fmt.Sprintf("Mark '%c' not set.", r)
					return false, nil
				}
				if gm.Filename != "" && gm.Filename != m.activePcapFile() {
					gmCopy := gm
					m.Marks.PendingJump = &gmCopy
					return false, m.loadPcapFileCmd(gm.Filename, false)
				}
				m.jumpToFrame(gm.Pos)
			}
		}
		return false, nil
	}

	return false, nil
}

func (m *Model) handleCopyModeKey(msg tea.KeyPressMsg) (bool, tea.Cmd) {
	listH, _, _ := m.paneBodyHeights()
	key := msg.String()
	switch key {
	case "esc", "q", "y":
		m.CopyMode.Active = false
		m.StatusText = "Exited copy mode"
	case "?":
		m.openHelpModal("copy")
	case "left", "h":
		if m.CopyMode.Level < m.CopyMode.Max {
			m.CopyMode.Level++
		}
	case "right", "l":
		if m.CopyMode.Level > 0 {
			m.CopyMode.Level--
		}
	case "a":
		if m.CopyMode.Pane == PaneList {
			if m.CopyMode.Level > 0 {
				m.CopyMode.Level = 0
			} else {
				m.CopyMode.Level = 1
			}
		}
	case "v", "o":
		if m.CopyMode.Pane == PaneList {
			m.CopyMode.Level = 0
			m.CopyMode.Anchor, m.Table.Selected = m.Table.Selected, m.CopyMode.Anchor
			m.Table.EnsureVisible(listH)
			m.syncSelectedDetails()
		}
	case "j", "down", "k", "up", "pgdown", "ctrl+d", "pgup", "ctrl+u", "g", "home", "G", "end":
		if m.CopyMode.Pane == PaneList {
			m.CopyMode.Level = 0
			moved := false
			switch key {
			case "j", "down":
				moved = m.Table.Move(1, listH)
			case "k", "up":
				moved = m.Table.Move(-1, listH)
			case "pgdown", "ctrl+d":
				moved = m.Table.Move(max(1, listH/2), listH)
			case "pgup", "ctrl+u":
				moved = m.Table.Move(-max(1, listH/2), listH)
			case "g", "home":
				moved = m.Table.GotoTop(listH)
			case "G", "end":
				moved = m.Table.GotoBottom(listH)
			}
			if moved {
				m.syncSelectedDetails()
			}
		}
	case "ctrl+c", "enter":
		choices := m.buildCopyChoices()
		m.CopyMode.Active = false
		if len(choices) == 0 {
			m.ErrorText = "Nothing selected to copy."
			return false, nil
		}
		if len(choices) == 1 {
			return false, m.executeCopyChoiceCmd(choices[0])
		}
		m.CopyModal = CopyChoiceModal{Choices: choices}
		m.Modal = ModalCopyChoice
	}
	return false, nil
}

func (m *Model) handleModalKey(msg tea.KeyPressMsg) (bool, tea.Cmd) {
	key := msg.String()
	switch m.Modal {
	case ModalConfirm:
		n := len(m.Confirm.Buttons)
		switch key {
		case "esc", "q":
			m.Modal = ModalNone
			return false, nil
		case "left", "h", "shift+tab":
			if n > 0 {
				m.Confirm.Selected = (m.Confirm.Selected - 1 + n) % n
			}
		case "right", "l", "tab":
			if n > 0 {
				m.Confirm.Selected = (m.Confirm.Selected + 1) % n
			}
		case "enter", "space":
			if m.Confirm.OnSelect != nil {
				return m.Confirm.OnSelect(m, m.Confirm.Selected)
			}
			m.Modal = ModalNone
		}

	case ModalCopyChoice:
		switch key {
		case "esc", "q":
			m.Modal = ModalNone
		case "up", "k":
			if m.CopyModal.Selected > 0 {
				m.CopyModal.Selected--
			}
		case "down", "j":
			if m.CopyModal.Selected < len(m.CopyModal.Choices)-1 {
				m.CopyModal.Selected++
			}
		case "enter":
			if m.CopyModal.Selected >= 0 && m.CopyModal.Selected < len(m.CopyModal.Choices) {
				ch := m.CopyModal.Choices[m.CopyModal.Selected]
				m.Modal = ModalNone
				return false, m.executeCopyChoiceCmd(ch)
			}
		}

	case ModalHelp:
		switch key {
		case "esc", "q", "?":
			m.Modal = ModalNone
		case "up", "k":
			if m.Help.Offset > 0 {
				m.Help.Offset--
			}
		case "down", "j":
			m.Help.Offset++
		case "1":
			m.openHelpModal("ui")
		case "2":
			m.openHelpModal("vim")
		case "3":
			m.openHelpModal("cmdline")
		case "4":
			m.openHelpModal("set")
		case "5":
			m.openHelpModal("map")
		case "6":
			m.openHelpModal("copy")
		}

	case ModalMarks:
		switch key {
		case "esc", "q":
			m.Modal = ModalNone
		case "up", "k":
			if m.MarksView.Selected > 0 {
				m.MarksView.Selected--
			}
		case "down", "j":
			if m.MarksView.Selected < len(m.MarksView.Targets)-1 {
				m.MarksView.Selected++
			}
		case "enter":
			if m.MarksView.Selected >= 0 && m.MarksView.Selected < len(m.MarksView.Targets) {
				tgt := m.MarksView.Targets[m.MarksView.Selected]
				m.Modal = ModalNone
				if tgt.IsGlobal && tgt.Filename != "" && tgt.Filename != m.activePcapFile() {
					gm := m.Marks.Global[tgt.Rune]
					m.Marks.PendingJump = &gm
					return false, m.loadPcapFileCmd(tgt.Filename, false)
				}
				m.jumpToFrame(tgt.Frame)
			}
		}

	case ModalKeyMaps:
		if key == "esc" || key == "q" || key == "enter" {
			m.Modal = ModalNone
		}

	case ModalTextViewer:
		switch key {
		case "esc", "q":
			m.Modal = ModalNone
		case "up", "k":
			if m.Viewer.Offset > 0 {
				m.Viewer.Offset--
			}
		case "down", "j":
			m.Viewer.Offset++
		case "pgup", "ctrl+u":
			m.Viewer.Offset -= 10
			if m.Viewer.Offset < 0 {
				m.Viewer.Offset = 0
			}
		case "pgdown", "ctrl+d":
			m.Viewer.Offset += 10
		case "G", "end":
			m.Viewer.Offset = len(m.Viewer.Lines)
		case "g", "home":
			m.Viewer.Offset = 0
		}

	case ModalColumns:
		act := m.Columns.HandleKey(msg, 18)
		if act.ErrMsg != "" {
			m.ErrorText = act.ErrMsg
		}
		if act.Close {
			m.Modal = ModalNone
		} else if act.Save {
			changed, err := m.Columns.Save()
			if err != nil {
				m.ErrorText = err.Error()
				return false, nil
			}
			m.Modal = ModalNone
			if !changed {
				m.StatusText = "No change - same columns configured"
				return false, nil
			}
			return false, m.reloadCurrentCaptureCmd()
		}

	case ModalWormhole:
		closeModal, err := m.Wormhole.HandleKey(msg, m.ctx, m.runner)
		if err != nil {
			m.Wormhole.State = wormholeFailed
			m.Wormhole.ErrorText = err.Error()
		}
		if closeModal {
			m.Modal = ModalNone
		}

	case ModalProfileCreate:
		return false, m.handleProfileCreateKey(msg)
	}
	return false, nil
}

func (m *Model) handleProfileCreateKey(msg tea.KeyPressMsg) tea.Cmd {
	key := msg.String()
	switch key {
	case "esc":
		m.Modal = ModalNone
		return nil
	case "tab":
		m.ProfileCreate.FocusField = (m.ProfileCreate.FocusField + 1) % 4
		return nil
	case "shift+tab":
		m.ProfileCreate.FocusField = (m.ProfileCreate.FocusField + 3) % 4
		return nil
	}

	switch m.ProfileCreate.FocusField {
	case 0: // Profile name input
		switch key {
		case "backspace":
			if len(m.ProfileCreate.Name) > 0 {
				r := []rune(m.ProfileCreate.Name)
				m.ProfileCreate.Name = string(r[:len(r)-1])
			}
		case "enter":
			return m.submitProfileCreate()
		default:
			if msg.Text != "" {
				for _, r := range msg.Text {
					if unicode.IsPrint(r) {
						m.ProfileCreate.Name += string(r)
					}
				}
			}
		}
	case 1: // Link Wireshark profile
		if len(m.ProfileCreate.WSProfiles) > 0 {
			switch key {
			case "left", "h":
				m.ProfileCreate.WSIdx = (m.ProfileCreate.WSIdx - 1 + len(m.ProfileCreate.WSProfiles)) % len(m.ProfileCreate.WSProfiles)
				m.ProfileCreate.LinkWireshark = m.ProfileCreate.WSProfiles[m.ProfileCreate.WSIdx]
			case "right", "l", "space":
				m.ProfileCreate.WSIdx = (m.ProfileCreate.WSIdx + 1) % len(m.ProfileCreate.WSProfiles)
				m.ProfileCreate.LinkWireshark = m.ProfileCreate.WSProfiles[m.ProfileCreate.WSIdx]
			case "enter":
				return m.submitProfileCreate()
			}
		}
	case 2: // Create
		if key == "enter" || key == "space" {
			return m.submitProfileCreate()
		}
	case 3: // Cancel
		if key == "enter" || key == "space" {
			m.Modal = ModalNone
		}
	}
	return nil
}

func (m *Model) submitProfileCreate() tea.Cmd {
	name := strings.TrimSpace(m.ProfileCreate.Name)
	if name == "" {
		m.ProfileCreate.Error = "No profile name provided."
		return nil
	}
	if termshark.StringInSlice(name, profiles.AllNames()) {
		m.ProfileCreate.Error = fmt.Sprintf("Profile %s already exists.", name)
		return nil
	}
	fname, err := filenamify.Filenamify(name, filenamify.Options{})
	if err != nil || fname != name {
		m.ProfileCreate.Error = "Profile name must be valid as a filename."
		return nil
	}
	prev := profiles.Current()
	if err := profiles.CopyToAndUse(name); err != nil {
		m.ProfileCreate.Error = err.Error()
		return nil
	}
	if m.ProfileCreate.LinkWireshark != "" {
		if err := profiles.SetConfErr("main.wireshark-profile", m.ProfileCreate.LinkWireshark); err != nil {
			m.ProfileCreate.Error = err.Error()
			return nil
		}
	}
	m.Modal = ModalNone
	m.StatusText = fmt.Sprintf("Created and switched to profile %s", name)
	return m.applyProfileChangeCmd(prev, profiles.Current())
}

func (m *Model) handleMouseClick(msg tea.MouseClickMsg) tea.Cmd {
	if msg.Button != tea.MouseLeft || m.Modal != ModalNone {
		return nil
	}
	mouse := msg.Mouse()
	x, y := mouse.X, mouse.Y

	// Check floating Command Palette when `:` minibuffer is open.
	if m.Minibuffer.Open {
		if len(m.Minibuffer.Completions) > 0 {
			palRect := m.Minibuffer.PaletteRect(m.Width, m.Height)
			if palRect.Contains(x, y) {
				relY := y - palRect.Y - 1
				if relY >= 0 && relY < palRect.BodyHeight() {
					idx := m.Minibuffer.CompOffset + relY
					if idx >= 0 && idx < len(m.Minibuffer.Completions) {
						m.Minibuffer.CompIdx = idx
						_, cmd := m.acceptOrExecuteMinibuffer()
						return cmd
					}
				}
			}
		}
		return nil
	}
	if m.Overlay != OverlayNone {
		return nil
	}

	// Check floating filter dropdown first when focused on FilterBar.
	if m.ActivePane == PaneFilter && len(m.Filter.Completions) > 0 {
		drop := m.Filter.DropdownRect(m.Width, m.Height)
		if drop.Contains(x, y) {
			relY := y - drop.Y - 1
			if relY >= 0 && relY < drop.BodyHeight() {
				idx := m.Filter.CompOffset + relY
				if idx >= 0 && idx < len(m.Filter.Completions) {
					m.Filter.CompIdx = idx
					return m.Filter.acceptCompletion()
				}
			}
			return nil
		}
	}

	// Check Filter bar (line 1) & Search bar (line 2 when open).
	if y == 1 {
		m.ActivePane = PaneFilter
		return nil
	}
	if m.Search.Open && y == 2 {
		m.ActivePane = PaneSearch
		return nil
	}

	geo := m.layoutGeometry()
	listH, treeH, hexH := m.paneBodyHeights()

	switch {
	case geo.List.Contains(x, y):
		m.ActivePane = PaneList
		relY := y - geo.List.Y - 1
		if vis, ok := m.Table.RowAtRelY(relY); ok {
			if m.CopyMode.Active && m.CopyMode.Pane == PaneList {
				m.CopyMode.Level = 0
			}
			if m.Table.SelectVisualRow(vis, listH) {
				m.syncSelectedDetails()
			}
		}
	case geo.Tree.Contains(x, y):
		m.ActivePane = PaneTree
		relX := x - geo.Tree.X - 1
		relY := y - geo.Tree.Y - 1
		if changed, _ := m.Tree.SelectAtRelCoord(relX, relY, treeH); changed {
			m.Hex.SetLayers(m.Tree.CurrentLayers(), true, hexH)
		}
	case geo.Hex.Contains(x, y):
		m.ActivePane = PaneHex
		relX := x - geo.Hex.X - 1
		relY := y - geo.Hex.Y - 1
		if pos, ok := HexByteAtRelCoord(relX, relY, m.Hex.OffsetLine, len(m.Hex.Data)); ok {
			if m.Hex.JumpToByte(pos, hexH) {
				m.Tree.SelectByteOffset(m.Hex.Cursor, treeH)
				m.Hex.SetLayers(m.Tree.CurrentLayers(), false, hexH)
			}
		}
	}
	return nil
}

func (m *Model) handleMouseWheel(msg tea.MouseWheelMsg) {
	mouse := msg.Mouse()
	delta := 0
	switch mouse.Button {
	case tea.MouseWheelUp:
		delta = -3
	case tea.MouseWheelDown:
		delta = 3
	default:
		return
	}

	if m.Modal != ModalNone || m.Overlay != OverlayNone {
		return
	}

	x, y := mouse.X, mouse.Y
	if m.Minibuffer.Open && len(m.Minibuffer.Completions) > 0 {
		palRect := m.Minibuffer.PaletteRect(m.Width, m.Height)
		if palRect.Contains(x, y) {
			step := 1
			if delta < 0 {
				step = -1
			}
			m.Minibuffer.moveSelection(step, m.Height)
			return
		}
	}
	if m.ActivePane == PaneFilter && len(m.Filter.Completions) > 0 {
		drop := m.Filter.DropdownRect(m.Width, m.Height)
		if drop.Contains(x, y) {
			step := 1
			if delta < 0 {
				step = -1
			}
			if m.Filter.CompIdx < 0 {
				m.Filter.CompIdx = 0
			} else {
				m.Filter.CompIdx = clampInt(m.Filter.CompIdx+step, 0, len(m.Filter.Completions)-1)
			}
			m.Filter.clampCompOffset(drop.BodyHeight())
			return
		}
	}

	geo := m.layoutGeometry()
	listH, treeH, hexH := m.paneBodyHeights()

	switch {
	case geo.Hex.Contains(x, y):
		m.Hex.ScrollLines(delta, hexH)
	case geo.Tree.Contains(x, y):
		if m.Tree.Move(delta, treeH) {
			m.Hex.SetLayers(m.Tree.CurrentLayers(), true, hexH)
		}
	case geo.List.Contains(x, y):
		if m.Table.Move(delta, listH) {
			m.syncSelectedDetails()
		}
	}
}

func (m *Model) adjustVerticalSplit(delta int) {
	if m.ActivePane == PaneTree && m.Layout == LayoutMain {
		m.Splits.MainTreeDelta += delta
	} else if m.Layout == LayoutAlt1 {
		m.Splits.MainTreeDelta += delta
	} else {
		m.Splits.MainListDelta += delta
	}
}

func (m *Model) adjustHorizontalSplit(delta int) {
	if m.Layout == LayoutAlt1 || m.Layout == LayoutAlt2 || m.Layout == LayoutAlt3 {
		m.Splits.SideColDelta += delta
	}
}

func (m *Model) jumpToRowOrFrame(num int) {
	if len(m.Table.Rows) == 0 {
		return
	}
	if m.jumpToFrame(num) {
		return
	}
	listH, _, _ := m.paneBodyHeights()
	vis := num - 1
	if vis < 0 {
		vis = 0
	}
	if vis >= len(m.Table.Rows) {
		vis = len(m.Table.Rows) - 1
	}
	if m.Table.SelectVisualRow(vis, listH) {
		m.syncSelectedDetails()
	}
}

func (m *Model) jumpToFrame(frame int) bool {
	if len(m.Table.FrameNums) == 0 {
		return false
	}
	for orig, fn := range m.Table.FrameNums {
		if fn == frame {
			if vis, ok := m.Table.VisualRowForOriginal(orig); ok {
				if curFrame := m.Table.SelectedFrame(); curFrame > 0 {
					m.Marks.LastJumpPos = curFrame
				}
				listH, _, _ := m.paneBodyHeights()
				if m.Table.SelectVisualRow(vis, listH) {
					m.syncSelectedDetails()
				}
				m.StatusText = fmt.Sprintf("Jumped to packet %d", frame)
				return true
			}
		}
	}
	return false
}

func (m *Model) tryCompletePendingGlobalJump() {
	if m.Marks.PendingJump == nil {
		return
	}
	target := m.Marks.PendingJump.Pos
	if m.jumpToFrame(target) {
		m.Marks.PendingJump = nil
	}
}

func (m *Model) loadPcapFileCmd(path string, clearPendingJump bool) tea.Cmd {
	if m.Loader == nil || m.Loader.ParentLoader == nil {
		return nil
	}
	if clearPendingJump {
		m.Marks.PendingJump = nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	if _, err := os.Stat(abs); err != nil {
		m.ErrorText = fmt.Sprintf("Could not open %s: %v", path, err)
		return nil
	}
	termshark.AddToRecentFiles(abs)
	m.Table.AutoScroll = false
	filterExpr := m.Filter.Applied
	m.ErrorText = ""
	m.StatusText = fmt.Sprintf("Loading %s...", filepath.Base(abs))
	return func() tea.Msg {
		m.Loader.LoadPcap(abs, filterExpr, m.handlers)
		return nil
	}
}

func (m *Model) reloadCurrentCaptureCmd() tea.Cmd {
	if m.Loader == nil || m.Loader.ParentLoader == nil || m.Loader.Empty() {
		return nil
	}
	pcapf := m.activePcapFile()
	if pcapf == "" {
		return nil
	}
	filterExpr := m.Filter.Applied
	m.StatusText = "Reloading capture..."
	return func() tea.Msg {
		m.Loader.LoadPcap(pcapf, filterExpr, m.handlers)
		return nil
	}
}

func (m *Model) applyTheme(name string, persist bool) {
	pal, err := LoadTheme(name, m.opts.DarkMode, "truecolor")
	if err != nil {
		m.ErrorText = fmt.Sprintf("Could not load theme %q: %v", name, err)
		return
	}
	m.Theme = pal
	if persist {
		if err := profiles.SetConfErr("main.theme-truecolor", name); err != nil {
			m.ErrorText = fmt.Sprintf("Could not save theme setting: %v", err)
			return
		}
		if err := profiles.SetConfErr("main.theme-256", name); err != nil {
			m.ErrorText = fmt.Sprintf("Could not save theme setting: %v", err)
			return
		}
	}
	m.StatusText = fmt.Sprintf("Applied theme %q", name)
}

func (m *Model) clearTheme(persist bool) {
	if persist {
		for _, k := range []string{"main.theme-truecolor", "main.theme-256", "main.theme-16"} {
			if err := profiles.DeleteConfErr(k); err != nil {
				m.ErrorText = fmt.Sprintf("Could not clear theme setting: %v", err)
				return
			}
		}
	}
	m.Theme = DefaultTheme(m.opts.DarkMode)
	m.StatusText = "Cleared theme"
}

func (m *Model) reloadActiveTheme() {
	m.Theme = LoadActiveThemePalette("", m.opts.DarkMode)
}

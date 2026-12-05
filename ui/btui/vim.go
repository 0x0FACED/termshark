// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
)

//======================================================================

// KeyChordState tracks pending multi-key vim sequences in the main workspace.
type KeyChordState struct {
	PartialgCmd     bool
	PartialZCmd     bool
	PartialCtrlWCmd bool
	PartialmCmd     bool
	PartialQuoteCmd bool
}

func (s *KeyChordState) Clear() {
	*s = KeyChordState{}
}

func (s *KeyChordState) HasPending() bool {
	return s.PartialgCmd || s.PartialZCmd || s.PartialCtrlWCmd || s.PartialmCmd || s.PartialQuoteCmd
}

//======================================================================

// KeyMapEntry represents one user-configured vim key macro (`:map <from> <to>`).
type KeyMapEntry struct {
	FromStr string
	ToStr   string
	From    tea.KeyPressMsg
	To      []tea.KeyPressMsg
}

// ParseVimKeySequence parses a vim-style key notation string (e.g. "<f1>", "<C-s>", "<A-/>",
// "<esc>", "<enter>", "<space>", "ZZ") into a slice of Bubble Tea v2 KeyPressMsgs.
func ParseVimKeySequence(s string) ([]tea.KeyPressMsg, error) {
	var out []tea.KeyPressMsg
	i := 0
	for i < len(s) {
		if s[i] == '<' {
			end := strings.IndexByte(s[i:], '>')
			if end == -1 {
				return nil, fmt.Errorf("unclosed key token in %q", s)
			}
			tok := s[i+1 : i+end]
			msg, err := parseBracketKeyToken(tok)
			if err != nil {
				return nil, err
			}
			out = append(out, msg)
			i += end + 1
			continue
		}
		r := rune(s[i])
		// Handle UTF-8 runes properly.
		runes := []rune(s[i:])
		r = runes[0]
		out = append(out, tea.KeyPressMsg{Code: r, Text: string(r)})
		i += len(string(r))
	}
	return out, nil
}

func parseBracketKeyToken(tok string) (tea.KeyPressMsg, error) {
	if tok == "" {
		return tea.KeyPressMsg{}, fmt.Errorf("empty key token <>")
	}
	low := strings.ToLower(tok)
	var mod tea.KeyMod

	// Strip C- / Ctrl- / A- / Alt- prefixes.
	for {
		switch {
		case strings.HasPrefix(low, "c-"):
			mod |= tea.ModCtrl
			tok = tok[2:]
			low = low[2:]
		case strings.HasPrefix(low, "ctrl-"):
			mod |= tea.ModCtrl
			tok = tok[5:]
			low = low[5:]
		case strings.HasPrefix(low, "a-"):
			mod |= tea.ModAlt
			tok = tok[2:]
			low = low[2:]
		case strings.HasPrefix(low, "alt-"):
			mod |= tea.ModAlt
			tok = tok[4:]
			low = low[4:]
		case strings.HasPrefix(low, "s-"):
			mod |= tea.ModShift
			tok = tok[2:]
			low = low[2:]
		default:
			goto parsedMods
		}
	}

parsedMods:
	switch low {
	case "esc", "escape":
		return tea.KeyPressMsg{Code: tea.KeyEscape, Mod: mod}, nil
	case "enter", "cr", "return":
		return tea.KeyPressMsg{Code: tea.KeyEnter, Mod: mod}, nil
	case "space":
		return tea.KeyPressMsg{Code: tea.KeySpace, Text: " ", Mod: mod}, nil
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab, Mod: mod}, nil
	case "bs", "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace, Mod: mod}, nil
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp, Mod: mod}, nil
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown, Mod: mod}, nil
	case "left":
		return tea.KeyPressMsg{Code: tea.KeyLeft, Mod: mod}, nil
	case "right":
		return tea.KeyPressMsg{Code: tea.KeyRight, Mod: mod}, nil
	case "pgup", "pageup":
		return tea.KeyPressMsg{Code: tea.KeyPgUp, Mod: mod}, nil
	case "pgdn", "pagedown":
		return tea.KeyPressMsg{Code: tea.KeyPgDown, Mod: mod}, nil
	case "home":
		return tea.KeyPressMsg{Code: tea.KeyHome, Mod: mod}, nil
	case "end":
		return tea.KeyPressMsg{Code: tea.KeyEnd, Mod: mod}, nil
	case "f1":
		return tea.KeyPressMsg{Code: tea.KeyF1, Mod: mod}, nil
	case "f2":
		return tea.KeyPressMsg{Code: tea.KeyF2, Mod: mod}, nil
	case "f3":
		return tea.KeyPressMsg{Code: tea.KeyF3, Mod: mod}, nil
	case "f4":
		return tea.KeyPressMsg{Code: tea.KeyF4, Mod: mod}, nil
	case "f5":
		return tea.KeyPressMsg{Code: tea.KeyF5, Mod: mod}, nil
	case "f6":
		return tea.KeyPressMsg{Code: tea.KeyF6, Mod: mod}, nil
	case "f7":
		return tea.KeyPressMsg{Code: tea.KeyF7, Mod: mod}, nil
	case "f8":
		return tea.KeyPressMsg{Code: tea.KeyF8, Mod: mod}, nil
	case "f9":
		return tea.KeyPressMsg{Code: tea.KeyF9, Mod: mod}, nil
	case "f10":
		return tea.KeyPressMsg{Code: tea.KeyF10, Mod: mod}, nil
	case "f11":
		return tea.KeyPressMsg{Code: tea.KeyF11, Mod: mod}, nil
	case "f12":
		return tea.KeyPressMsg{Code: tea.KeyF12, Mod: mod}, nil
	}

	runes := []rune(tok)
	if len(runes) == 1 {
		r := unicode.ToLower(runes[0])
		if mod == 0 {
			return tea.KeyPressMsg{Code: runes[0], Text: string(runes[0])}, nil
		}
		return tea.KeyPressMsg{Code: r, Mod: mod}, nil
	}
	return tea.KeyPressMsg{}, fmt.Errorf("unknown key token <%s>", tok)
}

func keyMatches(a, b tea.KeyPressMsg) bool {
	return a.String() == b.String()
}

// LoadBtuiKeyMappings reads `main.key-mappings` from the active termshark profile.
func LoadBtuiKeyMappings() []KeyMapEntry {
	raw := profiles.ConfStringSlice("main.key-mappings", []string{})
	out := make([]KeyMapEntry, 0, len(raw))
	for _, entry := range raw {
		pair := strings.SplitN(strings.TrimSpace(entry), " ", 2)
		if len(pair) != 2 {
			continue
		}
		fromSeq, err := ParseVimKeySequence(strings.TrimSpace(pair[0]))
		if err != nil || len(fromSeq) != 1 {
			continue
		}
		toSeq, err := ParseVimKeySequence(strings.TrimSpace(pair[1]))
		if err != nil || len(toSeq) == 0 {
			continue
		}
		out = append(out, KeyMapEntry{
			FromStr: strings.TrimSpace(pair[0]),
			ToStr:   strings.TrimSpace(pair[1]),
			From:    fromSeq[0],
			To:      toSeq,
		})
	}
	return out
}

func SaveBtuiKeyMappings(entries []KeyMapEntry) error {
	ser := make([]string, 0, len(entries))
	for _, e := range entries {
		ser = append(ser, fmt.Sprintf("%s %s", e.FromStr, e.ToStr))
	}
	return profiles.SetConfErr("main.key-mappings", ser)
}

func AddBtuiKeyMapping(fromStr, toStr string) ([]KeyMapEntry, error) {
	fromSeq, err := ParseVimKeySequence(fromStr)
	if err != nil || len(fromSeq) != 1 {
		return nil, fmt.Errorf("invalid: first map argument must be a single key (got %q)", fromStr)
	}
	toSeq, err := ParseVimKeySequence(toStr)
	if err != nil || len(toSeq) == 0 {
		return nil, fmt.Errorf("invalid: second map argument must be a valid key sequence (got %q)", toStr)
	}

	cur := LoadBtuiKeyMappings()
	next := make([]KeyMapEntry, 0, len(cur)+1)
	for _, e := range cur {
		if !keyMatches(e.From, fromSeq[0]) {
			next = append(next, e)
		}
	}
	next = append(next, KeyMapEntry{
		FromStr: fromStr,
		ToStr:   toStr,
		From:    fromSeq[0],
		To:      toSeq,
	})
	if err := SaveBtuiKeyMappings(next); err != nil {
		return nil, err
	}
	return next, nil
}

func RemoveBtuiKeyMapping(fromStr string) ([]KeyMapEntry, error) {
	fromSeq, err := ParseVimKeySequence(fromStr)
	if err != nil || len(fromSeq) != 1 {
		return nil, fmt.Errorf("invalid key %q", fromStr)
	}
	cur := LoadBtuiKeyMappings()
	next := make([]KeyMapEntry, 0, len(cur))
	for _, e := range cur {
		if !keyMatches(e.From, fromSeq[0]) {
			next = append(next, e)
		}
	}
	if err := SaveBtuiKeyMappings(next); err != nil {
		return nil, err
	}
	return next, nil
}

//======================================================================

// MarksState manages file-local (`a-z`) and cross-file global (`A-Z`) packet marks.
type MarksState struct {
	Local       map[rune]termshark.JumpPos
	Global      map[rune]termshark.GlobalJumpPos
	LastJumpPos int
	PendingJump *termshark.GlobalJumpPos
}

func NewMarksState() MarksState {
	gm := make(map[rune]termshark.GlobalJumpPos)
	_ = termshark.LoadGlobalMarks(gm)
	return MarksState{
		Local:       make(map[rune]termshark.JumpPos),
		Global:      gm,
		LastJumpPos: -1,
	}
}

func (m *MarksState) ClearLocal() {
	for k := range m.Local {
		delete(m.Local, k)
	}
	m.LastJumpPos = -1
}

func (m *MarksState) SetLocal(r rune, frame int, summary string) {
	if m.Local == nil {
		m.Local = make(map[rune]termshark.JumpPos)
	}
	m.Local[r] = termshark.JumpPos{
		Pos:     frame,
		Summary: summary,
	}
}

func (m *MarksState) SetGlobal(r rune, frame int, filename, summary string) {
	if m.Global == nil {
		m.Global = make(map[rune]termshark.GlobalJumpPos)
	}
	m.Global[r] = termshark.GlobalJumpPos{
		JumpPos: termshark.JumpPos{
			Pos:     frame,
			Summary: summary,
		},
		Filename: filename,
	}
	termshark.SaveGlobalMarks(m.Global)
}

// FormatSummary renders a clean plain-text table of all local and global marks.
func (m *MarksState) FormatLines() []string {
	var lines []string
	if len(m.Local) == 0 {
		lines = append(lines, "No local marks are set.")
	} else {
		lines = append(lines, "Local Marks (press Enter on a row to jump):")
		lines = append(lines, fmt.Sprintf("  %-4s %-8s %s", "Mark", "Packet", "Summary"))
		keys := make([]rune, 0, len(m.Local))
		for k := range m.Local {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		for _, k := range keys {
			v := m.Local[k]
			lines = append(lines, fmt.Sprintf("  %-4c %-8d %s", k, v.Pos, v.Summary))
		}
	}

	lines = append(lines, "")

	if len(m.Global) == 0 {
		lines = append(lines, "No cross-file marks are set.")
	} else {
		lines = append(lines, "Global Cross-File Marks:")
		lines = append(lines, fmt.Sprintf("  %-4s %-8s %-20s %s", "Mark", "Packet", "File", "Summary"))
		keys := make([]rune, 0, len(m.Global))
		for k := range m.Global {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		for _, k := range keys {
			v := m.Global[k]
			lines = append(lines, fmt.Sprintf("  %-4c %-8d %-20s %s", k, v.Pos, v.Base(), v.Summary))
		}
	}
	return lines
}

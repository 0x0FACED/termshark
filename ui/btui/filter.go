// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/pkg/fields"
	"github.com/mattn/go-runewidth"
)

//======================================================================

type FilterStatus int

const (
	FilterEmpty FilterStatus = iota
	FilterChecking
	FilterValid
	FilterInvalid
)

type filterDebounceMsg struct {
	gen  uint64
	text string
}

type filterValidatedMsg struct {
	gen    uint64
	text   string
	status FilterStatus
}

type filterCompletionsMsg struct {
	gen        uint64
	tokenStart int
	tokenEnd   int
	items      []string
}

type FilterBar struct {
	Text          string
	Cursor        int // byte offset within Text (always on UTF-8 rune boundary)
	Applied       string
	Status        FilterStatus
	Gen           uint64
	PendingSubmit bool

	Completions []string
	CompIdx     int
	TokenStart  int
	TokenEnd    int

	Validator fields.IValidator
	Completer fields.IPrefixCompleter
}

func NewFilterBar(initial string, validator fields.IValidator, completer fields.IPrefixCompleter) FilterBar {
	if validator == nil {
		validator = &fields.DisplayFilterValidator{}
	}
	if completer == nil {
		completer = fields.New()
	}
	status := FilterEmpty
	if initial != "" {
		status = FilterValid
	}
	return FilterBar{
		Text:      initial,
		Cursor:    len(initial),
		Applied:   initial,
		Status:    status,
		CompIdx:   -1,
		Validator: validator,
		Completer: completer,
	}
}

func (f *FilterBar) SetInitialText(text string) {
	f.Text = text
	f.Cursor = len(text)
	f.Applied = text
	if text == "" {
		f.Status = FilterEmpty
	} else {
		f.Status = FilterValid
	}
	f.clearCompletions()
}

func (f *FilterBar) bumpEdit() tea.Cmd {
	f.Gen++
	f.PendingSubmit = false
	f.clearCompletions()
	if f.Validator != nil {
		_, _ = f.Validator.Kill()
	}
	if f.Text == "" {
		f.Status = FilterEmpty
		return nil
	}
	f.Status = FilterChecking
	gen := f.Gen
	txt := f.Text
	return tea.Tick(180*time.Millisecond, func(time.Time) tea.Msg {
		return filterDebounceMsg{gen: gen, text: txt}
	})
}

func (f *FilterBar) clearCompletions() {
	f.Completions = nil
	f.CompIdx = -1
	f.TokenStart = 0
	f.TokenEnd = 0
}

func (f *FilterBar) HandleDebounce(msg filterDebounceMsg) tea.Cmd {
	if msg.gen != f.Gen {
		return nil
	}
	gen := msg.gen
	text := msg.text
	cursor := f.Cursor
	validator := f.Validator
	completer := f.Completer

	valCmd := func() tea.Msg {
		if validator == nil {
			if text == "" {
				return filterValidatedMsg{gen: gen, text: text, status: FilterEmpty}
			}
			return filterValidatedMsg{gen: gen, text: text, status: FilterValid}
		}
		resStatus := FilterInvalid
		validator.SetValid(fields.ValidateCBFunc(func(string) { resStatus = FilterValid }))
		validator.SetInvalid(fields.ValidateCBFunc(func(string) { resStatus = FilterInvalid }))
		validator.SetEmpty(fields.ValidateCBFunc(func(string) { resStatus = FilterEmpty }))
		validator.SetKilled(fields.ValidateCBFunc(func(string) { resStatus = FilterChecking }))
		validator.Validate(text)
		return filterValidatedMsg{gen: gen, text: text, status: resStatus}
	}

	compCmd := func() tea.Msg {
		if completer == nil {
			return nil
		}
		start, end := fields.FilterTokenBounds(text, cursor)
		prefix := text[start:cursor]
		if prefix == "" {
			return filterCompletionsMsg{gen: gen, tokenStart: start, tokenEnd: end, items: nil}
		}
		var items []string
		completer.Completions(prefix, fields.PrefixCompleterCallbackFunc(func(res []string) {
			if len(res) > 12 {
				res = res[:12]
			}
			items = append([]string(nil), res...)
		}))
		return filterCompletionsMsg{gen: gen, tokenStart: start, tokenEnd: end, items: items}
	}

	return tea.Batch(valCmd, compCmd)
}

func (f *FilterBar) HandleValidation(msg filterValidatedMsg) (submitNow bool, errText string) {
	if msg.gen != f.Gen || msg.text != f.Text {
		return false, ""
	}
	// If killed in-flight while we were still waiting for this exact gen, leave Checking.
	f.Status = msg.status
	if f.PendingSubmit {
		f.PendingSubmit = false
		switch msg.status {
		case FilterValid, FilterEmpty:
			return true, ""
		case FilterInvalid:
			return false, fmt.Sprintf("Invalid filter: %s", f.Text)
		}
	}
	return false, ""
}

func (f *FilterBar) HandleCompletions(msg filterCompletionsMsg) {
	if msg.gen != f.Gen {
		return
	}
	f.TokenStart = msg.tokenStart
	f.TokenEnd = msg.tokenEnd
	f.Completions = msg.items
	f.CompIdx = -1
}

// HandleKey processes keys while the filter bar is focused.
// Returned applyFilter is non-empty or true when the caller should reload with Text;
// blur is true when focus should return to the packet list.
func (f *FilterBar) HandleKey(msg tea.KeyPressMsg) (cmd tea.Cmd, applyNow bool, blur bool, errText string) {
	key := msg.String()
	switch key {
	case "esc":
		f.Text = f.Applied
		f.Cursor = len(f.Text)
		f.Gen++
		f.PendingSubmit = false
		f.clearCompletions()
		if f.Validator != nil {
			_, _ = f.Validator.Kill()
		}
		if f.Applied == "" {
			f.Status = FilterEmpty
		} else {
			f.Status = FilterValid
		}
		return nil, false, true, ""

	case "enter":
		if f.CompIdx >= 0 && f.CompIdx < len(f.Completions) {
			return f.acceptCompletion(), false, false, ""
		}
		if f.Text == "" {
			f.Status = FilterEmpty
			f.clearCompletions()
			return nil, true, true, ""
		}
		switch f.Status {
		case FilterInvalid:
			return nil, false, false, fmt.Sprintf("Invalid filter: %s", f.Text)
		case FilterChecking:
			f.PendingSubmit = true
			return nil, false, false, ""
		default:
			f.clearCompletions()
			return nil, true, true, ""
		}

	case "tab":
		if len(f.Completions) > 0 {
			if f.CompIdx < 0 {
				f.CompIdx = 0
			}
			return f.acceptCompletion(), false, false, ""
		}
		return nil, false, false, ""

	case "down", "ctrl+n":
		if len(f.Completions) > 0 {
			f.CompIdx = (f.CompIdx + 1) % len(f.Completions)
		}
		return nil, false, false, ""

	case "up", "ctrl+p":
		if len(f.Completions) > 0 {
			if f.CompIdx <= 0 {
				f.CompIdx = len(f.Completions) - 1
			} else {
				f.CompIdx--
			}
		}
		return nil, false, false, ""

	case "left":
		f.moveLeft()
		return nil, false, false, ""

	case "right":
		f.moveRight()
		return nil, false, false, ""

	case "home", "ctrl+a":
		f.Cursor = 0
		return nil, false, false, ""

	case "end", "ctrl+e":
		f.Cursor = len(f.Text)
		return nil, false, false, ""

	case "backspace":
		if f.Cursor > 0 {
			rBefore := []rune(f.Text[:f.Cursor])
			rAfter := f.Text[f.Cursor:]
			rBefore = rBefore[:len(rBefore)-1]
			newBefore := string(rBefore)
			f.Text = newBefore + rAfter
			f.Cursor = len(newBefore)
			return f.bumpEdit(), false, false, ""
		}
		return nil, false, false, ""

	case "delete":
		if f.Cursor < len(f.Text) {
			rAfter := []rune(f.Text[f.Cursor:])
			f.Text = f.Text[:f.Cursor] + string(rAfter[1:])
			return f.bumpEdit(), false, false, ""
		}
		return nil, false, false, ""

	case "ctrl+u":
		if f.Text != "" {
			f.Text = ""
			f.Cursor = 0
			return f.bumpEdit(), false, false, ""
		}
		return nil, false, false, ""

	case "ctrl+w":
		if f.Cursor > 0 {
			start, _ := fields.FilterTokenBounds(f.Text, f.Cursor)
			if start == f.Cursor {
				start--
			}
			f.Text = f.Text[:start] + f.Text[f.Cursor:]
			f.Cursor = start
			return f.bumpEdit(), false, false, ""
		}
		return nil, false, false, ""
	}

	if txt := msg.Key().Text; txt != "" {
		f.Text = f.Text[:f.Cursor] + txt + f.Text[f.Cursor:]
		f.Cursor += len(txt)
		return f.bumpEdit(), false, false, ""
	}

	return nil, false, false, ""
}

func (f *FilterBar) acceptCompletion() tea.Cmd {
	if f.CompIdx < 0 || f.CompIdx >= len(f.Completions) {
		return nil
	}
	chosen := f.Completions[f.CompIdx]
	start := f.TokenStart
	end := f.TokenEnd
	if start < 0 {
		start = 0
	}
	if end < start {
		end = start
	}
	if end > len(f.Text) {
		end = len(f.Text)
	}
	f.Text = f.Text[:start] + chosen + f.Text[end:]
	f.Cursor = start + len(chosen)
	return f.bumpEdit()
}

func (f *FilterBar) moveLeft() {
	if f.Cursor <= 0 {
		return
	}
	r := []rune(f.Text[:f.Cursor])
	f.Cursor = len(string(r[:len(r)-1]))
}

func (f *FilterBar) moveRight() {
	if f.Cursor >= len(f.Text) {
		return
	}
	r := []rune(f.Text[f.Cursor:])
	f.Cursor += len(string(r[:1]))
}

// Render renders the display filter input line (1 line, plus optional completion strip
// caller includes when focused and completions exist).
func (f *FilterBar) Render(width int, focused bool) string {
	if width <= 0 {
		return ""
	}

	var badge string
	var badgeStyle lipgloss.Style
	switch f.Status {
	case FilterEmpty:
		badge = "all"
		badgeStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	case FilterChecking:
		badge = "checking..."
		badgeStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("220"))
	case FilterValid:
		if f.Text != f.Applied {
			badge = "valid*"
		} else {
			badge = "valid"
		}
		badgeStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("42"))
	case FilterInvalid:
		badge = "invalid"
		badgeStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196"))
	}

	prefix := "Filter (/): "
	if focused {
		prefix = "Filter [edit]: "
	}
	suffix := " [" + badge + "]"

	prefixW := runewidth.StringWidth(prefix)
	suffixW := runewidth.StringWidth(suffix)
	avail := width - prefixW - suffixW
	if avail < 6 {
		avail = 6
	}

	displayText := f.Text
	if displayText == "" && !focused {
		displayText = "(press / to filter packets)"
	}

	// Build single-line editable representation with cursor block when focused.
	var textRendered string
	if focused {
		before := f.Text[:f.Cursor]
		curCh := " "
		after := ""
		if f.Cursor < len(f.Text) {
			rAfter := []rune(f.Text[f.Cursor:])
			curCh = string(rAfter[:1])
			after = string(rAfter[1:])
		}
		// Trim left if cursor goes past avail width.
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
		curStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("39")).Bold(true)
		textRendered = before + curStyle.Render(curCh) + after + strings.Repeat(" ", padAfter)
	} else {
		if f.Text == "" {
			textRendered = lipgloss.NewStyle().Foreground(lipgloss.Color("244")).Render(padRightPlain(displayText, avail))
		} else {
			textRendered = padRightPlain(displayText, avail)
		}
	}

	labelStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("248"))
	if focused {
		labelStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	}

	line := labelStyle.Render(prefix) + textRendered + badgeStyle.Render(suffix)
	return lipgloss.NewStyle().MaxWidth(width).Inline(true).Render(line)
}

// RenderCompletions renders a 1-line completion strip when focused and completions exist.
func (f *FilterBar) RenderCompletions(width int) string {
	if len(f.Completions) == 0 || width <= 0 {
		return ""
	}
	normal := lipgloss.NewStyle().Foreground(lipgloss.Color("252")).Background(lipgloss.Color("236"))
	active := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("39"))

	var parts []string
	used := runewidth.StringWidth("Completions (Tab): ")
	parts = append(parts, lipgloss.NewStyle().Foreground(lipgloss.Color("244")).Render("Completions (Tab): "))

	for i, item := range f.Completions {
		tok := " " + item + " "
		w := runewidth.StringWidth(tok) + 1
		if used+w > width {
			break
		}
		if i == f.CompIdx || (f.CompIdx < 0 && i == 0) {
			parts = append(parts, active.Render(tok), " ")
		} else {
			parts = append(parts, normal.Render(tok), " ")
		}
		used += w
	}
	return lipgloss.NewStyle().Width(width).MaxWidth(width).Inline(true).Render(strings.Join(parts, ""))
}

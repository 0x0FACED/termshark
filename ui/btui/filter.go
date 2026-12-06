// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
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

const (
	filterMaxCompletions     = 64
	filterDropdownMaxVisible = 10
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
	hints      []string
}

type FilterBar struct {
	Text          string
	Cursor        int // byte offset within Text (always on UTF-8 rune boundary)
	Applied       string
	Status        FilterStatus
	Gen           uint64
	PendingSubmit bool

	Completions []string
	CompHints   []string
	CompIdx     int
	CompOffset  int
	TokenStart  int
	TokenEnd    int

	Validator fields.Validator
	Completer fields.PrefixCompleter
}

func NewFilterBar(initial string, validator fields.Validator, completer fields.PrefixCompleter) FilterBar {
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
	return tea.Tick(110*time.Millisecond, func(time.Time) tea.Msg {
		return filterDebounceMsg{gen: gen, text: txt}
	})
}

func (f *FilterBar) clearCompletions() {
	f.Completions = nil
	f.CompHints = nil
	f.CompIdx = -1
	f.CompOffset = 0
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
		validator.SetValid(fields.ValidateCallbackFunc(func(string) { resStatus = FilterValid }))
		validator.SetInvalid(fields.ValidateCallbackFunc(func(string) { resStatus = FilterInvalid }))
		validator.SetEmpty(fields.ValidateCallbackFunc(func(string) { resStatus = FilterEmpty }))
		validator.SetKilled(fields.ValidateCallbackFunc(func(string) { resStatus = FilterChecking }))
		validator.Validate(text)
		return filterValidatedMsg{gen: gen, text: text, status: resStatus}
	}

	compCmd := func() tea.Msg {
		if completer == nil {
			return nil
		}
		start, end := fields.FilterTokenBounds(text, cursor)
		if cursor < start {
			start = cursor
		}
		prefix := text[start:cursor]
		if prefix == "" {
			return filterCompletionsMsg{gen: gen, tokenStart: start, tokenEnd: end}
		}
		items, hints := buildFilterSuggestions(completer, prefix)
		return filterCompletionsMsg{
			gen:        gen,
			tokenStart: start,
			tokenEnd:   end,
			items:      items,
			hints:      hints,
		}
	}

	return tea.Batch(valCmd, compCmd)
}

func buildFilterSuggestions(completer fields.PrefixCompleter, prefix string) ([]string, []string) {
	var base []string
	completer.Completions(prefix, fields.PrefixCompleterCallbackFunc(func(res []string) {
		base = append(base, res...)
	}))

	tf, isTShark := completer.(*fields.TSharkFields)
	if isTShark && !strings.Contains(prefix, ".") {
		// When typing a protocol prefix without a dot (e.g. "tcp", "ip", "http"),
		// also include top subfields under "<prefix>." so fields like tcp.port appear right away.
		var sub []string
		completer.Completions(prefix+".", fields.PrefixCompleterCallbackFunc(func(res []string) {
			sub = append(sub, res...)
		}))
		if len(sub) > 0 {
			sort.SliceStable(sub, func(i, j int) bool {
				di := strings.Count(sub[i], ".")
				dj := strings.Count(sub[j], ".")
				if di != dj {
					return di < dj
				}
				if len(sub[i]) != len(sub[j]) {
					return len(sub[i]) < len(sub[j])
				}
				return sub[i] < sub[j]
			})
			seen := make(map[string]struct{}, len(base)+len(sub))
			merged := make([]string, 0, len(base)+len(sub))
			for _, it := range base {
				if it == prefix {
					merged = append(merged, it)
					seen[it] = struct{}{}
				}
			}
			for _, it := range sub {
				if _, ok := seen[it]; !ok {
					seen[it] = struct{}{}
					merged = append(merged, it)
				}
			}
			for _, it := range base {
				if _, ok := seen[it]; !ok {
					seen[it] = struct{}{}
					merged = append(merged, it)
				}
			}
			base = merged
		}
	}

	if len(base) > filterMaxCompletions {
		base = base[:filterMaxCompletions]
	}

	var hints []string
	if isTShark {
		hints = make([]string, len(base))
		for i, item := range base {
			hints[i] = tf.LookupTypeLabel(item)
		}
	}
	return base, hints
}

func (f *FilterBar) openRecentOrOperatorSuggestions() {
	if strings.TrimSpace(f.Text) == "" {
		recents := profiles.ConfStringSlice("main.recent-filters", nil)
		if len(recents) == 0 {
			return
		}
		if len(recents) > filterMaxCompletions {
			recents = recents[:filterMaxCompletions]
		}
		hints := make([]string, len(recents))
		for i := range recents {
			hints[i] = "RECENT"
		}
		f.Completions = recents
		f.CompHints = hints
		f.TokenStart = 0
		f.TokenEnd = len(f.Text)
		f.CompIdx = 0
		f.CompOffset = 0
		return
	}

	if f.Cursor > 0 && f.Cursor <= len(f.Text) && f.Text[f.Cursor-1] == ' ' {
		ops := []string{"==", "!=", "&&", "||", "contains", "matches", ">", "<", ">=", "<="}
		hints := make([]string, len(ops))
		for i := range ops {
			hints[i] = "OP"
		}
		f.Completions = ops
		f.CompHints = hints
		f.TokenStart = f.Cursor
		f.TokenEnd = f.Cursor
		f.CompIdx = 0
		f.CompOffset = 0
	}
}

func (f *FilterBar) HandleValidation(msg filterValidatedMsg) (submitNow bool, errText string) {
	if msg.gen != f.Gen || msg.text != f.Text {
		return false, ""
	}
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
	f.CompHints = msg.hints
	f.CompIdx = -1
	f.CompOffset = 0
}

func (f *FilterBar) clampCompOffset(maxVis int) {
	if maxVis < 1 {
		maxVis = 1
	}
	if len(f.Completions) == 0 {
		f.CompIdx = -1
		f.CompOffset = 0
		return
	}
	if f.CompIdx < 0 {
		f.CompOffset = 0
		return
	}
	if f.CompIdx >= len(f.Completions) {
		f.CompIdx = len(f.Completions) - 1
	}
	if f.CompIdx < f.CompOffset {
		f.CompOffset = f.CompIdx
	}
	if f.CompIdx >= f.CompOffset+maxVis {
		f.CompOffset = f.CompIdx - maxVis + 1
	}
	maxOff := len(f.Completions) - maxVis
	if maxOff < 0 {
		maxOff = 0
	}
	if f.CompOffset > maxOff {
		f.CompOffset = maxOff
	}
	if f.CompOffset < 0 {
		f.CompOffset = 0
	}
}

// HandleKey processes keys while the filter bar is focused.
// Returned applyNow is true when the caller should reload with Text;
// blur is true when focus should return to the packet list.
func (f *FilterBar) HandleKey(msg tea.KeyPressMsg) (cmd tea.Cmd, applyNow bool, blur bool, errText string) {
	key := msg.String()
	switch key {
	case "esc":
		if len(f.Completions) > 0 && f.CompIdx >= 0 {
			f.clearCompletions()
			return nil, false, false, ""
		}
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

	case "ctrl+r":
		prev := f.Text
		f.Text = ""
		f.Cursor = 0
		f.openRecentOrOperatorSuggestions()
		if len(f.Completions) == 0 {
			f.Text = prev
			f.Cursor = len(prev)
		}
		return nil, false, false, ""

	case "ctrl+space":
		if f.Text == "" {
			f.openRecentOrOperatorSuggestions()
			return nil, false, false, ""
		}
		return f.HandleDebounce(filterDebounceMsg{gen: f.Gen, text: f.Text}), false, false, ""

	case "down", "ctrl+n":
		if len(f.Completions) > 0 {
			f.CompIdx = (f.CompIdx + 1) % len(f.Completions)
			f.clampCompOffset(filterDropdownMaxVisible)
		} else {
			f.openRecentOrOperatorSuggestions()
		}
		return nil, false, false, ""

	case "up", "ctrl+p":
		if len(f.Completions) > 0 {
			if f.CompIdx <= 0 {
				f.CompIdx = len(f.Completions) - 1
			} else {
				f.CompIdx--
			}
			f.clampCompOffset(filterDropdownMaxVisible)
		}
		return nil, false, false, ""

	case "pgdown":
		if len(f.Completions) > 0 {
			if f.CompIdx < 0 {
				f.CompIdx = 0
			} else {
				f.CompIdx = min(len(f.Completions)-1, f.CompIdx+filterDropdownMaxVisible/2)
			}
			f.clampCompOffset(filterDropdownMaxVisible)
		}
		return nil, false, false, ""

	case "pgup":
		if len(f.Completions) > 0 {
			if f.CompIdx > 0 {
				f.CompIdx = max(0, f.CompIdx-filterDropdownMaxVisible/2)
			}
			f.clampCompOffset(filterDropdownMaxVisible)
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

// Render renders the display filter input line with default palette.
func (f *FilterBar) Render(width int, focused bool) string {
	return f.RenderThemed(width, focused, DefaultTheme(true))
}

// RenderThemed renders the display filter input line using the active ThemePalette.
func (f *FilterBar) RenderThemed(width int, focused bool, pal ThemePalette) string {
	if width <= 0 {
		return ""
	}

	var badge string
	var badgeStyle lipgloss.Style
	switch f.Status {
	case FilterEmpty:
		badge = "all"
		badgeStyle = pal.FilterEmpty
	case FilterChecking:
		badge = "checking..."
		badgeStyle = pal.FilterChecking
	case FilterValid:
		if f.Text != f.Applied {
			badge = "valid*"
		} else {
			badge = "valid"
		}
		badgeStyle = pal.FilterValid
	case FilterInvalid:
		badge = "invalid"
		badgeStyle = pal.FilterInvalid
	}

	prefix := "Filter (/): "
	if focused {
		prefix = "Filter [edit]: "
	}
	suffix := " [" + badge + "] "

	prefixW := runewidth.StringWidth(prefix)
	suffixW := runewidth.StringWidth(suffix)
	avail := width - prefixW - suffixW
	if avail < 6 {
		avail = 6
	}

	displayText := f.Text
	if displayText == "" && !focused {
		displayText = "(press / to filter; Down/Ctrl+R recents)"
	}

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
		curStyle := pal.ListRowFocus
		textRendered = before + curStyle.Render(curCh) + after + strings.Repeat(" ", padAfter)
	} else {
		if f.Text == "" {
			textRendered = pal.TreeMarker.Render(padRightPlain(displayText, avail))
		} else {
			textRendered = padRightPlain(displayText, avail)
		}
	}

	labelStyle := pal.Title
	if focused {
		labelStyle = pal.TitleFocus
	}

	line := labelStyle.Render(prefix) + textRendered + badgeStyle.Render(suffix)
	return lipgloss.NewStyle().MaxWidth(width).Inline(true).Render(line)
}

// DropdownRect computes the screen rectangle for the floating suggestions dropdown.
func (f *FilterBar) DropdownRect(totalW, totalH int) PaneRect {
	if len(f.Completions) == 0 || totalW < 20 || totalH < 8 {
		return PaneRect{}
	}
	maxVis := clampInt(totalH-6, 4, filterDropdownMaxVisible)
	visCount := min(len(f.Completions), maxVis)

	maxItemW := 24
	for i, item := range f.Completions {
		w := runewidth.StringWidth(item) + 2
		if i < len(f.CompHints) && f.CompHints[i] != "" {
			w += runewidth.StringWidth(f.CompHints[i]) + 3
		}
		if w > maxItemW {
			maxItemW = w
		}
	}
	boxW := clampInt(maxItemW+4, 34, min(66, totalW-2))
	boxH := visCount + 2

	startX := runewidth.StringWidth("Filter [edit]: ")
	if f.TokenStart > 0 && f.TokenStart <= len(f.Text) {
		startX += runewidth.StringWidth(f.Text[:f.TokenStart])
	}
	if startX+boxW > totalW {
		startX = totalW - boxW
	}
	if startX < 0 {
		startX = 0
	}
	return PaneRect{X: startX, Y: 2, W: boxW, H: boxH}
}

// RenderDropdown renders a vertical floating completions menu with type hints and scroll indicator.
func (f *FilterBar) RenderDropdown(totalW, totalH int, pal ThemePalette) string {
	rect := f.DropdownRect(totalW, totalH)
	if rect.W == 0 || rect.H == 0 {
		return ""
	}
	visCount := rect.BodyHeight()
	f.clampCompOffset(visCount)

	pos := 1
	if f.CompIdx >= 0 {
		pos = f.CompIdx + 1
	}
	title := fmt.Sprintf(" Suggestions (%d/%d) ", pos, len(f.Completions))
	footer := ""
	if len(f.Completions) > visCount {
		footer = " Tab/Enter: accept | Up/Down "
	}
	return renderPopupListBox(rect, title, footer, f.Completions, f.CompHints, f.CompIdx, f.CompOffset, 0, pal)
}

// RenderCompletions keeps backwards-compatible access for callers expecting the compact strip.
func (f *FilterBar) RenderCompletions(width int) string {
	if len(f.Completions) == 0 || width <= 0 {
		return ""
	}
	return f.RenderDropdown(width, 20, DefaultTheme(true))
}

// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/0x0FACED/termshark/v2/pkg/fields"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/pdmltree"
	"github.com/stretchr/testify/require"
)

//======================================================================

type fakeValidator struct {
	mu      sync.Mutex
	results map[string]bool
	valid   fields.ValidateCallback
	invalid fields.ValidateCallback
	killed  fields.ValidateCallback
	empty   fields.ValidateCallback
	kills   atomic.Int32
}

func (v *fakeValidator) SetValid(cb fields.ValidateCallback)   { v.valid = cb }
func (v *fakeValidator) SetInvalid(cb fields.ValidateCallback) { v.invalid = cb }
func (v *fakeValidator) SetKilled(cb fields.ValidateCallback)  { v.killed = cb }
func (v *fakeValidator) SetEmpty(cb fields.ValidateCallback)   { v.empty = cb }
func (v *fakeValidator) Kill() (bool, error)              { v.kills.Add(1); return true, nil }
func (v *fakeValidator) Validate(filter string) {
	if filter == "" {
		if v.empty != nil {
			v.empty.Call(filter)
		}
		return
	}
	v.mu.Lock()
	ok := v.results[filter]
	v.mu.Unlock()
	if ok {
		if v.valid != nil {
			v.valid.Call(filter)
		}
	} else if v.invalid != nil {
		v.invalid.Call(filter)
	}
}

type fakeCompleter struct {
	items []string
}

func (c fakeCompleter) Completions(prefix string, cb fields.PrefixCompleterCallback) {
	var out []string
	for _, it := range c.items {
		if len(prefix) == 0 || len(it) >= len(prefix) && it[:len(prefix)] == prefix {
			out = append(out, it)
		}
	}
	cb.Call(out)
}

func TestFilterBarCompletionStaleGuardAndSubmit(t *testing.T) {
	val := &fakeValidator{
		results: map[string]bool{
			"ip && tcp.port": true,
			"badfilter":      false,
		},
	}
	comp := fakeCompleter{items: []string{"tcp.port", "tcp.srcport", "tcp.dstport", "udp.port"}}

	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "cap.pcap",
		Validator:   val,
		Completer:   comp,
	})
	defer m.Close()

	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	// Focus Filter via '/'.
	m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	require.Equal(t, PaneFilter, m.ActivePane)

	// Type "ip && tcp.".
	for _, r := range "ip && tcp." {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	genBefore := m.Filter.Gen
	require.Equal(t, FilterChecking, m.Filter.Status)

	// Stale validation / completion from an older generation must be ignored.
	m.Update(filterValidatedMsg{gen: genBefore - 1, text: "ip && tcp", status: FilterValid})
	require.Equal(t, FilterChecking, m.Filter.Status)
	m.Update(filterCompletionsMsg{gen: genBefore - 1, tokenStart: 6, tokenEnd: 9, items: []string{"wrong"}})
	require.Empty(t, m.Filter.Completions)

	// Run debounce -> completion & validation commands.
	debCmd := m.Filter.HandleDebounce(filterDebounceMsg{gen: genBefore, text: m.Filter.Text})
	require.NotNil(t, debCmd)
	batch := debCmd().(tea.BatchMsg)
	for _, subCmd := range batch {
		if subCmd != nil {
			m.Update(subCmd())
		}
	}
	require.Equal(t, []string{"tcp.port", "tcp.srcport", "tcp.dstport"}, m.Filter.Completions)

	// Verify dimensions remain exact with Filter completions + Search bar open.
	m.Search.Open = true
	v := m.View()
	require.Equal(t, 100, lipgloss.Width(v.Content))
	require.Equal(t, 30, lipgloss.Height(v.Content))
	m.Search.Open = false

	// Accept "tcp.port" with Tab.
	m.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	require.Equal(t, "ip && tcp.port", m.Filter.Text)
	require.Equal(t, len("ip && tcp.port"), m.Filter.Cursor)

	// Pressing Enter while Checking queues PendingSubmit; Valid triggers submit + blurs.
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.True(t, m.Filter.PendingSubmit)
	m.Update(filterValidatedMsg{gen: m.Filter.Gen, text: "ip && tcp.port", status: FilterValid})
	require.False(t, m.Filter.PendingSubmit)
	require.Equal(t, PaneList, m.ActivePane)

	// Invalid filter shows error banner and rejects Enter.
	m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	m.Update(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	for _, r := range "badfilter" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(filterValidatedMsg{gen: m.Filter.Gen, text: "badfilter", status: FilterInvalid})
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, PaneFilter, m.ActivePane)
	require.Contains(t, m.ErrorText, "Invalid filter: badfilter")
}

func TestFilterDropdownScrollMouseRecentsAndOperators(t *testing.T) {
	setupIsolatedXDG(t)
	require.NoError(t, profiles.SetConfErr("main.recent-filters", []string{"tcp.port == 443", "dns"}))

	var items []string
	for i := 0; i < 16; i++ {
		items = append(items, "tcp.opt_"+string(rune('a'+i)))
	}
	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "drop.pcap",
		Completer:   fakeCompleter{items: items},
		Validator:   &fakeValidator{results: map[string]bool{}},
	})
	defer m.Close()
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})

	// Empty filter + Down -> opens Recent Filters dropdown.
	m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	require.Equal(t, []string{"tcp.port == 443", "dns"}, m.Filter.Completions)
	require.Equal(t, []string{"RECENT", "RECENT"}, m.Filter.CompHints)

	// Clear, type "tcp.", load 16 suggestions -> dropdown scrolls cleanly & mouse click accepts item.
	m.Update(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	for _, r := range "tcp." {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	deb := m.Filter.HandleDebounce(filterDebounceMsg{gen: m.Filter.Gen, text: m.Filter.Text})
	for _, sc := range deb().(tea.BatchMsg) {
		if sc != nil {
			m.Update(sc())
		}
	}
	require.Len(t, m.Filter.Completions, 16)

	// Navigate past 10 visible items -> CompOffset scrolls down.
	for i := 0; i < 12; i++ {
		m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	}
	require.Equal(t, 11, m.Filter.CompIdx)
	require.Greater(t, m.Filter.CompOffset, 0)

	// Mouse click on row 0 inside dropdown accepts Completions[CompOffset].
	rect := m.Filter.DropdownRect(100, 30)
	expected := m.Filter.Completions[m.Filter.CompOffset]
	m.Update(tea.MouseClickMsg{X: rect.X + 2, Y: rect.Y + 1, Button: tea.MouseLeft})
	require.Equal(t, expected, m.Filter.Text)

	// Trailing space + Down offers operators ("OP").
	m.Update(tea.KeyPressMsg{Code: ' ', Text: " "})
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	require.Contains(t, m.Filter.Completions, "==")
	require.Contains(t, m.Filter.CompHints, "OP")
}

func TestSortingPreservesPacketIdentityAndDetailsSync(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("XDG_DATA_HOME", home)

	workers, opsCh := setupTrackerOps(t, 16)

	cmds := &mockLoaderCmds{
		psmlXML: `<psml>` +
			`<structure><section>No.</section><section>Info</section></structure>` +
			`<packet><section>1</section><section>ZZZ First</section></packet>` +
			`<packet><section>2</section><section>AAA Second</section></packet>` +
			`</psml>`,
		pdmlXML: samplePDMLTwoPackets,
		hexDump: "0000  45 00 01 bb  E...\n\n0000  45 80 00 35  E..5\n\n",
	}

	m := NewModel(context.Background(), RunOptions{
		PcapFile: "sort.pcap",
		Cmds:     cmds,
		Opts:     pcap.Options{Tracker: workers},
		OpsChan:  opsCh,
	})
	defer m.Close()

	// Populate PSML + PDML/Hex synchronously through table + cache test helpers.
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Table = PacketTable{
		Headers:   []string{"Info"},
		Rows:      [][]string{{"ZZZ First"}, {"AAA Second"}},
		FrameNums: []int{1, 2},
		Selected:  0,
		SortCol:   -1,
	}

	// Verify sorting ascending puts "AAA Second" (origRow 1, frame 2) at visual row 0,
	// while keeping cursor selected on "ZZZ First" (origRow 0, frame 1) at visual row 1!
	m.Table.ToggleSort(10)
	require.Equal(t, 0, m.Table.SortCol)
	require.True(t, m.Table.SortAsc)
	require.Equal(t, []int{1, 0}, m.Table.Order)
	require.Equal(t, 1, m.Table.Selected)
	require.Equal(t, 0, m.Table.OriginalRow(m.Table.Selected))
	require.Equal(t, 1, m.Table.SelectedFrame())

	// Move up to visual row 0 -> must select PSML row 1 (frame 2).
	require.True(t, m.Table.Move(-1, 10))
	require.Equal(t, 0, m.Table.Selected)
	require.Equal(t, 1, m.Table.OriginalRow(0))
	require.Equal(t, 2, m.Table.SelectedFrame())

	// Sort descending -> restores visual row 0 to "ZZZ First" while keeping focus on frame 2 at row 1.
	m.Table.ToggleSort(10)
	require.False(t, m.Table.SortAsc)
	require.Equal(t, []int{0, 1}, m.Table.Order)
	require.Equal(t, 1, m.Table.Selected)
	require.Equal(t, 2, m.Table.SelectedFrame())
}

func TestSearchTargetsListTreeAndHex(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("XDG_DATA_HOME", home)

	workers, opsCh := setupTrackerOps(t, 16)

	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "search.pcap",
		Cmds:        &mockLoaderCmds{},
		Opts:        pcap.Options{Tracker: workers},
		OpsChan:     opsCh,
	})
	defer m.Close()
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})

	// Seed PSML table + PDML/Pcap cache directly for fast deterministic search testing.
	m.Table = PacketTable{
		Headers:   []string{"Info"},
		Rows:      [][]string{{"Client Hello"}, {"Server DNS Reply"}},
		FrameNums: []int{10, 20},
		SortCol:   -1,
	}
	pkt0 := pdmltree.DecodePacket([]byte(singlePacketPDML("64", "tcp", "TCP", "443")))
	pkt1 := pdmltree.DecodePacket([]byte(singlePacketPDML("128", "udp", "UDP", "53")))
	m.Loader.PacketCache.Add(0, pcap.CacheEntry{
		Pdml: []pcap.PdmlEntry{
			pcap.PdmlPacket{Content: []byte(pkt0.Content)},
			pcap.PdmlPacket{Content: []byte(pkt1.Content)},
		},
		Pcap: [][]byte{
			{0x45, 0x00, 0x01, 0xbb},
			{0x45, 0x80, 0x00, 0x35},
		},
		PdmlComplete: true,
		PcapComplete: true,
	})
	m.syncSelectedDetails()
	require.Equal(t, 0, m.Table.Selected)

	// 1) List search via Ctrl+F -> find "DNS Reply" -> selects row 1 (frame 20).
	m.Update(tea.KeyPressMsg{Code: 'f', Mod: tea.ModCtrl})
	require.Equal(t, PaneSearch, m.ActivePane)
	for _, r := range "DNS Reply" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, 1, m.Table.Selected)
	require.Equal(t, 20, m.Table.SelectedFrame())

	// 2) Tree search -> find "443" back on packet 0, expands tcp and selects tcp.srcport!
	m.Search.Open = true
	m.ActivePane = PaneSearch
	m.Search.Target = SearchTargetTree
	m.Search.Query = "443"
	m.Search.Cursor = len("443")
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, 0, m.Table.Selected)
	require.Equal(t, PaneTree, m.ActivePane)
	selNode, ok := m.Tree.Selected()
	require.True(t, ok)
	require.Equal(t, "tcp.srcport", selNode.Node.Name)

	// 3) Hex search -> find "80 00" -> jumps to packet 1, byte offset 1!
	m.Search.Open = true
	m.ActivePane = PaneSearch
	m.Search.Target = SearchTargetHex
	m.Search.Query = "80 00"
	m.Search.Cursor = len("80 00")
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, 1, m.Table.Selected)
	require.Equal(t, PaneHex, m.ActivePane)
	require.Equal(t, 1, m.Hex.Cursor)
}

func newUITestModel(t *testing.T) *Model {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("XDG_DATA_HOME", home)
	return NewModel(context.Background(), RunOptions{
		SourceLabel: "test.pcap",
		DarkMode:    true,
	})
}

func TestFilterDropdownLineWidthsAndOverlayAlignment(t *testing.T) {
	w, h := 90, 26
	fb := NewFilterBar("", nil, nil)
	fb.Text = "ip."
	fb.Cursor = len(fb.Text)
	fb.Completions = []string{
		"ip.geoip.lon", "ip.geoip.org", "ip.geoip.src_asnum", "ip.geoip.src_city",
		"ip.geoip.src_country", "ip.geoip.src_country_iso", "ip.geoip.src_lat",
		"ip.geoip.src_lon", "ip.geoip.src_org", "ip.geoip.src_summary",
		"ip.addr", "ip.dst",
	}
	fb.CompHints = []string{
		"FLOAT", "STRING", "UINT32", "STRING",
		"STRING", "STRING", "FLOAT",
		"FLOAT", "STRING", "STRING",
		"IPv4", "IPv4",
	}
	fb.CompIdx = 0

	rect := fb.DropdownRect(w, h)
	popup := fb.RenderDropdown(w, h, DefaultTheme(true))
	require.Contains(t, popup, "FLOAT")
	require.Contains(t, popup, "Suggestions (1/12)")

	pLines := strings.Split(popup, "\n")
	require.Equal(t, rect.H, len(pLines))
	for i, line := range pLines {
		require.Equal(t, rect.W, lipgloss.Width(line), "dropdown line %d width mismatch", i)
	}

	m := newUITestModel(t)
	m.Width = w
	m.Height = h
	m.ActivePane = PaneFilter
	m.Filter = fb

	view := m.View().Content
	vLines := strings.Split(view, "\n")
	require.Equal(t, h, len(vLines))
	for i, line := range vLines {
		require.Equal(t, w, lipgloss.Width(line), "composited view line %d width mismatch", i)
	}
}

func TestQuitConfirmationAndVimImmediateQuit(t *testing.T) {
	// q opens Quit confirmation modal; Cancel/Esc keeps running; Enter on Ok quits.
	m := newUITestModel(t)
	m.psmlLoading = false
	_, _ = m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	require.Equal(t, ModalConfirm, m.Modal)
	require.Equal(t, "Quit", m.Confirm.Title)
	require.Equal(t, "Do you want to quit?", m.Confirm.Message)
	require.Equal(t, []string{"Ok", "Cancel"}, m.Confirm.Buttons)
	require.Equal(t, 0, m.Confirm.Selected)

	// Move to Cancel -> press Enter -> closes modal and stays running.
	m.Update(tea.KeyPressMsg{Code: tea.KeyRight})
	require.Equal(t, 1, m.Confirm.Selected)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalNone, m.Modal)

	// Q also opens Quit confirmation modal; Enter confirms Ok -> tea.Quit.
	m.Update(tea.KeyPressMsg{Code: 'Q', Text: "Q"})
	require.Equal(t, ModalConfirm, m.Modal)
	_, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.NotNil(t, cmd)
	_, isQuit := cmd().(tea.QuitMsg)
	require.True(t, isQuit)

	// :q opens Quit confirmation modal instead of quitting directly.
	m2 := newUITestModel(t)
	m2.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "q" {
		m2.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m2.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalConfirm, m2.Modal)
	require.Equal(t, "Do you want to quit?", m2.Confirm.Message)

	// :q! quits immediately without modal.
	m2.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	m2.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "q!" {
		m2.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	_, cmd = m2.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.NotNil(t, cmd)
	_, isQuit = cmd().(tea.QuitMsg)
	require.True(t, isQuit)

	// ZZ quits immediately without modal.
	m3 := newUITestModel(t)
	m3.Update(tea.KeyPressMsg{Code: 'Z', Text: "Z"})
	require.Equal(t, ModalNone, m3.Modal)
	_, cmd = m3.Update(tea.KeyPressMsg{Code: 'Z', Text: "Z"})
	require.NotNil(t, cmd)
	_, isQuit = cmd().(tea.QuitMsg)
	require.True(t, isQuit)
}

func TestCommandPalettePopupFilteringAndExecution(t *testing.T) {
	m := newUITestModel(t)
	m.Width = 100
	m.Height = 30

	// Opening `:` renders floating Command Palette with descriptions without shifting pane layout.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	require.True(t, m.Minibuffer.Open)
	require.NotEmpty(t, m.Minibuffer.Completions)
	require.Equal(t, len(m.Minibuffer.Completions), len(m.Minibuffer.CompDescs))

	view := m.View().Content
	require.Contains(t, view, "Command Palette")
	require.Contains(t, view, "Configure visible packet list columns")

	// Navigating Down selects index 0, and Up from index 0 wraps around to the last item.
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	require.Equal(t, 0, m.Minibuffer.CompIdx)
	m.Update(tea.KeyPressMsg{Code: tea.KeyUp})
	require.Equal(t, len(m.Minibuffer.Completions)-1, m.Minibuffer.CompIdx)
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	require.Equal(t, 0, m.Minibuffer.CompIdx)
	m.Update(tea.KeyPressMsg{Code: 'n', Mod: tea.ModCtrl}) // 1
	m.Update(tea.KeyPressMsg{Code: 'p', Mod: tea.ModCtrl}) // 0
	m.Update(tea.KeyPressMsg{Code: 'p', Mod: tea.ModCtrl}) // wraps back to last
	require.Equal(t, len(m.Minibuffer.Completions)-1, m.Minibuffer.CompIdx)

	// Exact cell width on every line of the rendered palette and composited view.
	palRect := m.Minibuffer.PaletteRect(m.Width, m.Height)
	palBox := m.Minibuffer.RenderPalette(m.Width, m.Height, m.Theme)
	for i, line := range strings.Split(palBox, "\n") {
		require.Equal(t, palRect.W, lipgloss.Width(line), "palette line %d width mismatch", i)
	}
	for i, line := range strings.Split(view, "\n") {
		require.Equal(t, m.Width, lipgloss.Width(line), "palette view line %d width mismatch", i)
	}

	// Filtering `th` matches `theme`, and selecting a command needing args advances to argument palette.
	m.Update(tea.KeyPressMsg{Code: 't', Text: "t"})
	m.Update(tea.KeyPressMsg{Code: 'h', Text: "h"})
	require.Contains(t, m.Minibuffer.Completions, "theme")
	m.Update(tea.KeyPressMsg{Code: 'n', Mod: tea.ModCtrl})
	require.Equal(t, 0, m.Minibuffer.CompIdx)
	require.Equal(t, "theme", m.Minibuffer.Completions[0])

	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.True(t, m.Minibuffer.Open)
	require.Equal(t, "theme ", m.Minibuffer.Text)
	require.NotEmpty(t, m.Minibuffer.Completions)
	require.Contains(t, m.View().Content, "Arguments (")
}

func TestSuppressTSharkErrorsHidesTransientPdmlBanner(t *testing.T) {
	setupIsolatedXDG(t)
	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "live.pcap",
		DarkMode:    true,
	})
	defer m.Close()

	// Default suppress-tshark-errors=true suppresses transient PDML errors (e.g. exit status 14 on growing live pcaps).
	m.handleLoaderEvent(loaderEventMsg{
		kind: eventError,
		code: pcap.PdmlCode,
		err:  pcap.CommandError{Command: "tshark -T pdml", Stderr: "Running as user \"root\""},
	})
	require.Empty(t, m.ErrorText)
	require.Equal(t, "Error loading PDML details.", m.Tree.Message)

	// Interface errors (IfaceCode) always surface so capture permission/device errors are visible.
	m.handleLoaderEvent(loaderEventMsg{
		kind: eventError,
		code: pcap.IfaceCode,
		err:  pcap.CommandError{Command: "dumpcap -i wlan0", Stderr: "No such device"},
	})
	require.Contains(t, m.ErrorText, "dumpcap -i wlan0")

	// With suppress-tshark-errors=false, PDML errors also surface in ErrorText.
	m.ErrorText = ""
	require.NoError(t, profiles.SetConfErr("main.suppress-tshark-errors", false))
	m.handleLoaderEvent(loaderEventMsg{
		kind: eventError,
		code: pcap.PdmlCode,
		err:  pcap.CommandError{Command: "tshark -T pdml", Stderr: "short read"},
	})
	require.Contains(t, m.ErrorText, "tshark -T pdml")
}

func TestFooterShowsAutoscrollStateAndToggleKey(t *testing.T) {
	setupIsolatedXDG(t)
	m := NewModel(context.Background(), RunOptions{
		IfaceSources: []pcap.PacketSource{pcap.InterfaceSource{Iface: "wlan0"}},
		AutoScroll:   true,
		DarkMode:     true,
	})
	defer m.Close()
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 24})
	require.Contains(t, m.View().Content, "a: Autoscroll: on")

	m.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	require.False(t, m.Table.AutoScroll)
	require.Contains(t, m.View().Content, "a: Autoscroll: off")
}

func TestSetCopyCommandPresetsAndOsc52(t *testing.T) {
	setupIsolatedXDG(t)
	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "clip.pcap",
		DarkMode:    true,
	})
	defer m.Close()

	// Palette suggests copy-command presets under `:set copy-command `.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "set copy-command " {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	require.Contains(t, m.Minibuffer.Completions, "wl-copy")
	require.Contains(t, m.Minibuffer.Completions, "osc52")
	require.Contains(t, m.Minibuffer.Completions, "auto")

	// `:set copy-command wl-copy` saves ["wl-copy"].
	for _, r := range "wl-copy" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, []string{"wl-copy"}, profiles.ConfStringSlice("main.copy-command", nil))

	// `:set copy-command xsel -i -p` saves custom multi-arg command.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "set copy-command xsel -i -p" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, []string{"xsel", "-i", "-p"}, profiles.ConfStringSlice("main.copy-command", nil))

	// `:set copy-command osc52` uses Bubble Tea OSC52 command in Copy Mode.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "set copy-command osc52" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	cmd := m.executeCopyChoiceCmd(CopyChoice{Name: "Row", Value: "hello"})
	require.NotNil(t, cmd)

	// `:set copy-command auto` clears explicit override.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "set copy-command auto" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Empty(t, profiles.ConfStringSlice("main.copy-command", nil))
	require.Contains(t, m.StatusText, "auto")

	// `:set copy-command` without value displays current effective copy command.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "set copy-command" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Contains(t, m.StatusText, "Copy command: auto")
}

func TestCopyModeVisualLineRangeSelectionInPacketList(t *testing.T) {
	setupIsolatedXDG(t)

	var copiedPayload string
	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "range.pcap",
		DarkMode:    true,
		CopyExec: func(_ context.Context, _ []string, payload string, _ time.Duration) error {
			copiedPayload = payload
			return nil
		},
	})
	m.Loader = nil
	defer m.Close()
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 24})
	m.Table = PacketTable{
		Headers:   []string{"No.", "Info"},
		Rows:      [][]string{{"1", "One"}, {"2", "Two"}, {"3", "Three"}, {"4", "Four"}},
		FrameNums: []int{10, 20, 30, 40},
		Selected:  1,
		SortCol:   -1,
	}

	// Start Copy Mode on row 1 ("Two"), extend down twice to select rows 1..3 (3 packets).
	m.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	require.True(t, m.CopyMode.Active)
	require.Equal(t, 1, m.CopyMode.Anchor)

	m.Update(tea.KeyPressMsg{Code: 'j', Text: "j"})
	m.Update(tea.KeyPressMsg{Code: 'j', Text: "j"})
	lo, hi, all := m.listCopyRange()
	require.False(t, all)
	require.Equal(t, 1, lo)
	require.Equal(t, 3, hi)
	require.Contains(t, m.View().Content, "[COPY:3 rows]")

	// Swap anchor with 'o', extend up by 1 to select rows 0..3? Wait: cursor was at 3, anchor at 1 -> swap puts cursor at 1, anchor at 3; moving k selects 0..3 -> j returns 1..3.
	m.Update(tea.KeyPressMsg{Code: 'o', Text: "o"})
	require.Equal(t, 3, m.CopyMode.Anchor)
	require.Equal(t, 1, m.Table.Selected)
	m.Update(tea.KeyPressMsg{Code: 'j', Text: "j"}) // selects rows 2..3 (exactly 2 packets: Three & Four)
	lo, hi, all = m.listCopyRange()
	require.False(t, all)
	require.Equal(t, 2, lo)
	require.Equal(t, 3, hi)

	_, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.NotNil(t, cmd)
	m.Update(cmd())
	require.Equal(t, "3\tThree\n4\tFour", copiedPayload)
	require.False(t, m.CopyMode.Active)

	// Clicking row in Copy Mode updates end of range without losing anchor; 'a' toggles ALL.
	m.Table.Selected = 0
	m.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	m.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	_, _, all = m.listCopyRange()
	require.True(t, all)
	require.Contains(t, m.View().Content, "[COPY:ALL 4]")

	m.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	_, _, all = m.listCopyRange()
	require.False(t, all)
}

// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/pdmltree"
	"github.com/0x0FACED/termshark/v2/pkg/shark"
	"github.com/0x0FACED/termshark/v2/pkg/summary"
	"github.com/stretchr/testify/require"
)

func setupIsolatedXDG(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	cfgDir := filepath.Join(home, "config", "termshark")
	require.NoError(t, os.MkdirAll(filepath.Join(cfgDir, "profiles"), 0o755))
	require.NoError(t, profiles.Use("default"))
	require.NoError(t, profiles.ReadDefaultConfig(cfgDir))
	_ = profiles.SetConfErr("main.key-mappings", []string{})
	return home
}

func TestThemeLoadingAndMinibufferThemeCommands(t *testing.T) {
	setupIsolatedXDG(t)

	avail := AvailableThemes([]string{"256", "16"})
	require.Contains(t, avail, "dracula")
	require.Contains(t, avail, "solarized")
	require.Contains(t, avail, "default")

	popular := []struct {
		name      string
		darkFocus string
	}{
		{"catppuccin", "#89b4fa"},
		{"gruvbox", "#83a598"},
		{"kanagawa", "#7e9cd8"},
		{"monokai", "#66d9ef"},
		{"nord", "#88c0d0"},
		{"onedark", "#61afef"},
		{"rose-pine", "#9ccfd8"},
		{"tokyo-night", "#7aa2f7"},
	}
	for _, tc := range popular {
		require.Contains(t, avail, tc.name)

		darkPal, err := LoadTheme(tc.name, true, "truecolor")
		require.NoError(t, err, "dark load %s", tc.name)
		require.Equal(t, tc.name, darkPal.Name)
		require.Equal(t, lipgloss.Color(tc.darkFocus), darkPal.BorderFocus, "canonical border-focus for %s", tc.name)
		require.NotNil(t, darkPal.Header.GetBackground())
		require.NotNil(t, darkPal.FilterMenu.GetBackground())
		require.NotNil(t, darkPal.DialogButtonSel.GetBackground())

		lightPal, err := LoadTheme(tc.name, false, "truecolor")
		require.NoError(t, err, "light load %s", tc.name)
		require.Equal(t, tc.name, lightPal.Name)
		require.False(t, lightPal.DarkMode)
		require.NotEqual(t, darkPal.FilterMenu.GetBackground(), lightPal.FilterMenu.GetBackground(), "distinct light/dark bg for %s", tc.name)
	}

	pal, err := LoadTheme("dracula", true, "truecolor")
	require.NoError(t, err)
	require.Equal(t, "dracula", pal.Name)

	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "theme.pcap",
		DarkMode:    true,
	})
	defer m.Close()
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})

	// :theme solarized
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	require.True(t, m.Minibuffer.Open)
	for _, r := range "theme solarized" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.False(t, m.Minibuffer.Open)
	require.Equal(t, "solarized", m.Theme.Name)
	require.Equal(t, "solarized", profiles.ConfString("main.theme-truecolor", ""))

	// :set dark-mode off -> reloads theme in light mode
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "set dark-mode off" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.False(t, m.opts.DarkMode)
	require.False(t, m.Theme.DarkMode)

	// :no-theme -> resets back to default theme
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "no-theme" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, "default", m.Theme.Name)
	require.Empty(t, profiles.ConfString("main.theme-truecolor", ""))
}

func TestLayoutsZoomResizeAndMouseInteractions(t *testing.T) {
	setupIsolatedXDG(t)

	var workers sync.WaitGroup
	oldWG, oldSummaryWG, oldOps := pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 16)
	pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = &workers, &workers, opsCh
	t.Cleanup(func() {
		workers.Wait()
		pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = oldWG, oldSummaryWG, oldOps
	})

	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "layout.pcap",
		Cmds:        &mockLoaderCmds{},
		OpsChan:     opsCh,
	})
	defer m.Close()
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 32})

	m.Table = PacketTable{
		Headers:   []string{"No.", "Info"},
		Rows:      [][]string{{"1", "First"}, {"2", "Second"}, {"3", "Third"}},
		FrameNums: []int{1, 2, 3},
		SortCol:   -1,
	}
	pkt := pdmltree.DecodePacket([]byte(singlePacketPDML("64", "tcp", "TCP", "443")))
	m.Tree.SetPacket(pkt)
	m.Hex.SetPacket([]byte{
		0x45, 0x00, 0x00, 0x28, 0xaa, 0xbb, 0xcc, 0xdd,
		0x40, 0x06, 0x11, 0x22, 0xc0, 0xa8, 0x01, 0x01,
		0xde, 0xad, 0xbe, 0xef,
	}, m.Tree.CurrentLayers(), 8)

	// Cycle all 3 layouts with '|' and check exact rendered geometry.
	for _, expected := range []LayoutMode{LayoutAlt1, LayoutAlt2, LayoutMain} {
		m.Update(tea.KeyPressMsg{Code: '|', Text: "|"})
		require.Equal(t, expected, m.Layout)
		v := m.View()
		require.Equal(t, 100, lipgloss.Width(v.Content))
		require.Equal(t, 32, lipgloss.Height(v.Content))
		require.Equal(t, tea.MouseModeCellMotion, v.MouseMode)
	}

	// Zoom active pane with '\' and restore.
	m.ActivePane = PaneTree
	m.Update(tea.KeyPressMsg{Code: '\\', Text: "\\"})
	require.True(t, m.Zoomed)
	v := m.View()
	require.Equal(t, 100, lipgloss.Width(v.Content))
	require.Equal(t, 32, lipgloss.Height(v.Content))
	m.Update(tea.KeyPressMsg{Code: '\\', Text: "\\"})
	require.False(t, m.Zoomed)

	// Resize splits and reset via Ctrl+W =.
	m.Update(tea.KeyPressMsg{Code: '+', Text: "+"})
	require.NotEqual(t, SplitOffsets{}, m.Splits)
	m.Update(tea.KeyPressMsg{Code: 'w', Mod: tea.ModCtrl})
	m.Update(tea.KeyPressMsg{Code: '=', Text: "="})
	require.Equal(t, SplitOffsets{}, m.Splits)

	// Mouse click on packet list row 2 (visual row 1) and hex byte offset 2.
	geo := m.layoutGeometry()
	// Row 0 of body is table header, row 1 is visual row 0, row 2 is visual row 1.
	m.Update(tea.MouseClickMsg{X: geo.List.X + 2, Y: geo.List.Y + 3, Button: tea.MouseLeft})
	require.Equal(t, PaneList, m.ActivePane)
	require.Equal(t, 1, m.Table.Selected)

	// Re-populate Hex pane for the newly selected row and click byte offset 2.
	m.Hex.SetPacket([]byte{
		0x45, 0x00, 0x00, 0x28, 0xaa, 0xbb, 0xcc, 0xdd,
		0x40, 0x06, 0x11, 0x22, 0xc0, 0xa8, 0x01, 0x01,
		0xde, 0xad, 0xbe, 0xef,
	}, m.Tree.CurrentLayers(), 8)
	// Hex click: byte 2 is at relX = 6 + 2*3 = 12, relY = 0 -> Y = geo.Hex.Y + 1.
	m.Update(tea.MouseClickMsg{X: geo.Hex.X + 13, Y: geo.Hex.Y + 1, Button: tea.MouseLeft})
	require.Equal(t, PaneHex, m.ActivePane)
	require.Equal(t, 2, m.Hex.Cursor)

	// Mouse wheel inside Hex scrolls viewport without changing cursor!
	prevCursor := m.Hex.Cursor
	m.Update(tea.MouseWheelMsg{X: geo.Hex.X + 4, Y: geo.Hex.Y + 1, Button: tea.MouseWheelDown})
	require.Equal(t, prevCursor, m.Hex.Cursor)
}

func TestMarksChordsAndKeyMappings(t *testing.T) {
	setupIsolatedXDG(t)

	var workers sync.WaitGroup
	oldWG, oldSummaryWG, oldOps := pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 16)
	pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = &workers, &workers, opsCh
	t.Cleanup(func() {
		workers.Wait()
		pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = oldWG, oldSummaryWG, oldOps
	})

	fileA := filepath.Join(t.TempDir(), "a.pcap")
	fileB := filepath.Join(t.TempDir(), "b.pcap")
	require.NoError(t, os.WriteFile(fileA, []byte("dummy"), 0o600))
	require.NoError(t, os.WriteFile(fileB, []byte("dummy"), 0o600))

	cmds := &mockLoaderCmds{
		psmlXML: `<psml><structure><section>No.</section><section>Info</section></structure>` +
			`<packet><section>1</section><section>Pkt 1</section></packet>` +
			`<packet><section>2</section><section>Pkt 2</section></packet>` +
			`<packet><section>3</section><section>Pkt 3</section></packet>` +
			`</psml>`,
		pdmlXML: samplePDMLTwoPackets,
		hexDump: "0000  45 00 01 bb  E...\n\n",
	}

	m := NewModel(context.Background(), RunOptions{
		PcapFile: fileA,
		Cmds:     cmds,
		OpsChan:  opsCh,
	})
	defer m.Close()
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Loader.PsmlLoader.PcapPsml = fileA
	m.Loader.PdmlLoader.PcapPdml = fileA
	m.Table = PacketTable{
		Headers:   []string{"Info"},
		Rows:      [][]string{{"Pkt 1"}, {"Pkt 2"}, {"Pkt 3"}},
		FrameNums: []int{10, 20, 30},
		Selected:  1,
		SortCol:   -1,
	}

	// Set local mark 'a' on frame 20, global mark 'A' on frame 20 in fileA.
	m.Update(tea.KeyPressMsg{Code: 'm', Text: "m"})
	m.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	m.Update(tea.KeyPressMsg{Code: 'm', Text: "m"})
	m.Update(tea.KeyPressMsg{Code: 'A', Text: "A"})
	require.Equal(t, 20, m.Marks.Local['a'].Pos)
	require.Equal(t, fileA, m.Marks.Global['A'].Filename)

	// Move to bottom (G), jump back to 'a' (' a), then '' jumps back to 30, then gg goes to top.
	m.Update(tea.KeyPressMsg{Code: 'G', Text: "G"})
	require.Equal(t, 30, m.Table.SelectedFrame())
	m.Update(tea.KeyPressMsg{Code: '\'', Text: "'"})
	m.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	require.Equal(t, 20, m.Table.SelectedFrame())
	m.Update(tea.KeyPressMsg{Code: '\'', Text: "'"})
	m.Update(tea.KeyPressMsg{Code: '\'', Text: "'"})
	require.Equal(t, 30, m.Table.SelectedFrame())
	m.Update(tea.KeyPressMsg{Code: 'g', Text: "g"})
	m.Update(tea.KeyPressMsg{Code: 'g', Text: "g"})
	require.Equal(t, 10, m.Table.SelectedFrame())

	// Switch to fileB, jump to global mark 'A' -> sets PendingJump and triggers loadPcapFileCmd.
	m.Loader.PdmlLoader.PcapPdml = fileB
	_, jumpCmd := m.Update(tea.KeyPressMsg{Code: '\'', Text: "'"})
	require.Nil(t, jumpCmd)
	_, jumpCmd = m.Update(tea.KeyPressMsg{Code: 'A', Text: "A"})
	require.NotNil(t, jumpCmd)
	require.NotNil(t, m.Marks.PendingJump)

	// Map <f1> to ZZ and verify F1 quits cleanly.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "map <f1> ZZ" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Len(t, m.KeyMaps, 1)

	_, f1Cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyF1})
	require.NotNil(t, f1Cmd)
	require.IsType(t, tea.Quit(), f1Cmd())
}

func TestCopyModeAndQuitPromptForUnsavedLiveCapture(t *testing.T) {
	setupIsolatedXDG(t)

	var copiedCmd []string
	var copiedPayload string
	var deleted bool
	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "eth0",
		OnCaptureDelete: func() {
			deleted = true
		},
		CopyExec: func(_ context.Context, cmd []string, payload string, _ time.Duration) error {
			copiedCmd = cmd
			copiedPayload = payload
			return nil
		},
	})
	defer m.Close()
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Table = PacketTable{
		Headers:   []string{"No.", "Info"},
		Rows:      [][]string{{"1", "SYN"}, {"2", "ACK"}},
		FrameNums: []int{1, 2},
		Selected:  0,
		SortCol:   -1,
	}
	pkt := pdmltree.DecodePacket([]byte(singlePacketPDML("64", "tcp", "TCP", "443")))
	m.Tree.SetPacket(pkt)
	m.Hex.SetPacket([]byte{0x45, 0x00, 0x01, 0xbb}, m.Tree.CurrentLayers(), 8)

	// Copy Mode in Packet List (single choice -> direct copy).
	m.ActivePane = PaneList
	m.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	require.True(t, m.CopyMode.Active)
	_, copyCmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.NotNil(t, copyCmd)
	m.Update(copyCmd())
	require.NotEmpty(t, copiedCmd)
	require.Contains(t, copiedPayload, "SYN")

	// Copy Mode in Hex Pane (4 choices -> ModalCopyChoice -> select hex stream).
	m.ActivePane = PaneHex
	m.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalCopyChoice, m.Modal)
	require.Len(t, m.CopyModal.Choices, 4)
	m.Update(tea.KeyPressMsg{Code: 'j', Text: "j"})
	m.Update(tea.KeyPressMsg{Code: 'j', Text: "j"})
	m.Update(tea.KeyPressMsg{Code: 'j', Text: "j"})
	_, hexCopyCmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.NotNil(t, hexCopyCmd)
	m.Update(hexCopyCmd())
	require.Equal(t, "450001bb", copiedPayload)

	// Quit prompt on unsaved live capture file via LoadInterfaces.
	var workers sync.WaitGroup
	oldWG, oldSummaryWG, oldOps := pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 16)
	pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = &workers, &workers, opsCh
	t.Cleanup(func() {
		workers.Wait()
		pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = oldWG, oldSummaryWG, oldOps
	})

	tmpLive := filepath.Join(t.TempDir(), "unsaved.pcap")
	require.NoError(t, os.WriteFile(tmpLive, []byte("pcap"), 0o600))
	m2 := NewModel(context.Background(), RunOptions{
		IfaceSources: []pcap.IPacketSource{pcap.InterfaceSource{Iface: "eth0"}},
		IfaceTmpFile: tmpLive,
		Cmds:         &liveMockLoaderCmds{},
		OpsChan:      opsCh,
		OnCaptureDelete: func() {
			deleted = true
		},
	})
	defer m2.Close()
	m2.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	require.NoError(t, m2.Loader.LoadInterfaces(m2.opts.IfaceSources, "", "", tmpLive, m2.handlers))

	m2.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	require.Equal(t, ModalConfirm, m2.Modal)
	require.Equal(t, []string{"Keep", "Delete", "Cancel"}, m2.Confirm.Buttons)

	// Select "Delete" -> removes file, invokes OnCaptureDelete, quits.
	m2.Update(tea.KeyPressMsg{Code: tea.KeyRight})
	_, quitCmd := m2.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.NotNil(t, quitCmd)
	require.IsType(t, tea.Quit(), quitCmd())
	workers.Wait()
	_ = os.Remove(tmpLive) // ensure cleanup if mock-iface wrote concurrently right as Close ran
	require.True(t, deleted)
}

func TestMinibufferCommandsColumnsEditorAndProfiles(t *testing.T) {
	setupIsolatedXDG(t)
	require.NoError(t, shark.InitValidColumns())

	var workers sync.WaitGroup
	oldWG, oldSummaryWG, oldOps := pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 16)
	pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = &workers, &workers, opsCh
	t.Cleanup(func() {
		workers.Wait()
		pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = oldWG, oldSummaryWG, oldOps
	})

	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "mini.pcap",
		Cmds:        &mockLoaderCmds{},
		OpsChan:     opsCh,
	})
	defer m.Close()
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Table = PacketTable{
		Headers:   []string{"Info"},
		Rows:      [][]string{{"A"}, {"B"}, {"C"}},
		FrameNums: []int{10, 20, 30},
		SortCol:   -1,
	}

	// Minibuffer completion + numeric goto `:20`.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "col" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	require.Contains(t, m.Minibuffer.Completions, "columns")
	m.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	require.Equal(t, "columns", m.Minibuffer.Text)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalColumns, m.Modal)

	// Toggle visibility on first column, add new column, save config.
	origLen := len(m.Columns.Specs)
	m.Update(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	require.True(t, m.Columns.Specs[0].Hidden)
	m.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	require.Len(t, m.Columns.Specs, origLen+1)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalNone, m.Modal)
	savedCols := profiles.ConfStringSlice("main.column-format", nil)
	require.Equal(t, (origLen+1)*3, len(savedCols))

	// Numeric goto `:20` jumps to frame 20.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "20" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, 20, m.Table.SelectedFrame())

	// :set commands
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "set copy-command-timeout 12" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, 12, profiles.ConfInt("main.copy-command-timeout", 0))

	// :profile create modal -> creates "work" profile and switches to it.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "profile create" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalProfileCreate, m.Modal)
	for _, r := range "work" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Empty(t, m.ProfileCreate.Error)
	require.Equal(t, ModalNone, m.Modal)
	require.Equal(t, "work", profiles.CurrentName())

	// :help cmdline opens scrollable help modal.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "help cmdline" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalHelp, m.Modal)
	v := m.View()
	require.Contains(t, strings.Join(m.Help.Lines, "\n"), "clear-packets")
	require.Equal(t, 100, lipgloss.Width(v.Content))
	require.Equal(t, 30, lipgloss.Height(v.Content))
}

func TestCopyModeTreeAndTreeMouseToggle(t *testing.T) {
	setupIsolatedXDG(t)

	var copiedPayload string
	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "tree.pcap",
		CopyExec: func(_ context.Context, _ []string, payload string, _ time.Duration) error {
			copiedPayload = payload
			return nil
		},
	})
	defer m.Close()
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Table = PacketTable{
		Headers:   []string{"Info"},
		Rows:      [][]string{{"TCP 443"}},
		FrameNums: []int{1},
		SortCol:   -1,
	}
	pkt := pdmltree.DecodePacket([]byte(singlePacketPDML("64", "tcp", "TCP", "443")))
	m.Tree.SetPacket(pkt)

	// Mouse click on collapsed 'ip' row (relY=1) expands it via TreePane.SelectAtRelCoord.
	geo := m.layoutGeometry()
	m.Update(tea.MouseClickMsg{X: geo.Tree.X + 2, Y: geo.Tree.Y + 2, Button: tea.MouseLeft})
	require.Equal(t, PaneTree, m.ActivePane)
	sel, ok := m.Tree.Selected()
	require.True(t, ok)
	require.True(t, sel.Expanded)

	// Move down to child field (ip.version), enter Copy Mode, widen/narrow with Left/Right, copy PDML option.
	m.Update(tea.KeyPressMsg{Code: 'j', Text: "j"})
	m.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	require.True(t, m.CopyMode.Active)
	require.GreaterOrEqual(t, m.CopyMode.Max, 1)
	m.Update(tea.KeyPressMsg{Code: tea.KeyLeft})
	require.Equal(t, 1, m.CopyMode.Level)
	m.Update(tea.KeyPressMsg{Code: tea.KeyRight})
	require.Equal(t, 0, m.CopyMode.Level)

	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalCopyChoice, m.Modal)
	require.Len(t, m.CopyModal.Choices, 2)
	m.Update(tea.KeyPressMsg{Code: 'j', Text: "j"}) // select "Selected subtree PDML"
	_, copyCmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.NotNil(t, copyCmd)
	m.Update(copyCmd())
	require.Contains(t, copiedPayload, "ip.version")
}

func TestWormholeLogsConfigMarksUnmapProfileLifecycleAndPersistError(t *testing.T) {
	home := setupIsolatedXDG(t)

	var workers sync.WaitGroup
	oldWG, oldSummaryWG, oldOps := pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 16)
	pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = &workers, &workers, opsCh
	t.Cleanup(func() {
		workers.Wait()
		pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = oldWG, oldSummaryWG, oldOps
	})

	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "extra.pcap",
		Cmds:        &mockLoaderCmds{},
		OpsChan:     opsCh,
	})
	defer m.Close()
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Table = PacketTable{
		Headers:   []string{"Info"},
		Rows:      [][]string{{"First"}, {"Second"}},
		FrameNums: []int{5, 15},
		Selected:  1,
		SortCol:   -1,
	}

	// Set mark 'b' at packet 15, move to row 0, open :marks modal, hit Enter -> jumps back to 15.
	m.Update(tea.KeyPressMsg{Code: 'm', Text: "m"})
	m.Update(tea.KeyPressMsg{Code: 'b', Text: "b"})
	m.Table.GotoTop(8)
	require.Equal(t, 5, m.Table.SelectedFrame())

	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "marks" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalMarks, m.Modal)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalNone, m.Modal)
	require.Equal(t, 15, m.Table.SelectedFrame())

	// :map, :map modal, :unmap
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "map <f2> G" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Len(t, m.KeyMaps, 1)

	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "map" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalKeyMaps, m.Modal)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	require.Equal(t, ModalNone, m.Modal)

	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "unmap <f2>" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Empty(t, m.KeyMaps)

	// :config opens ModalTextViewer when UsePagerExec is false.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "config" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalTextViewer, m.Modal)
	m.Update(tea.KeyPressMsg{Code: 'j', Text: "j"})
	m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	require.Equal(t, ModalNone, m.Modal)

	// :clear-packets opens confirmation modal.
	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "clear-packets" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalConfirm, m.Modal)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	require.Equal(t, ModalNone, m.Modal)

	// :profile create/use/delete lifecycle.
	require.NoError(t, profiles.CopyToAndUse("tempprof"))
	require.Equal(t, "tempprof", profiles.CurrentName())

	m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
	for _, r := range "profile delete tempprof" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, ModalConfirm, m.Modal)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter}) // Ok
	require.Equal(t, ModalNone, m.Modal)
	require.Equal(t, "default", profiles.CurrentName())
	require.NotContains(t, profiles.AllNonDefaultNames(), "tempprof")

	// WormholeModal state progression & rendering.
	m.Wormhole = NewWormholeModal("sample.pcap")
	m.Wormhole.Gen = 1
	m.Wormhole.State = wormholeSending
	m.Modal = ModalWormhole
	m.Update(wormholeCodeMsg{gen: 1, code: "7-guitar-sunset"})
	m.Update(wormholeProgressMsg{gen: 1, sent: 50, total: 100})
	require.Contains(t, m.View().Content, "7-guitar-sunset")
	require.Contains(t, m.View().Content, "50%")
	m.Update(wormholeDoneMsg{gen: 1})
	require.Equal(t, wormholeComplete, m.Wormhole.State)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	require.Equal(t, ModalNone, m.Modal)

	// Persist error from read-only config surfaces in m.ErrorText.
	if os.Geteuid() != 0 {
		cfgFile := filepath.Join(home, "config", "termshark", "termshark.toml")
		require.NoError(t, os.Chmod(cfgFile, 0o444))
		t.Cleanup(func() { _ = os.Chmod(cfgFile, 0o644) })

		m.Update(tea.KeyPressMsg{Code: ':', Text: ":"})
		for _, r := range "set pager less" {
			m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
		}
		m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
		require.Contains(t, m.ErrorText, "Could not save main.pager")
	}
}

// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/pkg/fields"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/pdmltree"
	"github.com/stretchr/testify/require"
)

//======================================================================

type fakeValidator struct {
	mu      sync.Mutex
	results map[string]bool
	valid   fields.IValidateCB
	invalid fields.IValidateCB
	killed  fields.IValidateCB
	empty   fields.IValidateCB
	kills   atomic.Int32
}

func (v *fakeValidator) SetValid(cb fields.IValidateCB)   { v.valid = cb }
func (v *fakeValidator) SetInvalid(cb fields.IValidateCB) { v.invalid = cb }
func (v *fakeValidator) SetKilled(cb fields.IValidateCB)  { v.killed = cb }
func (v *fakeValidator) SetEmpty(cb fields.IValidateCB)   { v.empty = cb }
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

func (c fakeCompleter) Completions(prefix string, cb fields.IPrefixCompleterCallback) {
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

func TestSortingPreservesPacketIdentityAndDetailsSync(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("XDG_DATA_HOME", home)

	var workers sync.WaitGroup
	oldWG, oldOps := pcap.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 16)
	pcap.Goroutinewg, pcap.OpsChan = &workers, opsCh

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
		OpsChan:  opsCh,
	})
	t.Cleanup(func() {
		m.Close()
		workers.Wait()
		pcap.Goroutinewg, pcap.OpsChan = oldWG, oldOps
	})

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

	var workers sync.WaitGroup
	oldWG, oldOps := pcap.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 16)
	pcap.Goroutinewg, pcap.OpsChan = &workers, opsCh

	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "search.pcap",
		Cmds:        &mockLoaderCmds{},
		OpsChan:     opsCh,
	})
	t.Cleanup(func() {
		m.Close()
		workers.Wait()
		pcap.Goroutinewg, pcap.OpsChan = oldWG, oldOps
	})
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
		Pdml: []pcap.IPdmlPacket{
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

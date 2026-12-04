// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/pkg/capinfo"
	"github.com/0x0FACED/termshark/v2/pkg/convs"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/pdmltree"
	"github.com/0x0FACED/termshark/v2/pkg/streams"
	"github.com/0x0FACED/termshark/v2/pkg/summary"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
)

//======================================================================

type fakeCapinfoCmds struct {
	data  string
	calls int
}

func (f *fakeCapinfoCmds) Capinfo(string) pcap.IPcapCommand {
	f.calls++
	return newStaticPcapCmd("mock-capinfos", f.data)
}

type fakeConvsCmds struct {
	data  string
	calls int
}

func (f *fakeConvsCmds) Convs(string, []string, string, bool, bool) pcap.IPcapCommand {
	f.calls++
	return newStaticPcapCmd("mock-convs", f.data)
}

type fakeStreamCmds struct {
	streamOut  string
	indexerXML string
}

func (f *fakeStreamCmds) Stream(string, string, int) pcap.IPcapCommand {
	return newStaticPcapCmd("mock-stream", f.streamOut)
}

func (f *fakeStreamCmds) Indexer(string, string, int) pcap.IPcapCommand {
	return newStaticPcapCmd("mock-indexer", f.indexerXML)
}

func pumpRunnerUntil(t *testing.T, m *Model, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		select {
		case ev := <-m.runner.events:
			m.Update(ev)
		case <-time.After(10 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for runner condition")
			}
		}
	}
}

func TestCapinfoOverlayLoadsScrollsAndCaches(t *testing.T) {
	var workers sync.WaitGroup
	oldWG, oldCapWG, oldSumWG := pcap.Goroutinewg, capinfo.Goroutinewg, summary.Goroutinewg
	pcap.Goroutinewg, capinfo.Goroutinewg, summary.Goroutinewg = &workers, &workers, &workers
	t.Cleanup(func() {
		workers.Wait()
		pcap.Goroutinewg, capinfo.Goroutinewg, summary.Goroutinewg = oldWG, oldCapWG, oldSumWG
	})

	tmpPcap := filepath.Join(t.TempDir(), "sample.pcap")
	require.NoError(t, os.WriteFile(tmpPcap, []byte("pcap"), 0644))

	capCmds := &fakeCapinfoCmds{
		data: "File name: sample.pcap\nNumber of packets: 42\nFile size: 4096 bytes\n",
	}
	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "sample.pcap",
		CapinfoCmds: capCmds,
	})
	defer m.Close()

	m.Loader.PdmlLoader.PcapPdml = tmpPcap
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Update(tea.KeyPressMsg{Code: 'I', Text: "I"})
	require.Equal(t, OverlayCapinfo, m.Overlay)

	pumpRunnerUntil(t, m, func() bool { return !m.Capinfo.Loading && len(m.Capinfo.Lines) > 0 })
	require.Equal(t, 1, capCmds.calls)

	v := m.View()
	require.Equal(t, 100, lipgloss.Width(v.Content))
	require.Equal(t, 30, lipgloss.Height(v.Content))
	require.Contains(t, ansi.Strip(v.Content), "Number of packets: 42")

	// Close and reopen -> uses mtime cache without launching capinfos again.
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	require.Equal(t, OverlayNone, m.Overlay)
	m.Update(tea.KeyPressMsg{Code: 'I', Text: "I"})
	require.Equal(t, OverlayCapinfo, m.Overlay)
	require.Equal(t, 1, capCmds.calls)
}

func TestConvsOverlayParsesSortsAndPreparesOrAppliesFilter(t *testing.T) {
	var workers sync.WaitGroup
	oldWG, oldConvWG, oldSumWG := pcap.Goroutinewg, convs.Goroutinewg, summary.Goroutinewg
	pcap.Goroutinewg, convs.Goroutinewg, summary.Goroutinewg = &workers, &workers, &workers
	t.Cleanup(func() {
		workers.Wait()
		pcap.Goroutinewg, convs.Goroutinewg, summary.Goroutinewg = oldWG, oldConvWG, oldSumWG
	})

	tmpPcap := filepath.Join(t.TempDir(), "convs.pcap")
	require.NoError(t, os.WriteFile(tmpPcap, []byte("pcap"), 0644))

	rawConvs := strings.Join([]string{
		"TCP Conversations",
		"[2001:db8::1]:443     <-> [2001:db8::2]:55555       2 200 bytes      3 300 bytes       5 500 bytes     0.000000000         0.1234",
		"10.0.0.1:80           <-> 10.0.0.2:1234             1 100            2 200             3 300           0.500000000         0.0100",
		"IPv4 Conversations",
		"10.0.0.1              <-> 10.0.0.2                  1 100            2 200             3 300           0.500000000         0.0100",
	}, "\n")

	convCmds := &fakeConvsCmds{data: rawConvs}
	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "convs.pcap",
		ConvsCmds:   convCmds,
	})
	defer m.Close()

	m.Loader.PdmlLoader.PcapPdml = tmpPcap
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Update(tea.KeyPressMsg{Code: 'V', Text: "V"})
	require.Equal(t, OverlayConvs, m.Overlay)

	pumpRunnerUntil(t, m, func() bool { return !m.Convs.Loading && len(m.Convs.Tabs) == 2 })

	v := m.View()
	require.Equal(t, 100, lipgloss.Width(v.Content))
	require.Equal(t, 30, lipgloss.Height(v.Content))
	plain := ansi.Strip(v.Content)
	require.Contains(t, plain, "TCP(2)")
	require.Contains(t, plain, "2001:db8::1")

	// Sort on Addr A asc: "10.0.0.1" comes before "2001:db8::1", while selection sticks to "2001:db8::1".
	m.Update(tea.KeyPressMsg{Code: 's', Text: "s"})
	require.Equal(t, 1, m.Convs.Tabs[0].Selected)

	// Prepare filter with 'p' -> populates '/' filter bar without applying yet.
	m.Update(tea.KeyPressMsg{Code: 'p', Text: "p"})
	require.Equal(t, OverlayNone, m.Overlay)
	require.Equal(t, PaneFilter, m.ActivePane)
	require.Equal(t, "ipv6.addr == 2001:db8::1 && tcp.port == 443 && ipv6.addr == 2001:db8::2 && tcp.port == 55555", m.Filter.Text)
}

func TestStreamOverlayFormatsDirectionsAndPacketJump(t *testing.T) {
	var workers sync.WaitGroup
	oldWG, oldStreamWG, oldSumWG, oldOps := pcap.Goroutinewg, streams.Goroutinewg, summary.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 16)
	pcap.Goroutinewg, streams.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = &workers, &workers, &workers, opsCh
	t.Cleanup(func() {
		workers.Wait()
		pcap.Goroutinewg, streams.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = oldWG, oldStreamWG, oldSumWG, oldOps
	})

	tmpPcap := filepath.Join(t.TempDir(), "stream.pcap")
	require.NoError(t, os.WriteFile(tmpPcap, []byte("pcap"), 0644))

	followTxt := strings.Join([]string{
		"===================================================================",
		"Follow: tcp,raw",
		"Filter: tcp.stream eq 0",
		"Node 0: 10.0.0.1:1234",
		"Node 1: 10.0.0.2:80",
		"48454c4c4f",
		"\t574f524c44",
		"===================================================================",
		"",
	}, "\n")
	indexerXML := `<pdml>` +
		`<packet><proto name="tcp"><field name="tcp.len" show="5"/></proto></packet>` +
		`<packet><proto name="tcp"><field name="tcp.len" show="0"/></proto></packet>` +
		`<packet><proto name="tcp"><field name="tcp.len" show="5"/></proto></packet>` +
		`</pdml>`

	stCmds := &fakeStreamCmds{streamOut: followTxt, indexerXML: indexerXML}
	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "stream.pcap",
		StreamCmds:  stCmds,
		OpsChan:     opsCh,
	})
	defer m.Close()

	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Loader.PdmlLoader.PcapPdml = tmpPcap
	// Attempting 'F' on non-TCP/UDP tree shows error cleanly.
	m.Tree.SetPacket(pdmltree.DecodePacket([]byte(`<packet><proto name="frame" pos="0" size="4"/></packet>`)))
	m.Update(tea.KeyPressMsg{Code: 'F', Text: "F"})
	require.Equal(t, OverlayNone, m.Overlay)
	require.Contains(t, m.ErrorText, "Please select a TCP or UDP packet.")

	// Now select a packet with tcp.stream == 0.
	pktWithStream := `<packet>` +
		`<proto name="frame" pos="0" size="4"/>` +
		`<proto name="tcp" pos="0" size="4">` +
		`<field name="tcp.stream" show="0" pos="0" size="0"/>` +
		`</proto></packet>`
	m.Table = PacketTable{
		Headers:   []string{"Info"},
		Rows:      [][]string{{"SYN+PSH 1"}, {"ACK"}, {"PSH 2"}},
		FrameNums: []int{1, 2, 3},
		SortCol:   -1,
	}
	m.Tree.SetPacket(pdmltree.DecodePacket([]byte(pktWithStream)))

	m.Update(tea.KeyPressMsg{Code: 'F', Text: "F"})
	require.Equal(t, OverlayStream, m.Overlay)

	pumpRunnerUntil(t, m, func() bool {
		return m.Stream.ReassemblyDone && m.Stream.IndexerDone && len(m.Stream.Chunks) == 2 && len(m.Stream.PktIndices) == 2
	})
	require.Equal(t, 1, m.Stream.ClientPkts)
	require.Equal(t, 1, m.Stream.ServerPkts)
	require.Equal(t, 2, m.Stream.Turns)
	require.Equal(t, []int{0, 2}, m.Stream.PktIndices)

	// Render ASCII -> Hex -> Raw + check dimensions.
	v := m.View()
	require.Equal(t, 100, lipgloss.Width(v.Content))
	require.Equal(t, 30, lipgloss.Height(v.Content))
	require.Contains(t, ansi.Strip(v.Content), "HELLO")
	require.Contains(t, ansi.Strip(v.Content), "WORLD")

	m.Update(tea.KeyPressMsg{Code: 'm', Text: "m"}) // Hex
	require.Equal(t, StreamHex, m.Stream.Format)
	require.Contains(t, ansi.Strip(m.View().Content), "48 45 4c 4c 4f")

	m.Update(tea.KeyPressMsg{Code: 'm', Text: "m"}) // Raw
	require.Equal(t, StreamRaw, m.Stream.Format)
	require.Contains(t, ansi.Strip(m.View().Content), "48454c4c4f")

	// Move to second chunk (Server "WORLD", payload packet index 2) and press Enter to jump!
	m.Update(tea.KeyPressMsg{Code: 'j', Text: "j"})
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, OverlayNone, m.Overlay)
	require.Equal(t, 2, m.Table.Selected)
	require.Equal(t, 3, m.Table.SelectedFrame())
}

func TestTSharkAndCapinfosRealAvailabilitySmoke(t *testing.T) {
	if _, err := exec.LookPath("capinfos"); err != nil {
		t.Skip("capinfos not installed")
	}
	absPcap, err := filepath.Abs(filepath.Join("..", "..", "pkg", "pcap", "testdata", "1.pcap"))
	require.NoError(t, err)
	_, err = os.Stat(absPcap)
	require.NoError(t, err)
}

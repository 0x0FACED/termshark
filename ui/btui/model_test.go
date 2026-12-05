// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/pdmltree"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
)

//======================================================================

type staticPcapCmd struct {
	name   string
	stdout io.ReadCloser
}

func newStaticPcapCmd(name, output string) *staticPcapCmd {
	return &staticPcapCmd{
		name:   name,
		stdout: io.NopCloser(strings.NewReader(output)),
	}
}

func (c *staticPcapCmd) String() string                  { return c.name }
func (c *staticPcapCmd) Start() error                    { return nil }
func (c *staticPcapCmd) Wait() error                     { return nil }
func (c *staticPcapCmd) Pid() int                        { return 101 }
func (c *staticPcapCmd) Kill() error                     { return nil }
func (c *staticPcapCmd) StderrSummary() []string         { return nil }
func (c *staticPcapCmd) StdoutReader() (io.ReadCloser, error) { return c.stdout, nil }
func (c *staticPcapCmd) Close() error                    { return nil }

type mockLoaderCmds struct {
	psmlXML string
	pdmlXML string
	hexDump string
}

func (m *mockLoaderCmds) Iface([]string, string, string) pcap.IBasicCommand { return nil }
func (m *mockLoaderCmds) Tail(string) pcap.ITailCommand                      { return nil }
func (m *mockLoaderCmds) Psml(interface{}, string) pcap.IPcapCommand {
	return newStaticPcapCmd("mock-psml", m.psmlXML)
}
func (m *mockLoaderCmds) Pdml(string, string) pcap.IPcapCommand {
	return newStaticPcapCmd("mock-pdml", m.pdmlXML)
}
func (m *mockLoaderCmds) Pcap(string, string) pcap.IPcapCommand {
	return newStaticPcapCmd("mock-pcap", m.hexDump)
}

const samplePDMLTwoPackets = `<pdml>
<packet>
  <proto name="frame" showname="Frame 1: 4 bytes" size="4" pos="0"/>
  <proto name="ip" showname="Internet Protocol Version 4" size="2" pos="0">
    <field name="ip.version" showname="Version: 4" size="1" pos="0" show="4"/>
    <field name="ip.ttl" showname="TTL: 64" size="1" pos="1" show="64"/>
  </proto>
  <proto name="tcp" showname="Transmission Control Protocol" size="2" pos="2">
    <field name="tcp.srcport" showname="Source Port: 443" size="2" pos="2" show="443"/>
  </proto>
</packet>
<packet>
  <proto name="frame" showname="Frame 2: 4 bytes" size="4" pos="0"/>
  <proto name="ip" showname="Internet Protocol Version 4" size="2" pos="0">
    <field name="ip.version" showname="Version: 4" size="1" pos="0" show="4"/>
    <field name="ip.ttl" showname="TTL: 128" size="1" pos="1" show="128"/>
  </proto>
  <proto name="udp" showname="User Datagram Protocol" size="2" pos="2">
    <field name="udp.srcport" showname="Source Port: 53" size="2" pos="2" show="53"/>
  </proto>
</packet>
</pdml>`

func singlePacketPDML(ttl, l4, l4Name, port string) string {
	return `<packet>
  <proto name="frame" showname="Frame: 4 bytes" size="4" pos="0"/>
  <proto name="ip" showname="IPv4" size="2" pos="0">
    <field name="ip.version" showname="Version: 4" size="1" pos="0" show="4"/>
    <field name="ip.ttl" showname="TTL: ` + ttl + `" size="1" pos="1" show="` + ttl + `"/>
  </proto>
  <proto name="` + l4 + `" showname="` + l4Name + `" size="2" pos="2">
    <field name="` + l4 + `.srcport" showname="Source Port: ` + port + `" size="2" pos="2" show="` + port + `"/>
  </proto>
</packet>`
}

func TestRenderBoxExactDimensions(t *testing.T) {
	m := NewModel(context.Background(), RunOptions{SourceLabel: "capture.pcap"})
	m.Update(tea.WindowSizeMsg{Width: 90, Height: 28})
	v := m.View()

	require.True(t, v.AltScreen)
	require.Equal(t, 90, lipgloss.Width(v.Content))
	require.Equal(t, 28, lipgloss.Height(v.Content))
}

func TestTreeAndHexBidirectionalSyncAndExpansionPreservation(t *testing.T) {
	treePane := NewTreePane()
	hexPane := NewHexPane()

	pkt1 := pdmltree.DecodePacket([]byte(singlePacketPDML("64", "tcp", "TCP", "443")))
	require.NotNil(t, pkt1)

	treePane.SetPacket(pkt1)
	require.Len(t, treePane.Rows, 3) // frame, ip, tcp

	// Expand IPv4 node ([1]) and move into ip.ttl ([1, 1]).
	require.True(t, treePane.Move(1, 10))
	require.True(t, treePane.ExpandOrRight(10))
	require.Len(t, treePane.Rows, 5)
	require.True(t, treePane.ExpandOrRight(10)) // enters ip.version
	require.True(t, treePane.Move(1, 10))          // moves to ip.ttl (pos=1, size=1)

	layers := treePane.CurrentLayers()
	hexPane.SetPacket([]byte{0x45, 0x40, 0x01, 0xbb}, layers, 10)
	require.Equal(t, 1, hexPane.Cursor) // ip.ttl byte offset

	// Move hex cursor to offset 2 -> should expand tcp node and select tcp.srcport.
	require.True(t, hexPane.MoveByte(1, 10))
	require.Equal(t, 2, hexPane.Cursor)
	require.True(t, treePane.SelectByteOffset(hexPane.Cursor, 10))
	sel, ok := treePane.Selected()
	require.True(t, ok)
	require.Equal(t, "tcp.srcport", sel.Node.Name)

	// Switch back to ip.ttl on pkt1, then switch to pkt2 to verify SavedPath restoration.
	pkt2 := pdmltree.DecodePacket([]byte(singlePacketPDML("128", "udp", "UDP", "53")))
	pkt1Again := pdmltree.DecodePacket([]byte(singlePacketPDML("64", "tcp", "TCP", "443")))
	treePane.SetPacket(pkt1Again)
	require.True(t, treePane.GotoTop(10)) // frame
	require.True(t, treePane.Move(1, 10)) // ip
	require.True(t, treePane.Move(2, 10)) // ip.ttl
	sel, ok = treePane.Selected()
	require.True(t, ok)
	require.Equal(t, "ip.ttl", sel.Node.Name)

	treePane.SetPacket(pkt2)
	sel, ok = treePane.Selected()
	require.True(t, ok)
	require.Equal(t, "ip.ttl", sel.Node.Name)
	require.Contains(t, sel.Label, "128")
}

func TestModelKeyNavigationAndErrorDismissal(t *testing.T) {
	m := NewModel(context.Background(), RunOptions{SourceLabel: "test.pcap"})
	defer m.Close()

	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	require.Equal(t, PaneList, m.ActivePane)

	m.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	require.Equal(t, PaneTree, m.ActivePane)
	m.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	require.Equal(t, PaneHex, m.ActivePane)
	m.Update(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	require.Equal(t, PaneTree, m.ActivePane)
	m.Update(tea.KeyPressMsg{Code: '1', Text: "1"})
	require.Equal(t, PaneList, m.ActivePane)

	m.Handlers().OnError(pcap.PsmlCode, context.DeadlineExceeded)
	ev := <-m.runner.events
	m.Update(ev)
	require.NotEmpty(t, m.ErrorText)
	require.Contains(t, m.View().Content, "ERR")

	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	require.Empty(t, m.ErrorText)
}

// scriptDriver wraps *Model so scripted assertions and key presses run strictly on
// Bubble Tea's single Update goroutine without data races.
type scriptDriver struct {
	t           *testing.T
	inner       *Model
	step        int
	rendered    string
	row0Checked bool
}

func (d *scriptDriver) Init() tea.Cmd {
	return d.inner.Init()
}

func (d *scriptDriver) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	_, cmd := d.inner.Update(msg)

	switch d.step {
	case 0:
		if d.inner.loadedRow == 0 && d.inner.loadedPdmlDone && d.inner.loadedPcapDone && len(d.inner.Table.Rows) == 2 {
			d.row0Checked = true
			d.step = 1
			return d, tea.Batch(cmd, func() tea.Msg {
				return tea.KeyPressMsg{Code: 'j', Text: "j"}
			})
		}
	case 1:
		if d.inner.loadedRow == 1 && d.inner.loadedPdmlDone && d.inner.loadedPcapDone {
			d.step = 2
			return d, tea.Batch(cmd, tea.Sequence(
				func() tea.Msg { return tea.KeyPressMsg{Code: '2', Text: "2"} },
				func() tea.Msg { return tea.KeyPressMsg{Code: 'j', Text: "j"} },
				func() tea.Msg { return tea.KeyPressMsg{Code: tea.KeyRight} },
			))
		}
	case 2:
		if len(d.inner.Tree.Rows) > 3 {
			d.rendered = d.inner.View().Content
			d.step = 3
			return d, tea.Batch(cmd, tea.Sequence(
				func() tea.Msg { return tea.KeyPressMsg{Code: 'Z', Text: "Z"} },
				func() tea.Msg { return tea.KeyPressMsg{Code: 'Z', Text: "Z"} },
			))
		}
	}

	return d, cmd
}

func (d *scriptDriver) View() tea.View {
	return d.inner.View()
}

func TestBubbleTeaHeadlessProgramLoadsListTreeAndHex(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))

	var workers sync.WaitGroup
	oldWG, oldOps := pcap.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 16)
	pcap.Goroutinewg = &workers
	pcap.OpsChan = opsCh

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	psmlXML := `<psml>` +
		`<structure><section>No.</section><section>Info</section></structure>` +
		`<packet foreground="#ffffff" background="#102030"><section>1</section><section>First Frame</section></packet>` +
		`<packet foreground="#ffffff" background="#102030"><section>2</section><section>Second Frame</section></packet>` +
		`</psml>`
	hexOut := "0000  45 00 01 bb  E...\n\n" +
		"0000  45 80 00 35  E..5\n\n"

	cmds := &mockLoaderCmds{
		psmlXML: psmlXML,
		pdmlXML: samplePDMLTwoPackets,
		hexDump: hexOut,
	}

	m := NewModel(ctx, RunOptions{
		PcapFile:    "fixture.pcap",
		SourceLabel: "fixture.pcap",
		UseColors:   true,
		Cmds:        cmds,
		OpsChan:     opsCh,
	})
	t.Cleanup(func() {
		m.Close()
		workers.Wait()
		pcap.Goroutinewg = oldWG
		pcap.OpsChan = oldOps
	})
	driver := &scriptDriver{t: t, inner: m}

	p := tea.NewProgram(
		driver,
		tea.WithContext(ctx),
		tea.WithoutRenderer(),
		tea.WithInput(nil),
		tea.WithOutput(io.Discard),
		tea.WithWindowSize(100, 32),
	)

	finalModel, err := p.Run()
	require.NoError(t, err)

	fd := finalModel.(*scriptDriver)
	require.True(t, fd.row0Checked)
	require.Equal(t, 3, fd.step)
	require.Len(t, fd.inner.Table.Rows, 2)
	require.Equal(t, 1, fd.inner.Table.Selected)
	require.Equal(t, 2, fd.inner.Table.SelectedFrame())
	require.Equal(t, []byte{0x45, 0x80, 0x00, 0x35}, fd.inner.Hex.Data)
	plain := ansi.Strip(fd.rendered)
	require.Equal(t, 100, lipgloss.Width(fd.rendered))
	require.Equal(t, 32, lipgloss.Height(fd.rendered))
	require.Contains(t, plain, "Second Frame")
	require.Contains(t, plain, "TTL: 128")
	require.Contains(t, plain, "45 80 00 35")
	for _, line := range strings.Split(plain, "\n") {
		require.Equal(t, 100, lipgloss.Width(line), "line width mismatch: %q", line)
	}
}

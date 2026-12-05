//go:build tshark
// +build tshark

// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"context"
	"io"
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
	"github.com/0x0FACED/termshark/v2/pkg/fields"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/shark"
	"github.com/0x0FACED/termshark/v2/pkg/streams"
	"github.com/0x0FACED/termshark/v2/pkg/summary"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
)

func TestBubbleTeaRealTSharkValidatorAndCompletion(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))

	var compRes []string
	comp := fields.New()
	require.NoError(t, comp.InitNoCache())
	comp.Completions("tcp.s", fields.PrefixCompleterCallbackFunc(func(res []string) {
		compRes = res
	}))
	require.Contains(t, compRes, "tcp.srcport")

	absPcap, err := filepath.Abs(filepath.Join("..", "..", "pkg", "pcap", "testdata", "1.pcap"))
	require.NoError(t, err)

	val := &fields.DisplayFilterValidator{EmptyPcap: absPcap}
	m := NewModel(context.Background(), RunOptions{
		SourceLabel: "1.pcap",
		Validator:   val,
		Completer:   comp,
	})
	defer m.Close()

	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	for _, r := range "invalid_field_xyz" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	debCmd := m.Filter.HandleDebounce(filterDebounceMsg{gen: m.Filter.Gen, text: m.Filter.Text})
	for _, sc := range debCmd().(tea.BatchMsg) {
		if sc != nil {
			m.Update(sc())
		}
	}
	require.Equal(t, FilterInvalid, m.Filter.Status)

	// Typing "tcp" (without a trailing dot) returns "tcp" [PROTO] plus top tcp.* subfields with type hints,
	// rendered as a floating vertical dropdown under the token!
	m.Update(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	for _, r := range "tcp" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	debCmd2 := m.Filter.HandleDebounce(filterDebounceMsg{gen: m.Filter.Gen, text: m.Filter.Text})
	for _, sc := range debCmd2().(tea.BatchMsg) {
		if sc != nil {
			m.Update(sc())
		}
	}
	require.Contains(t, m.Filter.Completions, "tcp")
	require.Contains(t, m.Filter.Completions, "tcp.port")
	require.Contains(t, m.Filter.Completions, "tcp.srcport")
	require.Contains(t, m.Filter.CompHints, "PROTO")
	require.Contains(t, m.Filter.CompHints, "UINT16")

	v := m.View()
	plainView := ansi.Strip(v.Content)
	require.Contains(t, plainView, "Suggestions (")
	require.Contains(t, plainView, "tcp.port")
	require.Contains(t, plainView, "UINT16")
	require.Equal(t, 100, lipgloss.Width(v.Content))
	require.Equal(t, 30, lipgloss.Height(v.Content))
}

func TestBubbleTeaRealTSharkFixture(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))

	var workers sync.WaitGroup
	oldWG, oldSummaryWG, oldOps := pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 16)
	pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = &workers, &workers, opsCh

	absPcap, err := filepath.Abs(filepath.Join("..", "..", "pkg", "pcap", "testdata", "1.pcap"))
	require.NoError(t, err)
	require.NoError(t, shark.InitValidColumns())

	cmds := pcap.MakeCommands(nil, nil, nil, nil, false)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	m := NewModel(ctx, RunOptions{
		PcapFile:    absPcap,
		SourceLabel: "1.pcap",
		Cmds:        cmds,
		OpsChan:     opsCh,
	})
	t.Cleanup(func() {
		m.Close()
		workers.Wait()
		pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = oldWG, oldSummaryWG, oldOps
	})

	driver := &realTSharkDriver{inner: m}
	p := tea.NewProgram(
		driver,
		tea.WithContext(ctx),
		tea.WithoutRenderer(),
		tea.WithInput(nil),
		tea.WithOutput(io.Discard),
		tea.WithWindowSize(110, 34),
	)

	finalModel, err := p.Run()
	require.NoError(t, err)

	fd := finalModel.(*realTSharkDriver)
	require.True(t, fd.done)
	require.Empty(t, fd.inner.ErrorText)
	require.Greater(t, len(fd.inner.Table.Rows), 0)
	require.Greater(t, len(fd.inner.Tree.Rows), 0)
	require.NotEmpty(t, fd.inner.Hex.Data)

	plain := ansi.Strip(fd.rendered)
	require.Contains(t, plain, "[1] Packet List")
	require.Contains(t, plain, "[2] Packet Structure")
	require.Contains(t, plain, "[3] Packet Bytes")
	require.Contains(t, plain, "Frame 1:")
}

type realTSharkDriver struct {
	inner    *Model
	done     bool
	rendered string
}

func (d *realTSharkDriver) Init() tea.Cmd { return d.inner.Init() }

func (d *realTSharkDriver) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	_, cmd := d.inner.Update(msg)
	if !d.done && !d.inner.psmlLoading && len(d.inner.Table.Rows) > 0 && d.inner.loadedPdmlDone && d.inner.loadedPcapDone {
		d.done = true
		d.rendered = d.inner.View().Content
		return d, tea.Batch(cmd, tea.Sequence(
			func() tea.Msg { return tea.KeyPressMsg{Code: 'Z', Text: "Z"} },
			func() tea.Msg { return tea.KeyPressMsg{Code: 'Z', Text: "Z"} },
		))
	}
	return d, cmd
}

func (d *realTSharkDriver) View() tea.View { return d.inner.View() }

func TestBubbleTeaRealCapinfoConvsAndStream(t *testing.T) {
	if _, err := exec.LookPath("capinfos"); err != nil {
		t.Skip("capinfos not found on PATH")
	}
	absPcap, err := filepath.Abs(filepath.Join("..", "..", "pkg", "pcap", "testdata", "1.pcap"))
	require.NoError(t, err)

	var workers sync.WaitGroup
	oldWG, oldCap, oldConv, oldStr, oldSum := pcap.Goroutinewg, capinfo.Goroutinewg, convs.Goroutinewg, streams.Goroutinewg, summary.Goroutinewg
	pcap.Goroutinewg, capinfo.Goroutinewg, convs.Goroutinewg, streams.Goroutinewg, summary.Goroutinewg = &workers, &workers, &workers, &workers, &workers
	t.Cleanup(func() {
		workers.Wait()
		pcap.Goroutinewg, capinfo.Goroutinewg, convs.Goroutinewg, streams.Goroutinewg, summary.Goroutinewg = oldWG, oldCap, oldConv, oldStr, oldSum
	})

	m := NewModel(context.Background(), RunOptions{SourceLabel: "1.pcap"})
	defer m.Close()
	m.Loader.PdmlLoader.PcapPdml = absPcap
	m.Update(tea.WindowSizeMsg{Width: 110, Height: 32})

	m.Update(tea.KeyPressMsg{Code: 'I', Text: "I"})
	pumpRunnerUntil(t, m, func() bool { return !m.Capinfo.Loading && len(m.Capinfo.Lines) > 0 })
	require.Empty(t, m.Capinfo.ErrorText)
	require.Contains(t, strings.Join(m.Capinfo.Lines, "\n"), "File name:")
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})

	m.Update(tea.KeyPressMsg{Code: 'V', Text: "V"})
	pumpRunnerUntil(t, m, func() bool { return !m.Convs.Loading && len(m.Convs.Tabs) > 0 })
	require.Empty(t, m.Convs.ErrorText)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})

	require.Empty(t, m.Stream.StartOrShow(absPcap, "tcp", 0, nil, m.runner, m.Loader.ParentLoader))
	m.Overlay = OverlayStream
	pumpRunnerUntil(t, m, func() bool { return m.Stream.ReassemblyDone && m.Stream.IndexerDone })
	require.Empty(t, m.Stream.ErrorText)
	require.NotEmpty(t, m.Stream.Chunks)
}

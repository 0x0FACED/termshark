// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/summary"
	"github.com/stretchr/testify/require"
)

//======================================================================

type liveFakeCmd struct {
	name      string
	pid       int
	pr        *io.PipeReader
	pw        *io.PipeWriter
	tailOutMu sync.Mutex
	tailOut   io.Writer
	killCh    chan struct{}
	killOnce  sync.Once
	startFn   func(c *liveFakeCmd) error
	waitErr   error
}

func newBlockingLiveCmd(name string, pid int, onStart func(*liveFakeCmd) error) *liveFakeCmd {
	pr, pw := io.Pipe()
	return &liveFakeCmd{
		name:    name,
		pid:     pid,
		pr:      pr,
		pw:      pw,
		killCh:  make(chan struct{}),
		startFn: onStart,
	}
}

func (c *liveFakeCmd) String() string          { return c.name }
func (c *liveFakeCmd) Pid() int                { return c.pid }
func (c *liveFakeCmd) StderrSummary() []string { return nil }
func (c *liveFakeCmd) SetStdout(w io.Writer) {
	c.tailOutMu.Lock()
	c.tailOut = w
	c.tailOutMu.Unlock()
}
func (c *liveFakeCmd) StdoutReader() (io.ReadCloser, error) { return c.pr, nil }

func (c *liveFakeCmd) Start() error {
	if c.startFn != nil {
		return c.startFn(c)
	}
	return nil
}

func (c *liveFakeCmd) Wait() error {
	<-c.killCh
	return c.waitErr
}

func (c *liveFakeCmd) Kill() error {
	c.killOnce.Do(func() {
		c.waitErr = errors.New("killed")
		close(c.killCh)
		_ = c.pw.Close()
		_ = c.pr.Close()
	})
	return nil
}

func (c *liveFakeCmd) Close() error {
	c.tailOutMu.Lock()
	defer c.tailOutMu.Unlock()
	if cl, ok := c.tailOut.(io.Closer); ok {
		return cl.Close()
	}
	return nil
}

type liveMockLoaderCmds struct {
	mu         sync.Mutex
	ifaceStarts atomic.Int32
	psmlStarts  atomic.Int32
	tmpFile    string
	psmlXML    string
	pdmlXML    string
	hexOut     string
}

func (l *liveMockLoaderCmds) Iface(_ []string, _ string, tmpfile string) pcap.IBasicCommand {
	l.mu.Lock()
	l.tmpFile = tmpfile
	l.mu.Unlock()
	return newBlockingLiveCmd("mock-iface", 201, func(c *liveFakeCmd) error {
		l.ifaceStarts.Add(1)
		// Write capture header asynchronously after waitForFileData attaches fsnotify.
		go func() {
			ticker := time.NewTicker(15 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-c.killCh:
					return
				case <-ticker.C:
					f, err := os.OpenFile(tmpfile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
					if err == nil {
						_, _ = f.Write([]byte{0xd4, 0xc3, 0xb2, 0xa1})
						_ = f.Close()
					}
					return
				}
			}
		}()
		return nil
	})
}

func (l *liveMockLoaderCmds) Tail(string) pcap.ITailCommand {
	return newBlockingLiveCmd("mock-tail", 202, nil)
}

func (l *liveMockLoaderCmds) Psml(src interface{}, _ string) pcap.IPcapCommand {
	idx := l.psmlStarts.Add(1)
	if _, isFile := src.(string); isFile {
		// After TurnOffPipe(), filtering reads from tmpfile as a finite static command.
		return newStaticPcapCmd("mock-psml-file", l.psmlXML)
	}
	return newBlockingLiveCmd("mock-psml-live", 203+int(idx), func(c *liveFakeCmd) error {
		go func() {
			_, _ = io.WriteString(c.pw, l.psmlXML)
		}()
		return nil
	})
}

func (l *liveMockLoaderCmds) Pdml(string, string) pcap.IPcapCommand {
	return newStaticPcapCmd("mock-pdml", l.pdmlXML)
}

func (l *liveMockLoaderCmds) Pcap(string, string) pcap.IPcapCommand {
	return newStaticPcapCmd("mock-pcap", l.hexOut)
}

type liveScriptDriver struct {
	inner         *Model
	step          int
	stopStatus    string
	pipeSwitched  bool
	stoppedHeader string
}

func (d *liveScriptDriver) Init() tea.Cmd { return d.inner.Init() }

func (d *liveScriptDriver) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	_, cmd := d.inner.Update(msg)

	switch d.step {
	case 0:
		// Wait until at least 2 packets arrive from the live capture stream, then press Ctrl+C to stop.
		if len(d.inner.Table.Rows) == 2 && d.inner.isCapturingOrLoading() {
			d.step = 1
			return d, tea.Batch(cmd, func() tea.Msg {
				return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
			})
		}
	case 1:
		// Wait until stop finishes and TurnOffPipe switches PcapPsml to spool file, preserving rows.
		if !d.inner.isCapturingOrLoading() && d.inner.captureStopped &&
			strings.Contains(d.inner.StatusText, "Capture stopped") {
			d.stopStatus = d.inner.StatusText
			d.stoppedHeader = d.inner.View().Content
			_, d.pipeSwitched = d.inner.Loader.PcapPsml.(string)
			d.step = 2
			// Press Ctrl+C a second time while idle -> quits program cleanly.
			return d, tea.Batch(cmd, func() tea.Msg {
				return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
			})
		}
	}

	return d, cmd
}

func (d *liveScriptDriver) View() tea.View { return d.inner.View() }

func TestLiveCaptureCtrlCStopsThenQuitsAndSwitchesToSpoolFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("XDG_DATA_HOME", home)

	var workers sync.WaitGroup
	oldWG, oldSummaryWG, oldOps := pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 32)
	pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = &workers, &workers, opsCh

	tmpSpool := filepath.Join(t.TempDir(), "live.pcap")
	psmlOpen := `<psml><structure><section>No.</section><section>Info</section></structure>` +
		`<packet><section>1</section><section>Live Pkt 1</section></packet>` +
		`<packet><section>2</section><section>Live Pkt 2</section></packet>`

	cmds := &liveMockLoaderCmds{
		psmlXML: psmlOpen,
		pdmlXML: samplePDMLTwoPackets,
		hexOut:  "0000  45 00 01 bb  E...\n\n0000  45 80 00 35  E..5\n\n",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	m := NewModel(ctx, RunOptions{
		IfaceSources: []pcap.IPacketSource{pcap.InterfaceSource{Iface: "wlan0"}},
		IfaceTmpFile: tmpSpool,
		AutoScroll:   true,
		Cmds:         cmds,
		OpsChan:      opsCh,
	})
	t.Cleanup(func() {
		m.Close()
		workers.Wait()
		pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = oldWG, oldSummaryWG, oldOps
	})

	driver := &liveScriptDriver{inner: m}
	p := tea.NewProgram(
		driver,
		tea.WithContext(ctx),
		tea.WithoutRenderer(),
		tea.WithInput(nil),
		tea.WithOutput(io.Discard),
		tea.WithWindowSize(110, 32),
	)

	_, err := p.Run()
	require.NoError(t, err)
	require.Equal(t, 2, driver.step)
	require.True(t, driver.pipeSwitched, "TurnOffPipe should switch PcapPsml to spool file after capture stop")
	require.Contains(t, driver.stopStatus, "Capture stopped (2 packets)")
	require.Len(t, m.Table.Rows, 2)
	require.Equal(t, 1, m.Table.Selected) // AutoScroll kept cursor on latest live packet
	require.Contains(t, driver.stoppedHeader, "[stopped]")
}

func TestLiveControlsAutoScrollCtrlZAndRestart(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("XDG_DATA_HOME", home)

	var workers sync.WaitGroup
	oldWG, oldSummaryWG, oldOps := pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 32)
	pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = &workers, &workers, opsCh

	tmpSpool := filepath.Join(t.TempDir(), "restart.pcap")
	cmds := &liveMockLoaderCmds{
		psmlXML: `<psml><structure><section>No.</section><section>Info</section></structure>` +
			`<packet><section>1</section><section>One</section></packet>` +
			`<packet><section>2</section><section>Two</section></packet>`,
		pdmlXML: samplePDMLTwoPackets,
		hexOut:  "0000  45 00 01 bb  E...\n\n0000  45 80 00 35  E..5\n\n",
	}

	m := NewModel(context.Background(), RunOptions{
		IfaceSources: []pcap.IPacketSource{pcap.InterfaceSource{Iface: "eth0"}},
		IfaceTmpFile: tmpSpool,
		AutoScroll:   false,
		Cmds:         cmds,
		OpsChan:      opsCh,
	})
	t.Cleanup(func() {
		m.Close()
		workers.Wait()
		pcap.Goroutinewg, summary.Goroutinewg, pcap.OpsChan = oldWG, oldSummaryWG, oldOps
	})

	// 1) Ctrl+Z returns tea.Suspend command.
	quit, cmd := m.handleKey(tea.KeyPressMsg{Code: 'z', Mod: tea.ModCtrl})
	require.False(t, quit)
	require.NotNil(t, cmd)
	require.IsType(t, tea.Suspend(), cmd())

	// 2) 'a' toggles AutoScroll and jumps to bottom row when unsorted.
	m.Table = PacketTable{
		Headers:   []string{"Info"},
		Rows:      [][]string{{"One"}, {"Two"}},
		FrameNums: []int{1, 2},
		Selected:  0,
		SortCol:   -1,
	}
	m.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	require.True(t, m.Table.AutoScroll)
	require.Equal(t, 1, m.Table.Selected)

	// 3) Pipe natural EOF transition sets TurnOffPipe cleanly when idle.
	m2 := NewModel(context.Background(), RunOptions{
		IfaceSources: []pcap.IPacketSource{pcap.FifoSource{Filename: "cap.fifo"}},
		IfaceTmpFile: tmpSpool,
		Cmds:         cmds,
		OpsChan:      opsCh,
	})
	defer m2.Close()
	m2.wasLoadingAnything = true
	m2.psmlLoading = true
	m2.Loader.PsmlLoader.PcapPsml = nil
	m2.Loader.PdmlLoader.PcapPdml = tmpSpool
	m2.Update(loaderEventMsg{kind: eventEnd, code: pcap.PsmlCode})
	require.False(t, m2.captureStopped)
	_, isFileNow := m2.Loader.PsmlLoader.PcapPsml.(string)
	require.True(t, isFileNow)

	// 4) 'R' on restartable InterfaceSource emits RestartInterfaces command; 'c' clears when source is active.
	_, rCmd := m.Update(tea.KeyPressMsg{Code: 'R', Text: "R"})
	require.NotNil(t, rCmd)
	require.Equal(t, "Restarting capture...", m.StatusText)

	require.NoError(t, m.Loader.LoadInterfaces(m.opts.IfaceSources, "", "", tmpSpool, m.handlers))
	_, cCmd := m.Update(tea.KeyPressMsg{Code: 'c', Text: "c"})
	require.NotNil(t, cCmd)
	require.Equal(t, "Clearing...", m.StatusText)
}

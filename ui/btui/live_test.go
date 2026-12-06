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

func (l *liveMockLoaderCmds) Iface(_ []string, _ string, tmpfile string) pcap.BasicCommand {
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

func (l *liveMockLoaderCmds) Tail(string) pcap.TailCommand {
	return newBlockingLiveCmd("mock-tail", 202, nil)
}

func (l *liveMockLoaderCmds) Psml(src interface{}, _ string) pcap.PcapCommand {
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

func (l *liveMockLoaderCmds) Pdml(string, string) pcap.PcapCommand {
	return newStaticPcapCmd("mock-pdml", l.pdmlXML)
}

func (l *liveMockLoaderCmds) Pcap(string, string) pcap.PcapCommand {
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

	workers, opsCh := setupTrackerOps(t, 32)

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
		IfaceSources: []pcap.PacketSource{pcap.InterfaceSource{Iface: "wlan0"}},
		IfaceTmpFile: tmpSpool,
		AutoScroll:   true,
		Cmds:         cmds,
		Opts:         pcap.Options{Tracker: workers},
		OpsChan:      opsCh,
	})
	defer m.Close()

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

	workers, opsCh := setupTrackerOps(t, 32)

	tmpSpool := filepath.Join(t.TempDir(), "restart.pcap")
	cmds := &liveMockLoaderCmds{
		psmlXML: `<psml><structure><section>No.</section><section>Info</section></structure>` +
			`<packet><section>1</section><section>One</section></packet>` +
			`<packet><section>2</section><section>Two</section></packet>`,
		pdmlXML: samplePDMLTwoPackets,
		hexOut:  "0000  45 00 01 bb  E...\n\n0000  45 80 00 35  E..5\n\n",
	}

	m := NewModel(context.Background(), RunOptions{
		IfaceSources: []pcap.PacketSource{pcap.InterfaceSource{Iface: "eth0"}},
		IfaceTmpFile: tmpSpool,
		AutoScroll:   false,
		Cmds:         cmds,
		Opts:         pcap.Options{Tracker: workers},
		OpsChan:      opsCh,
	})
	defer m.Close()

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
		IfaceSources: []pcap.PacketSource{pcap.FifoSource{Filename: "cap.fifo"}},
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

type stagedLiveCmds struct {
	psmlPW    *io.PipeWriter
	pdmlGate  chan struct{}
	pdmlCalls atomic.Int32
	pdmlXML1  string
	pdmlXML2  string
	hexOut1   string
	hexOut2   string
}

func (s *stagedLiveCmds) Iface(_ []string, _ string, tmpfile string) pcap.BasicCommand {
	return newBlockingLiveCmd("mock-iface", 401, func(c *liveFakeCmd) error {
		go func() {
			time.Sleep(10 * time.Millisecond)
			_ = os.WriteFile(tmpfile, testClassicPcapBytes([]byte{0x45, 0x00, 0x00, 0x01}), 0o644)
		}()
		return nil
	})
}

func (s *stagedLiveCmds) Tail(string) pcap.TailCommand {
	return newBlockingLiveCmd("mock-tail", 402, nil)
}

func (s *stagedLiveCmds) Psml(interface{}, string) pcap.PcapCommand {
	return newBlockingLiveCmd("mock-psml", 403, func(c *liveFakeCmd) error {
		s.psmlPW = c.pw
		go func() {
			_, _ = io.WriteString(c.pw, `<psml><structure><section>No.</section><section>Info</section></structure><packet><section>1</section><section>First</section></packet>`)
		}()
		return nil
	})
}

func (s *stagedLiveCmds) Pdml(string, string) pcap.PcapCommand {
	n := s.pdmlCalls.Add(1)
	if n == 1 {
		return newStaticPcapCmd("mock-pdml-1", s.pdmlXML1)
	}
	return newBlockingLiveCmd("mock-pdml-2", 404, func(c *liveFakeCmd) error {
		go func() {
			select {
			case <-s.pdmlGate:
			case <-c.killCh:
				return
			}
			_, _ = io.WriteString(c.pw, s.pdmlXML2)
			_ = c.pw.Close()
			_ = c.Kill()
		}()
		return nil
	})
}

func (s *stagedLiveCmds) Pcap(string, string) pcap.PcapCommand {
	if s.pdmlCalls.Load() <= 1 {
		return newStaticPcapCmd("mock-pcap-1", s.hexOut1)
	}
	return newStaticPcapCmd("mock-pcap-2", s.hexOut2)
}

func TestLiveAutoScrollDisableDoesNotStallPacketStructure(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("XDG_DATA_HOME", home)

	workers, opsCh := setupTrackerOps(t, 32)

	cmds := &stagedLiveCmds{
		pdmlGate: make(chan struct{}),
		pdmlXML1: `<pdml><packet><proto name="frame" showname="Frame 1" pos="0" size="4"></proto></packet></pdml>`,
		pdmlXML2: `<pdml><packet><proto name="frame" showname="Frame 1" pos="0" size="4"></proto></packet><packet><proto name="tcp" showname="TCP Packet 2" pos="0" size="4"></proto></packet></pdml>`,
		hexOut1:  "0000  45 00 00 01  E...\n\n",
		hexOut2:  "0000  45 00 00 01  E...\n\n0000  45 00 00 02  E...\n\n",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	m := NewModel(ctx, RunOptions{
		IfaceSources: []pcap.PacketSource{pcap.InterfaceSource{Iface: "eth0"}},
		IfaceTmpFile: filepath.Join(t.TempDir(), "autoscroll.pcap"),
		AutoScroll:   true,
		Cmds:         cmds,
		Opts:         pcap.Options{Tracker: workers},
		OpsChan:      opsCh,
	})
	t.Cleanup(func() {
		select {
		case <-cmds.pdmlGate:
		default:
			close(cmds.pdmlGate)
		}
		m.Close()
	})

	type stepState struct {
		step          int
		sawLoadingMsg bool
		sawUpdated    bool
	}
	st := &stepState{}
	drv := &funcDriver{
		inner: m,
		onUpdate: func(msg tea.Msg, cmd tea.Cmd) tea.Cmd {
			switch st.step {
			case 0:
				// Wait until packet 0 is loaded and rendered in Tree.
				if len(m.Table.Rows) == 1 && m.loadedRow == 0 && m.loadedPdmlDone {
					st.step = 1
					// Emit packet 2 from live PSML stream.
					_, _ = io.WriteString(cmds.psmlPW, `<packet><section>2</section><section>TCP New</section></packet>`)
				}
			case 1:
				// AutoScroll jumped to row 1 while PDML for row 1 is still loading.
				if len(m.Table.Rows) == 2 && m.Table.Selected == 1 && m.Tree.Message == "Loading packet structure..." {
					st.sawLoadingMsg = true
					st.step = 2
					// User immediately hits 'a' to stop AutoScroll.
					return tea.Batch(cmd, func() tea.Msg {
						return tea.KeyPressMsg{Code: 'a', Text: "a"}
					})
				}
			case 2:
				if !m.Table.AutoScroll && m.Table.Selected == 1 {
					st.step = 3
					// Release PDML loader for packet 2 without changing selection.
					close(cmds.pdmlGate)
				}
			case 3:
				if m.Table.Selected == 1 && m.loadedPdmlDone && m.Tree.Message == "" &&
					len(m.Tree.Rows) > 0 && strings.Contains(m.Tree.Rows[0].Label, "TCP Packet 2") {
					st.sawUpdated = true
					return tea.Quit
				}
			}
			return cmd
		},
	}

	p := tea.NewProgram(
		drv,
		tea.WithContext(ctx),
		tea.WithoutRenderer(),
		tea.WithInput(nil),
		tea.WithOutput(io.Discard),
		tea.WithWindowSize(110, 32),
	)
	_, err := p.Run()
	require.NoError(t, err)
	require.True(t, st.sawLoadingMsg)
	require.True(t, st.sawUpdated)
}

type funcDriver struct {
	inner    *Model
	onUpdate func(msg tea.Msg, cmd tea.Cmd) tea.Cmd
}

func (d *funcDriver) Init() tea.Cmd { return d.inner.Init() }
func (d *funcDriver) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	_, cmd := d.inner.Update(msg)
	return d, d.onUpdate(msg, cmd)
}
func (d *funcDriver) View() tea.View { return d.inner.View() }

type pauseResumeCmds struct {
	mu          sync.Mutex
	ifaceStarts atomic.Int32
	psmlStarts  atomic.Int32
	psmlInitial string
	psmlResumed string
	pdmlXML     string
	hexOut      string
}

func testClassicPcapBytes(payload []byte) []byte {
	hdr := []byte{
		0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
	}
	rec := make([]byte, 16+len(payload))
	rec[8] = byte(len(payload))
	rec[12] = byte(len(payload))
	copy(rec[16:], payload)
	return append(hdr, rec...)
}

func (l *pauseResumeCmds) Iface(_ []string, _ string, targetFile string) pcap.BasicCommand {
	run := l.ifaceStarts.Add(1)
	return newBlockingLiveCmd("mock-iface", 300+int(run), func(c *liveFakeCmd) error {
		go func() {
			time.Sleep(15 * time.Millisecond)
			_ = os.WriteFile(targetFile, testClassicPcapBytes([]byte{0x45, 0x00, 0x00, byte(run)}), 0o644)
		}()
		return nil
	})
}

func (l *pauseResumeCmds) Tail(string) pcap.TailCommand {
	return newBlockingLiveCmd("mock-tail", 302, nil)
}

func (l *pauseResumeCmds) Psml(src interface{}, _ string) pcap.PcapCommand {
	idx := l.psmlStarts.Add(1)
	xmlBody := l.psmlInitial
	if idx > 1 {
		xmlBody = l.psmlResumed
	}
	if _, isFile := src.(string); isFile {
		return newStaticPcapCmd("mock-psml-file", xmlBody)
	}
	return newBlockingLiveCmd("mock-psml-live", 310+int(idx), func(c *liveFakeCmd) error {
		go func() {
			_, _ = io.WriteString(c.pw, xmlBody)
		}()
		return nil
	})
}

func (l *pauseResumeCmds) Pdml(string, string) pcap.PcapCommand {
	return newStaticPcapCmd("mock-pdml", l.pdmlXML)
}

func (l *pauseResumeCmds) Pcap(string, string) pcap.PcapCommand {
	return newStaticPcapCmd("mock-pcap", l.hexOut)
}

type pauseResumeDriver struct {
	inner        *Model
	step         int
	pausedFooter string
}

func (d *pauseResumeDriver) Init() tea.Cmd { return d.inner.Init() }

func (d *pauseResumeDriver) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	_, cmd := d.inner.Update(msg)

	switch d.step {
	case 0:
		if len(d.inner.Table.Rows) == 2 && d.inner.isCapturingOrLoading() {
			d.step = 1
			return d, tea.Batch(cmd, func() tea.Msg {
				return tea.KeyPressMsg{Code: 'x', Text: "x"}
			})
		}
	case 1:
		if !d.inner.isCapturingOrLoading() && d.inner.captureStopped && len(d.inner.Table.Rows) == 2 {
			d.pausedFooter = d.inner.renderFooter(120)
			d.step = 2
			return d, tea.Batch(cmd, func() tea.Msg {
				return tea.KeyPressMsg{Code: 'x', Text: "x"}
			})
		}
	case 2:
		if len(d.inner.Table.Rows) == 3 && !d.inner.captureStopped {
			d.step = 3
			return d, tea.Batch(cmd, func() tea.Msg {
				return tea.KeyPressMsg{Code: 'x', Text: "x"}
			})
		}
	case 3:
		if !d.inner.isCapturingOrLoading() && d.inner.captureStopped && len(d.inner.Table.Rows) == 3 {
			d.step = 4
			return d, tea.Quit
		}
	}
	return d, cmd
}

func (d *pauseResumeDriver) View() tea.View { return d.inner.View() }

func TestLivePauseAndResumeWithXPreservesPacketsAndAppendsNewOnes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("XDG_DATA_HOME", home)

	workers, opsCh := setupTrackerOps(t, 32)

	tmpSpool := filepath.Join(t.TempDir(), "pause_resume.pcap")
	cmds := &pauseResumeCmds{
		psmlInitial: `<psml><structure><section>No.</section><section>Info</section></structure>` +
			`<packet><section>1</section><section>Pkt 1</section></packet>` +
			`<packet><section>2</section><section>Pkt 2</section></packet>`,
		psmlResumed: `<psml><structure><section>No.</section><section>Info</section></structure>` +
			`<packet><section>1</section><section>Pkt 1</section></packet>` +
			`<packet><section>2</section><section>Pkt 2</section></packet>` +
			`<packet><section>3</section><section>Pkt 3</section></packet>`,
		pdmlXML: samplePDMLTwoPackets,
		hexOut:  "0000  45 00 01 bb  E...\n\n0000  45 80 00 35  E..5\n\n",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	m := NewModel(ctx, RunOptions{
		IfaceSources: []pcap.PacketSource{pcap.InterfaceSource{Iface: "wlan0"}},
		IfaceTmpFile: tmpSpool,
		AutoScroll:   true,
		Cmds:         cmds,
		Opts:         pcap.Options{Tracker: workers},
		OpsChan:      opsCh,
	})
	defer m.Close()

	driver := &pauseResumeDriver{inner: m}
	p := tea.NewProgram(
		driver,
		tea.WithContext(ctx),
		tea.WithoutRenderer(),
		tea.WithInput(nil),
		tea.WithOutput(io.Discard),
		tea.WithWindowSize(120, 32),
	)

	_, err := p.Run()
	require.NoError(t, err)
	require.Equal(t, 4, driver.step)
	require.Contains(t, driver.pausedFooter, "x: resume")
	require.Len(t, m.Table.Rows, 3)
	require.Equal(t, "Pkt 1", m.Table.Rows[0][0])
	require.Equal(t, "Pkt 2", m.Table.Rows[1][0])
	require.Equal(t, "Pkt 3", m.Table.Rows[2][0])
	require.Equal(t, []int{1, 2, 3}, m.Table.FrameNums)
}

func TestLivePauseWithBlockedPDMLCancelsStage2AndUpdatesStatus(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("XDG_DATA_HOME", home)

	workers, opsCh := setupTrackerOps(t, 32)

	cmds := &stagedLiveCmds{
		pdmlGate: make(chan struct{}),
		pdmlXML1: `<pdml><packet><proto name="frame" showname="Frame 1" pos="0" size="4"></proto></packet></pdml>`,
		pdmlXML2: `<pdml><packet><proto name="frame" showname="Frame 1" pos="0" size="4"></proto></packet><packet><proto name="tcp" showname="TCP Packet 2" pos="0" size="4"></proto></packet></pdml>`,
		hexOut1:  "0000  45 00 00 01  E...\n\n",
		hexOut2:  "0000  45 00 00 01  E...\n\n0000  45 00 00 02  E...\n\n",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	m := NewModel(ctx, RunOptions{
		IfaceSources: []pcap.PacketSource{pcap.InterfaceSource{Iface: "eth0"}},
		IfaceTmpFile: filepath.Join(t.TempDir(), "pause_blocked_pdml.pcap"),
		AutoScroll:   true,
		Cmds:         cmds,
		Opts:         pcap.Options{Tracker: workers},
		OpsChan:      opsCh,
	})
	defer m.Close()

	step := 0
	var statuses []string
	drv := &funcDriver{
		inner: m,
		onUpdate: func(msg tea.Msg, cmd tea.Cmd) tea.Cmd {
			switch step {
			case 0:
				if len(m.Table.Rows) == 1 && m.loadedPdmlDone {
					step = 1
					_, _ = io.WriteString(cmds.psmlPW, `<packet><section>2</section><section>TCP New</section></packet>`)
				}
			case 1:
				if len(m.Table.Rows) == 2 && m.Loader.PdmlLoader.IsLoading() {
					step = 2
					return tea.Batch(cmd, func() tea.Msg {
						return tea.KeyPressMsg{Code: 'x', Text: "x"}
					})
				}
			case 2:
				statuses = append(statuses, m.StatusText)
				if !m.isCapturingOrLoading() && m.captureStopped && strings.HasPrefix(m.StatusText, "Capture stopped") {
					step = 3
					return tea.Quit
				}
			}
			return cmd
		},
	}

	p := tea.NewProgram(
		drv,
		tea.WithContext(ctx),
		tea.WithoutRenderer(),
		tea.WithInput(nil),
		tea.WithOutput(io.Discard),
		tea.WithWindowSize(120, 32),
	)
	_, err := p.Run()
	require.NoError(t, err)
	require.Equal(t, 3, step)
	require.Contains(t, statuses, "Capture stopped (2 packets)")
	require.GreaterOrEqual(t, cmds.pdmlCalls.Load(), int32(2))
}

func TestSyncFromLoaderIncrementalAndNoOpFastPath(t *testing.T) {
	workers, _ := setupTrackerOps(t, 4)
	loader := &pcap.PacketLoader{
		ParentLoader: pcap.NewPcapLoader(&liveMockLoaderCmds{}, newRunner(context.Background()), pcap.Options{Tracker: workers}),
	}
	defer loader.CloseMain()

	loader.RenewPsmlLoader()

	tbl := NewPacketTable(true)
	require.False(t, tbl.SyncFromLoader(loader, 10))
	require.Equal(t, loader.PsmlLoader, tbl.lastLoader)
	require.False(t, tbl.SyncFromLoader(loader, 10))
}

func TestLiveQuitWithZZWhileBlockedExitsPromptly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("XDG_DATA_HOME", home)

	workers, opsCh := setupTrackerOps(t, 32)
	cmds := &stagedLiveCmds{
		pdmlGate: make(chan struct{}),
		pdmlXML1: `<pdml><packet><proto name="frame" showname="Frame 1" pos="0" size="4"></proto></packet></pdml>`,
		pdmlXML2: `<pdml><packet><proto name="frame" showname="Frame 1" pos="0" size="4"></proto></packet><packet><proto name="tcp" showname="TCP Packet 2" pos="0" size="4"></proto></packet></pdml>`,
		hexOut1:  "0000  45 00 00 01  E...\n\n",
		hexOut2:  "0000  45 00 00 01  E...\n\n0000  45 00 00 02  E...\n\n",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	m := NewModel(ctx, RunOptions{
		IfaceSources: []pcap.PacketSource{pcap.InterfaceSource{Iface: "eth0"}},
		IfaceTmpFile: filepath.Join(t.TempDir(), "zz_quit_blocked.pcap"),
		AutoScroll:   true,
		Cmds:         cmds,
		Opts:         pcap.Options{Tracker: workers},
		OpsChan:      opsCh,
	})
	defer m.Close()

	step := 0
	drv := &funcDriver{
		inner: m,
		onUpdate: func(msg tea.Msg, cmd tea.Cmd) tea.Cmd {
			switch step {
			case 0:
				if len(m.Table.Rows) >= 1 && m.isCapturingOrLoading() {
					step = 1
					return tea.Batch(cmd, func() tea.Msg { return tea.KeyPressMsg{Code: 'x', Text: "x"} })
				}
			case 1:
				step = 2
				return tea.Batch(cmd, func() tea.Msg { return tea.KeyPressMsg{Code: 'Z', Text: "Z"} })
			case 2:
				step = 3
				return tea.Batch(cmd, func() tea.Msg { return tea.KeyPressMsg{Code: 'Z', Text: "Z"} })
			}
			return cmd
		},
	}

	p := tea.NewProgram(
		drv,
		tea.WithContext(ctx),
		tea.WithoutRenderer(),
		tea.WithInput(nil),
		tea.WithOutput(io.Discard),
		tea.WithWindowSize(120, 32),
	)
	_, err := p.Run()
	require.NoError(t, err)
	require.Equal(t, 3, step)
	require.True(t, workers.WaitTimeout(2*time.Second), "ZZ quit must unwind live loaders promptly")
}

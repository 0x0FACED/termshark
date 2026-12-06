// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package pcap

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x0FACED/termshark/v2/pkg/lifecycle"
	"github.com/stretchr/testify/require"
)

const faultTestTimeout = 5 * time.Second

type faultRunner chan func()

func (r faultRunner) Run(fn func()) {
	r <- fn
}

type faultLoader struct {
	*PacketLoader
	runner faultRunner
	ops    chan func()
}

func newFaultLoader(t *testing.T, cmds LoaderCmds) *faultLoader {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))

	workers := lifecycle.New()
	oldOps := OpsChan
	ops := make(chan func(), 100)
	OpsChan = ops
	runner := make(faultRunner, 16)
	h := &faultLoader{
		PacketLoader: &PacketLoader{ParentLoader: NewPcapLoader(cmds, runner, Options{Tracker: workers})},
		runner:       runner,
		ops:          ops,
	}
	t.Cleanup(func() {
		h.CloseMain()
		stopped := make(chan struct{})
		go func() {
			workers.Wait()
			close(stopped)
		}()
		h.pump(t, "fault loader shutdown", stopped, nil)
		OpsChan = oldOps
	})
	return h
}

func (h *faultLoader) pump(t *testing.T, action string, done <-chan struct{}, ops <-chan func()) {
	t.Helper()
	timer := time.NewTimer(faultTestTimeout)
	defer timer.Stop()
	for {
		readyOps := ops
		if h.LoadingAnything() {
			readyOps = nil
		}
		select {
		case <-done:
			return
		case fn := <-h.runner:
			fn()
		case fn := <-readyOps:
			fn()
		case <-timer.C:
			t.Fatalf("timed out waiting for %s", action)
		}
	}
}

type faultCallbacks struct {
	target HandlerCode

	mu           sync.Mutex
	errors       []error
	events       []string
	done         chan struct{}
	doneOnce     sync.Once
	psmlFinished <-chan struct{}
}

func newFaultCallbacks(target HandlerCode) *faultCallbacks {
	return &faultCallbacks{
		target: target,
		done:   make(chan struct{}),
	}
}

func (c *faultCallbacks) OnError(code HandlerCode, err error) {
	c.mu.Lock()
	c.errors = append(c.errors, err)
	c.events = append(c.events, "error")
	c.mu.Unlock()
}

func (c *faultCallbacks) AfterEnd(code HandlerCode) {
	if code == c.target {
		c.mu.Lock()
		c.events = append(c.events, "end")
		c.mu.Unlock()
		c.doneOnce.Do(func() { close(c.done) })
	}
}

func (c *faultCallbacks) OnClear(_ HandlerCode) {
	if c.target == NoneCode {
		c.doneOnce.Do(func() { close(c.done) })
	}
}

func (c *faultCallbacks) Errors() []error {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]error, len(c.errors))
	copy(out, c.errors)
	return out
}

func (c *faultCallbacks) Events() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.events))
	copy(out, c.events)
	return out
}

// fakeCommand implements BasicCommand, TailCommand, and PcapCommand while
// recording process lifecycle invariants (Start, Kill, Wait, Close).
type fakeCommand struct {
	name              string
	pid               int
	stdoutReader      io.ReadCloser
	stdoutPipeErr     error
	startErr          error
	waitErr           error
	stderrSummary     []string
	hangUntilKill     bool
	closeStdoutOnKill bool

	mu           sync.Mutex
	started      bool
	waited       bool
	killed       bool
	stdoutClosed bool

	killCh   chan struct{}
	killOnce sync.Once
	waitCh   chan struct{}
	waitOnce sync.Once

	pr *io.PipeReader
	pw *io.PipeWriter
}

func newStaticCommand(name, output string) *fakeCommand {
	c := &fakeCommand{
		name:         name,
		pid:          101,
		stdoutReader: &trackingReadCloser{rc: io.NopCloser(strings.NewReader(output))},
		killCh:       make(chan struct{}),
		waitCh:       make(chan struct{}),
	}
	c.stdoutReader.(*trackingReadCloser).onClose = func() {
		c.mu.Lock()
		c.stdoutClosed = true
		c.mu.Unlock()
	}
	return c
}

func newBlockingCommand(name, prefix string, pid int) *fakeCommand {
	pr, pw := io.Pipe()
	c := &fakeCommand{
		name:              name,
		pid:               pid,
		hangUntilKill:     true,
		closeStdoutOnKill: true,
		killCh:            make(chan struct{}),
		waitCh:            make(chan struct{}),
		pr:                pr,
		pw:                pw,
	}
	c.stdoutReader = &trackingReadCloser{
		rc: pr,
		onClose: func() {
			c.mu.Lock()
			c.stdoutClosed = true
			c.mu.Unlock()
		},
	}
	if prefix != "" {
		go func() {
			_, _ = io.WriteString(pw, prefix)
			_ = pw.Close()
		}()
	}
	return c
}

type trackingReadCloser struct {
	rc      io.ReadCloser
	onClose func()
}

func (t *trackingReadCloser) Read(p []byte) (int, error) {
	return t.rc.Read(p)
}

func (t *trackingReadCloser) Close() error {
	if t.onClose != nil {
		t.onClose()
	}
	return t.rc.Close()
}

func (c *fakeCommand) String() string          { return c.name }
func (c *fakeCommand) Pid() int                { return c.pid }
func (c *fakeCommand) StderrSummary() []string { return c.stderrSummary }
func (c *fakeCommand) SetStdout(io.Writer)     {}
func (c *fakeCommand) Close() error            { return nil }

func (c *fakeCommand) StdoutReader() (io.ReadCloser, error) {
	if c.stdoutPipeErr != nil {
		return nil, c.stdoutPipeErr
	}
	return c.stdoutReader, nil
}

func (c *fakeCommand) Start() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.startErr != nil {
		return c.startErr
	}
	c.started = true
	return nil
}

func (c *fakeCommand) Kill() error {
	c.mu.Lock()
	c.killed = true
	c.mu.Unlock()
	c.killOnce.Do(func() {
		close(c.killCh)
		if c.closeStdoutOnKill && c.pw != nil {
			_ = c.pw.Close()
		}
	})
	return nil
}

func (c *fakeCommand) Wait() error {
	if c.hangUntilKill {
		<-c.killCh
	}
	c.mu.Lock()
	c.waited = true
	err := c.waitErr
	c.mu.Unlock()
	c.waitOnce.Do(func() { close(c.waitCh) })
	return err
}

func (c *fakeCommand) snapshot() (started, waited, killed, stdoutClosed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.started, c.waited, c.killed, c.stdoutClosed
}

// execExitError produces a real *exec.ExitError with a given exit code and stderr.
func realFailingCommand(t *testing.T, script string) PcapCommand {
	t.Helper()
	return &Command{Cmd: exec.Command("sh", "-c", script)}
}

type faultCommands struct {
	iface func([]string, string, string) BasicCommand
	tail  func(string) TailCommand
	psml  func(interface{}, string) PcapCommand
	pcap  func(string, string) PcapCommand
	pdml  func(string, string) PcapCommand
}

func (f *faultCommands) Iface(ifaces []string, captureFilter string, tmpfile string) BasicCommand {
	if f.iface != nil {
		return f.iface(ifaces, captureFilter, tmpfile)
	}
	return newStaticCommand("fake-iface", "")
}

func (f *faultCommands) Tail(tmpfile string) TailCommand {
	if f.tail != nil {
		return f.tail(tmpfile)
	}
	return newStaticCommand("fake-tail", "")
}

func (f *faultCommands) Psml(pcap interface{}, displayFilter string) PcapCommand {
	if f.psml != nil {
		return f.psml(pcap, displayFilter)
	}
	return newStaticCommand("fake-psml", "")
}

func (f *faultCommands) Pcap(pcap string, displayFilter string) PcapCommand {
	if f.pcap != nil {
		return f.pcap(pcap, displayFilter)
	}
	return newStaticCommand("fake-pcap", "")
}

func (f *faultCommands) Pdml(pcap string, displayFilter string) PcapCommand {
	if f.pdml != nil {
		return f.pdml(pcap, displayFilter)
	}
	return newStaticCommand("fake-pdml", "")
}

func TestFaultEmptyPsml(t *testing.T) {
	psmlCmd := newStaticCommand("psml-empty", "")
	h := newFaultLoader(t, &faultCommands{
		psml: func(interface{}, string) PcapCommand { return psmlCmd },
	})

	cb := newFaultCallbacks(PsmlCode)
	h.LoadPcap("empty.pcap", "", cb)
	h.pump(t, "empty PSML load", cb.done, h.ops)

	require.Empty(t, cb.Errors())
	require.Equal(t, 0, h.NumLoaded())
	require.False(t, h.LoadingAnything())

	started, waited, _, closed := psmlCmd.snapshot()
	require.True(t, started)
	require.True(t, waited)
	require.True(t, closed)
}

func TestFaultMalformedPsml(t *testing.T) {
	tests := []struct {
		name      string
		xml       string
		wantError bool
	}{
		{
			name:      "empty structure",
			xml:       `<psml><structure></structure></psml>`,
			wantError: true,
		},
		{
			name:      "packet without sections",
			xml:       `<psml><structure><section>No.</section><section>Info</section></structure><packet></packet></psml>`,
			wantError: true,
		},
		{
			name:      "non-numeric frame number",
			xml:       `<psml><structure><section>No.</section><section>Info</section></structure><packet><section>not-a-number</section><section>bad</section></packet></psml>`,
			wantError: true,
		},
		{
			name:      "extra sections in later packet",
			xml:       `<psml><structure><section>No.</section><section>Info</section></structure><packet><section>1</section><section>first</section></packet><packet><section>2</section><section>second</section><section>extra1</section><section>extra2</section></packet></psml>`,
			wantError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			psmlCmd := newStaticCommand("psml-"+tt.name, tt.xml)
			h := newFaultLoader(t, &faultCommands{
				psml: func(interface{}, string) PcapCommand { return psmlCmd },
			})

			cb := newFaultCallbacks(PsmlCode)
			h.LoadPcap("bad.pcap", "", cb)
			h.pump(t, tt.name, cb.done, h.ops)

			require.False(t, h.LoadingAnything())
			if tt.wantError {
				require.NotEmpty(t, cb.Errors(), "expected malformed PSML error to be reported")
			}

			started, waited, _, closed := psmlCmd.snapshot()
			require.True(t, started)
			require.True(t, waited)
			require.True(t, closed)
		})
	}
}

func TestFaultTruncatedPsmlKillsAndWaitsProcesses(t *testing.T) {
	t.Run("offline hanging psml on truncated xml", func(t *testing.T) {
		truncated := `<psml><structure><section>No.</section><section>Info</section></structure><packet><section>1</section><section>ok</section></packet><packet><section>2</section><section>half`
		psmlCmd := newBlockingCommand("psml-truncated", truncated, 201)

		h := newFaultLoader(t, &faultCommands{
			psml: func(interface{}, string) PcapCommand { return psmlCmd },
		})

		cb := newFaultCallbacks(PsmlCode)
		h.LoadPcap("trunc.pcap", "", cb)
		h.pump(t, "truncated PSML load", cb.done, h.ops)

		require.NotEmpty(t, cb.Errors())
		require.Equal(t, 1, h.NumLoaded())

		started, waited, killed, closed := psmlCmd.snapshot()
		require.True(t, started)
		require.True(t, killed)
		require.True(t, waited)
		require.True(t, closed)
	})

	t.Run("live fifo mode kills tail when psml fails", func(t *testing.T) {
		tmpFile := filepath.Join(t.TempDir(), "capture.pcap")
		ifaceCmd := newBlockingCommand("iface-live", "", 301)
		tailCmd := newBlockingCommand("tail-live", "", 302)
		tailCmd.closeStdoutOnKill = false
		truncated := `<psml><structure><section>No.</section><section>Info</section></structure><packet><section>bad-num</section><section>oops</section></packet></psml>`
		psmlCmd := newBlockingCommand("psml-live", truncated, 303)

		var tailOut atomic.Value
		var tailSetOnce sync.Once
		wrappedTail := &tailWriterCmd{
			fakeCommand: tailCmd,
			onSetStdout: func(w io.Writer) {
				tailOut.Store(w)
				tailSetOnce.Do(func() {
					// Trigger the filesystem write event expected by waitForFileData.
					go func() {
						deadline := time.Now().Add(2 * time.Second)
						for time.Now().Before(deadline) {
							if _, err := os.Stat(tmpFile); err == nil {
								_ = os.WriteFile(tmpFile, []byte("pcap"), 0644)
								return
							}
							time.Sleep(10 * time.Millisecond)
						}
					}()
				})
			},
		}

		h := newFaultLoader(t, &faultCommands{
			iface: func([]string, string, string) BasicCommand { return ifaceCmd },
			tail:  func(string) TailCommand { return wrappedTail },
			psml:  func(interface{}, string) PcapCommand { return psmlCmd },
		})

		cb := newFaultCallbacks(PsmlCode)
		err := h.LoadInterfaces([]PacketSource{InterfaceSource{Iface: "eth0"}}, "", "", tmpFile, cb)
		require.NoError(t, err)

		h.pump(t, "live truncated PSML failure", cb.done, h.ops)
		require.NotEmpty(t, cb.Errors())

		// Tail must be killed and waited cleanly without waiting for Loader.CloseMain().
		select {
		case <-tailCmd.waitCh:
		case <-time.After(2 * time.Second):
			t.Fatal("tail process remained running after PSML failure")
		}
		_, tailWaited, tailKilled, _ := tailCmd.snapshot()
		require.True(t, tailKilled)
		require.True(t, tailWaited)

		_, psmlWaited, psmlKilled, psmlClosed := psmlCmd.snapshot()
		require.True(t, psmlKilled)
		require.True(t, psmlWaited)
		require.True(t, psmlClosed)
	})
}

type tailWriterCmd struct {
	*fakeCommand
	onSetStdout func(io.Writer)
}

func (c *tailWriterCmd) SetStdout(w io.Writer) {
	if c.onSetStdout != nil {
		c.onSetStdout(w)
	}
}

func TestFaultTSharkLaunchErrors(t *testing.T) {
	t.Run("psml start error", func(t *testing.T) {
		psmlCmd := newStaticCommand("psml-start-fail", "")
		psmlCmd.startErr = errors.New("executable file not found in $PATH")

		h := newFaultLoader(t, &faultCommands{
			psml: func(interface{}, string) PcapCommand { return psmlCmd },
		})

		cb := newFaultCallbacks(PsmlCode)
		h.LoadPcap("missing.pcap", "", cb)
		h.pump(t, "psml start failure", cb.done, h.ops)

		require.NotEmpty(t, cb.Errors())
		require.Contains(t, cb.Errors()[0].Error(), "executable file not found")
		require.False(t, h.LoadingAnything())

		_, waited, _, closed := psmlCmd.snapshot()
		require.False(t, waited)
		require.True(t, closed)
	})

	t.Run("psml stdout pipe error", func(t *testing.T) {
		psmlCmd := newStaticCommand("psml-pipe-fail", "")
		psmlCmd.stdoutPipeErr = errors.New("pipe failed")

		h := newFaultLoader(t, &faultCommands{
			psml: func(interface{}, string) PcapCommand { return psmlCmd },
		})

		cb := newFaultCallbacks(PsmlCode)
		h.LoadPcap("pipe.pcap", "", cb)
		h.pump(t, "psml pipe failure", cb.done, h.ops)

		require.NotEmpty(t, cb.Errors())
		require.Contains(t, cb.Errors()[0].Error(), "pipe failed")
		require.False(t, h.LoadingAnything())
	})

	t.Run("pdml start error still lets pcap finish cleanly", func(t *testing.T) {
		psmlCmd := newStaticCommand("psml-ok", `<psml><structure><section>No.</section><section>Info</section></structure><packet><section>1</section><section>ok</section></packet></psml>`)
		pdmlCmd := newStaticCommand("pdml-start-fail", "")
		pdmlCmd.startErr = errors.New("pdml start failed")
		pcapCmd := newStaticCommand("pcap-ok", "0000  45 00   E.\n\n")

		h := newFaultLoader(t, &faultCommands{
			psml: func(interface{}, string) PcapCommand { return psmlCmd },
			pdml: func(string, string) PcapCommand { return pdmlCmd },
			pcap: func(string, string) PcapCommand { return pcapCmd },
		})

		psmlCB := newFaultCallbacks(PsmlCode)
		h.LoadPcap("test.pcap", "", psmlCB)
		h.pump(t, "psml before stage2 start fail", psmlCB.done, h.ops)

		stage2CB := newFaultCallbacks(PdmlCode)
		rem := ProcessPdmlRequests([]LoadPcapSlice{{Row: 0}}, h.ParentLoader, h.PdmlLoader, stage2CB)
		require.Empty(t, rem)
		h.pump(t, "pdml start failure", stage2CB.done, h.ops)

		require.NotEmpty(t, stage2CB.Errors())
		require.Contains(t, stage2CB.Errors()[0].Error(), "pdml start failed")
		require.False(t, h.LoadingAnything())

		_, pcapWaited, _, pcapClosed := pcapCmd.snapshot()
		require.True(t, pcapWaited)
		require.True(t, pcapClosed)

		ce, ok := h.CacheAt(0)
		require.True(t, ok)
		require.False(t, ce.PdmlComplete)
	})

	t.Run("pcap start error still lets pdml finish cleanly", func(t *testing.T) {
		psmlCmd := newStaticCommand("psml-ok", `<psml><structure><section>No.</section><section>Info</section></structure><packet><section>1</section><section>ok</section></packet></psml>`)
		pdmlCmd := newStaticCommand("pdml-ok", `<pdml><packet><proto name="frame"></proto></packet></pdml>`)
		pcapCmd := newStaticCommand("pcap-start-fail", "")
		pcapCmd.startErr = errors.New("pcap start failed")

		h := newFaultLoader(t, &faultCommands{
			psml: func(interface{}, string) PcapCommand { return psmlCmd },
			pdml: func(string, string) PcapCommand { return pdmlCmd },
			pcap: func(string, string) PcapCommand { return pcapCmd },
		})

		psmlCB := newFaultCallbacks(PsmlCode)
		h.LoadPcap("test.pcap", "", psmlCB)
		h.pump(t, "psml before pcap start fail", psmlCB.done, h.ops)

		stage2CB := newFaultCallbacks(PdmlCode)
		rem := ProcessPdmlRequests([]LoadPcapSlice{{Row: 0}}, h.ParentLoader, h.PdmlLoader, stage2CB)
		require.Empty(t, rem)
		h.pump(t, "pcap start failure", stage2CB.done, h.ops)

		require.NotEmpty(t, stage2CB.Errors())
		require.Contains(t, stage2CB.Errors()[0].Error(), "pcap start failed")
		require.False(t, h.LoadingAnything())

		_, pdmlWaited, _, pdmlClosed := pdmlCmd.snapshot()
		require.True(t, pdmlWaited)
		require.True(t, pdmlClosed)

		ce, ok := h.CacheAt(0)
		require.True(t, ok)
		require.False(t, ce.PcapComplete)
	})

	t.Run("iface start error", func(t *testing.T) {
		tmpFile := filepath.Join(t.TempDir(), "iface.pcap")
		ifaceCmd := newStaticCommand("iface-start-fail", "")
		ifaceCmd.startErr = errors.New("dumpcap not found")
		psmlCmd := newBlockingCommand("psml-wait", "", 401)

		h := newFaultLoader(t, &faultCommands{
			iface: func([]string, string, string) BasicCommand { return ifaceCmd },
			psml:  func(interface{}, string) PcapCommand { return psmlCmd },
		})

		cb := newFaultCallbacks(PsmlCode)
		err := h.LoadInterfaces([]PacketSource{InterfaceSource{Iface: "eth0"}}, "", "", tmpFile, cb)
		require.NoError(t, err)

		// Cancel PSML once OnError is observed from iface start failure.
		deadline := time.Now().Add(2 * time.Second)
		for len(cb.Errors()) == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		require.NotEmpty(t, cb.Errors())
		require.Contains(t, cb.Errors()[0].Error(), "dumpcap not found")

		h.StopLoadPsmlAndIface(cb)
		h.pump(t, "iface start failure cleanup", cb.done, h.ops)
		require.False(t, h.LoadingAnything())
	})
}

func TestFaultTSharkExitErrorsOnEmptyOutput(t *testing.T) {
	t.Run("psml non-zero exit reports error before AfterEnd", func(t *testing.T) {
		psmlCmd := realFailingCommand(t, "echo 'tshark: bad pcap' >&2; exit 2")
		h := newFaultLoader(t, &faultCommands{
			psml: func(interface{}, string) PcapCommand { return psmlCmd },
		})

		cb := newFaultCallbacks(PsmlCode)
		h.LoadPcap("corrupt.pcap", "", cb)
		h.pump(t, "psml exit error", cb.done, h.ops)

		require.NotEmpty(t, cb.Errors(), "expected non-zero PSML exit to report error")
		require.Contains(t, cb.Errors()[0].Error(), "tshark: bad pcap")
		require.Equal(t, []string{"error", "end"}, cb.Events(), "OnError must complete before AfterEnd")
	})

	t.Run("pdml non-zero exit with empty output reports error and does not mark complete", func(t *testing.T) {
		psmlCmd := newStaticCommand("psml-ok", `<psml><structure><section>No.</section><section>Info</section></structure><packet><section>1</section><section>ok</section></packet></psml>`)
		pdmlCmd := realFailingCommand(t, "echo 'pdml failed' >&2; exit 2")
		pcapCmd := newStaticCommand("pcap-ok", "0000  45 00   E.\n\n")

		h := newFaultLoader(t, &faultCommands{
			psml: func(interface{}, string) PcapCommand { return psmlCmd },
			pdml: func(string, string) PcapCommand { return pdmlCmd },
			pcap: func(string, string) PcapCommand { return pcapCmd },
		})

		psmlCB := newFaultCallbacks(PsmlCode)
		h.LoadPcap("test.pcap", "", psmlCB)
		h.pump(t, "psml before pdml exit fail", psmlCB.done, h.ops)

		stage2CB := newFaultCallbacks(PdmlCode)
		rem := ProcessPdmlRequests([]LoadPcapSlice{{Row: 0}}, h.ParentLoader, h.PdmlLoader, stage2CB)
		require.Empty(t, rem)
		h.pump(t, "pdml empty exit error", stage2CB.done, h.ops)

		require.NotEmpty(t, stage2CB.Errors())
		require.Contains(t, stage2CB.Errors()[0].Error(), "pdml failed")
		require.Equal(t, []string{"error", "end"}, stage2CB.Events())

		ce, ok := h.CacheAt(0)
		require.True(t, ok)
		require.False(t, ce.PdmlComplete, "failed PDML load must not be cached as complete")
	})

	t.Run("pcap non-zero exit with empty output reports error and does not mark complete", func(t *testing.T) {
		psmlCmd := newStaticCommand("psml-ok", `<psml><structure><section>No.</section><section>Info</section></structure><packet><section>1</section><section>ok</section></packet></psml>`)
		pdmlCmd := newStaticCommand("pdml-ok", `<pdml><packet><proto name="frame"></proto></packet></pdml>`)
		pcapCmd := realFailingCommand(t, "echo 'pcap failed' >&2; exit 2")

		h := newFaultLoader(t, &faultCommands{
			psml: func(interface{}, string) PcapCommand { return psmlCmd },
			pdml: func(string, string) PcapCommand { return pdmlCmd },
			pcap: func(string, string) PcapCommand { return pcapCmd },
		})

		psmlCB := newFaultCallbacks(PsmlCode)
		h.LoadPcap("test.pcap", "", psmlCB)
		h.pump(t, "psml before pcap exit fail", psmlCB.done, h.ops)

		stage2CB := newFaultCallbacks(PdmlCode)
		rem := ProcessPdmlRequests([]LoadPcapSlice{{Row: 0}}, h.ParentLoader, h.PdmlLoader, stage2CB)
		require.Empty(t, rem)
		h.pump(t, "pcap empty exit error", stage2CB.done, h.ops)

		require.NotEmpty(t, stage2CB.Errors())
		require.Contains(t, stage2CB.Errors()[0].Error(), "pcap failed")
		require.Equal(t, []string{"error", "end"}, stage2CB.Events())

		ce, ok := h.CacheAt(0)
		require.True(t, ok)
		require.False(t, ce.PcapComplete, "failed PCAP bytes load must not be cached as complete")
	})
}

func TestFaultTruncatedStage2Output(t *testing.T) {
	t.Run("truncated pdml xml reports error and does not mark complete", func(t *testing.T) {
		psmlCmd := newStaticCommand("psml-ok", `<psml><structure><section>No.</section><section>Info</section></structure><packet><section>1</section><section>ok</section></packet></psml>`)
		pdmlCmd := newStaticCommand("pdml-trunc", `<pdml><packet><proto name="frame"><field name="frame.number" show="1"/>`)
		pcapCmd := newStaticCommand("pcap-ok", "0000  45 00   E.\n\n")

		h := newFaultLoader(t, &faultCommands{
			psml: func(interface{}, string) PcapCommand { return psmlCmd },
			pdml: func(string, string) PcapCommand { return pdmlCmd },
			pcap: func(string, string) PcapCommand { return pcapCmd },
		})

		psmlCB := newFaultCallbacks(PsmlCode)
		h.LoadPcap("test.pcap", "", psmlCB)
		h.pump(t, "psml before truncated pdml", psmlCB.done, h.ops)

		stage2CB := newFaultCallbacks(PdmlCode)
		rem := ProcessPdmlRequests([]LoadPcapSlice{{Row: 0}}, h.ParentLoader, h.PdmlLoader, stage2CB)
		require.Empty(t, rem)
		h.pump(t, "truncated pdml", stage2CB.done, h.ops)

		require.NotEmpty(t, stage2CB.Errors())
		_, pdmlWaited, _, pdmlClosed := pdmlCmd.snapshot()
		require.True(t, pdmlWaited)
		require.True(t, pdmlClosed)

		ce, ok := h.CacheAt(0)
		require.True(t, ok)
		require.False(t, ce.PdmlComplete)
	})

	t.Run("truncated pcap hexdump reports error and does not mark complete", func(t *testing.T) {
		psmlCmd := newStaticCommand("psml-ok", `<psml><structure><section>No.</section><section>Info</section></structure><packet><section>1</section><section>ok</section></packet></psml>`)
		pdmlCmd := newStaticCommand("pdml-ok", `<pdml><packet><proto name="frame"></proto></packet></pdml>`)
		pcapCmd := newStaticCommand("pcap-trunc", "0000  45 00 00 28  E..(")

		h := newFaultLoader(t, &faultCommands{
			psml: func(interface{}, string) PcapCommand { return psmlCmd },
			pdml: func(string, string) PcapCommand { return pdmlCmd },
			pcap: func(string, string) PcapCommand { return pcapCmd },
		})

		psmlCB := newFaultCallbacks(PsmlCode)
		h.LoadPcap("test.pcap", "", psmlCB)
		h.pump(t, "psml before truncated pcap", psmlCB.done, h.ops)

		stage2CB := newFaultCallbacks(PdmlCode)
		rem := ProcessPdmlRequests([]LoadPcapSlice{{Row: 0}}, h.ParentLoader, h.PdmlLoader, stage2CB)
		require.Empty(t, rem)
		h.pump(t, "truncated pcap hexdump", stage2CB.done, h.ops)

		require.NotEmpty(t, stage2CB.Errors())
		_, pcapWaited, _, pcapClosed := pcapCmd.snapshot()
		require.True(t, pcapWaited)
		require.True(t, pcapClosed)

		ce, ok := h.CacheAt(0)
		require.True(t, ok)
		require.False(t, ce.PcapComplete)
	})
}

func TestLiveFifoByteTrackingStopsTailCleanly(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "live.pcap")
	payload := []byte("0123456789abcdef")

	ifaceDone := make(chan struct{})
	ifaceCmd := &liveTestIfaceCmd{
		tmpFile: tmpFile,
		payload: payload,
		done:    ifaceDone,
	}

	tailCmd := newBlockingCommand("tail-live-ok", "", 502)
	tailCmd.closeStdoutOnKill = false
	wrappedTail := &liveTestTailCmd{
		fakeCommand: tailCmd,
		payload:     payload,
	}

	psmlOutPR, psmlOutPW := io.Pipe()
	psmlCmd := &liveTestPsmlCmd{
		pr: psmlOutPR,
		pw: psmlOutPW,
		xml: `<psml><structure><section>No.</section><section>Info</section></structure>` +
			`<packet><section>1</section><section>live pkt</section></packet></psml>`,
	}

	h := newFaultLoader(t, &faultCommands{
		iface: func([]string, string, string) BasicCommand { return ifaceCmd },
		tail:  func(string) TailCommand { return wrappedTail },
		psml: func(src interface{}, _ string) PcapCommand {
			psmlCmd.stdin, _ = src.(io.Reader)
			return psmlCmd
		},
	})

	cb := newFaultCallbacks(PsmlCode)
	require.NoError(t, h.LoadInterfaces([]PacketSource{InterfaceSource{Iface: "eth0"}}, "", "", tmpFile, cb))

	h.pump(t, "live fifo completion", cb.done, h.ops)
	require.Empty(t, cb.Errors())
	require.Equal(t, 1, h.NumLoaded())

	select {
	case <-tailCmd.waitCh:
	case <-time.After(2 * time.Second):
		t.Fatal("tail was not stopped and waited after all FIFO bytes were read")
	}
	_, tailWaited, tailKilled, _ := tailCmd.snapshot()
	require.True(t, tailKilled)
	require.True(t, tailWaited)
}

type liveTestIfaceCmd struct {
	tmpFile string
	payload []byte
	done    chan struct{}
}

func (c *liveTestIfaceCmd) String() string          { return "live-iface" }
func (c *liveTestIfaceCmd) Pid() int                { return 501 }
func (c *liveTestIfaceCmd) Kill() error             { return nil }
func (c *liveTestIfaceCmd) StderrSummary() []string { return nil }
func (c *liveTestIfaceCmd) Start() error {
	go func() {
		defer close(c.done)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(c.tmpFile); err == nil {
				_ = os.WriteFile(c.tmpFile, c.payload, 0644)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	return nil
}
func (c *liveTestIfaceCmd) Wait() error {
	<-c.done
	return nil
}

type liveTestTailCmd struct {
	*fakeCommand
	payload []byte
	out     io.Writer
}

func (c *liveTestTailCmd) SetStdout(w io.Writer) { c.out = w }
func (c *liveTestTailCmd) Start() error {
	if err := c.fakeCommand.Start(); err != nil {
		return err
	}
	go func() {
		_, _ = c.out.Write(c.payload)
	}()
	return nil
}

type liveTestPsmlCmd struct {
	stdin io.Reader
	pr    *io.PipeReader
	pw    *io.PipeWriter
	xml   string
	done  chan struct{}
}

func (c *liveTestPsmlCmd) String() string          { return "live-psml" }
func (c *liveTestPsmlCmd) Pid() int                { return 503 }
func (c *liveTestPsmlCmd) Kill() error             { _ = c.pw.Close(); return nil }
func (c *liveTestPsmlCmd) StderrSummary() []string { return nil }
func (c *liveTestPsmlCmd) StdoutReader() (io.ReadCloser, error) {
	return c.pr, nil
}
func (c *liveTestPsmlCmd) Start() error {
	c.done = make(chan struct{})
	go func() {
		defer close(c.done)
		if c.stdin != nil {
			_, _ = io.Copy(io.Discard, c.stdin)
		}
		_, _ = io.WriteString(c.pw, c.xml)
		_ = c.pw.Close()
	}()
	return nil
}
func (c *liveTestPsmlCmd) Wait() error {
	<-c.done
	return nil
}

type headlessSliceRecorder struct {
	mu       sync.Mutex
	events   []string
	headers  int
	errors   []error
	psmlDone chan struct{}
	pdmlDone chan struct{}
	clearCh  chan struct{}
}

func newHeadlessSliceRecorder() *headlessSliceRecorder {
	return &headlessSliceRecorder{
		psmlDone: make(chan struct{}),
		pdmlDone: make(chan struct{}),
		clearCh:  make(chan struct{}),
	}
}

func (r *headlessSliceRecorder) OnClear(HandlerCode) {
	r.mu.Lock()
	r.events = append(r.events, "clear")
	r.mu.Unlock()
	select {
	case <-r.clearCh:
	default:
		if len(r.events) > 1 {
			close(r.clearCh)
		}
	}
}

func (r *headlessSliceRecorder) OnNewSource(HandlerCode) {
	r.mu.Lock()
	r.events = append(r.events, "new-source")
	r.mu.Unlock()
}

func (r *headlessSliceRecorder) BeforeBegin(code HandlerCode) {
	r.mu.Lock()
	r.events = append(r.events, "begin:"+codeName(code))
	r.mu.Unlock()
}

func (r *headlessSliceRecorder) OnPsmlHeader(HandlerCode) {
	r.mu.Lock()
	r.headers++
	r.mu.Unlock()
}

func (r *headlessSliceRecorder) AfterEnd(code HandlerCode) {
	r.mu.Lock()
	r.events = append(r.events, "end:"+codeName(code))
	r.mu.Unlock()
	switch code {
	case PsmlCode:
		close(r.psmlDone)
	case PdmlCode:
		close(r.pdmlDone)
	}
}

func (r *headlessSliceRecorder) OnError(_ HandlerCode, err error) {
	r.mu.Lock()
	r.errors = append(r.errors, err)
	r.mu.Unlock()
}

func codeName(code HandlerCode) string {
	switch code {
	case PsmlCode:
		return "psml"
	case PdmlCode:
		return "pdml"
	default:
		return "other"
	}
}

func TestHeadlessVerticalSliceWithoutUI(t *testing.T) {
	psmlXML := `<psml>` +
		`<structure><section>No.</section><section>Info</section></structure>` +
		`<packet foreground="#112233" background="#aabbcc"><section>5</section><section>GET /</section></packet>` +
		`</psml>`
	pdmlXML := `<pdml><packet><proto name="frame"><field name="frame.number" show="5"/></proto></packet></pdml>`
	hexOut := "0000  45 00 00 28  E..(\n\n"

	h := newFaultLoader(t, &faultCommands{
		psml: func(interface{}, string) PcapCommand { return newStaticCommand("psml-slice", psmlXML) },
		pdml: func(string, string) PcapCommand { return newStaticCommand("pdml-slice", pdmlXML) },
		pcap: func(string, string) PcapCommand { return newStaticCommand("pcap-slice", hexOut) },
	})

	rec := newHeadlessSliceRecorder()
	h.LoadPcap("sample.pcap", "http", rec)
	h.pump(t, "headless psml", rec.psmlDone, h.ops)

	require.Empty(t, rec.errors)
	require.Equal(t, []string{"Info"}, h.PsmlHeaders())
	num, summary, ok := h.PacketAtRow(0)
	require.True(t, ok)
	require.Equal(t, 5, num)
	require.Equal(t, []string{"GET /"}, summary)
	require.Equal(t, []PacketColors{{FG: "#112233", BG: "#aabbcc"}}, h.PsmlColors())

	rem := ProcessPdmlRequests([]LoadPcapSlice{{Row: 0}}, h.ParentLoader, h.PdmlLoader, rec)
	require.Empty(t, rem)
	h.pump(t, "headless pdml+bytes", rec.pdmlDone, h.ops)

	ce, cached := h.CacheAt(0)
	require.True(t, cached)
	require.True(t, ce.Complete())
	require.Len(t, ce.Pdml, 1)
	require.Len(t, ce.Pcap, 1)
	require.Equal(t, []byte{0x45, 0x00, 0x00, 0x28}, ce.Pcap[0])

	h.ClearPcap(rec)
	h.pump(t, "headless clear", rec.clearCh, h.ops)
	require.True(t, h.Empty())
	require.Equal(t, []string{"clear", "new-source", "begin:psml", "end:psml", "begin:pdml", "end:pdml", "clear"}, rec.events)
}

func TestHexdumpParserHandlesMultiSourceReassembledPackets(t *testing.T) {
	psmlOut := `<psml><structure><section>No.</section><section>Info</section></structure>` +
		`<packet><section>1</section><section>Pkt 1</section></packet>` +
		`<packet><section>2</section><section>Reassembled Pkt 2</section></packet>` +
		`<packet><section>3</section><section>Pkt 3</section></packet></psml>`
	pdmlOut := `<pdml>` +
		`<packet><proto name="frame"></proto></packet>` +
		`<packet><proto name="frame"></proto></packet>` +
		`<packet><proto name="frame"></proto></packet></pdml>`
	hexOut := "0000  01 02 03 04  ....\n" +
		"\n" +
		"Packet (6 bytes):\n" +
		"0000  aa bb cc dd ee ff  ......\n" +
		"Reassembled IPv4 (4 bytes):\n" +
		"0000  11 22 33 44  .\"3D\n" +
		"\n" +
		"\n" +
		"0000  de ad be ef  ....\n" +
		"\n"

	h := newFaultLoader(t, &faultCommands{
		psml: func(interface{}, string) PcapCommand { return newStaticCommand("psml-multi", psmlOut) },
		pdml: func(string, string) PcapCommand { return newStaticCommand("pdml-multi", pdmlOut) },
		pcap: func(string, string) PcapCommand { return newStaticCommand("pcap-multi", hexOut) },
	})

	rec := newHeadlessSliceRecorder()
	h.LoadPcap("multi.pcap", "", rec)
	h.pump(t, "multi psml", rec.psmlDone, h.ops)

	rem := ProcessPdmlRequests([]LoadPcapSlice{{Row: 0}}, h.ParentLoader, h.PdmlLoader, rec)
	require.Empty(t, rem)
	h.pump(t, "multi pdml+bytes", rec.pdmlDone, h.ops)
	require.Empty(t, rec.errors)

	ce, ok := h.CacheAt(0)
	require.True(t, ok)
	require.True(t, ce.Complete())
	require.Len(t, ce.Pdml, 3)
	require.Len(t, ce.Pcap, 3)
	require.Equal(t, []byte{0x01, 0x02, 0x03, 0x04}, ce.Pcap[0])
	require.Equal(t, []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, ce.Pcap[1])
	require.Equal(t, []byte{0xde, 0xad, 0xbe, 0xef}, ce.Pcap[2])
}

func TestLiveUnexpectedIfaceExitDrainsAndStopsOrphanedTailAndPsml(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "orphan.pcap")

	ifaceCmd := newBlockingCommand("iface-crash", "", 601)
	ifaceCmd.waitErr = errors.New("capture exited unexpectedly")
	tailCmd := newBlockingCommand("tail-orphan", "", 602)
	tailCmd.waitErr = errors.New("tail killed")
	psmlCmd := newBlockingCommand("psml-orphan", "", 603)
	psmlCmd.waitErr = errors.New("psml killed")

	tailReady := make(chan io.Writer, 1)
	wrappedTail := &tailWriterCmd{
		fakeCommand: tailCmd,
		onSetStdout: func(w io.Writer) {
			tailReady <- w
		},
	}

	h := newFaultLoader(t, &faultCommands{
		iface: func([]string, string, string) BasicCommand { return ifaceCmd },
		tail:  func(string) TailCommand { return wrappedTail },
		psml:  func(interface{}, string) PcapCommand { return psmlCmd },
	})

	cb := newFaultCallbacks(PsmlCode)
	require.NoError(t, h.LoadInterfaces([]PacketSource{InterfaceSource{Iface: "eth0"}}, "", "", tmpFile, cb))

	var tailPipe io.Writer
	select {
	case tailPipe = <-tailReady:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tail SetStdout")
	}

	// Simulate live capture creating tmpFile data so waitForFileData unblocks and tail starts,
	// while reading fewer bytes ("partial") than the 64-byte file size before iface crashes.
	require.Eventually(t, func() bool {
		_, err := os.Stat(tmpFile)
		return err == nil
	}, 2*time.Second, 5*time.Millisecond)
	require.NoError(t, os.WriteFile(tmpFile, make([]byte, 64), 0644))

	go func() {
		_, _ = io.WriteString(psmlCmd.pw, `<psml><structure><section>No.</section><section>Info</section></structure>`)
	}()

	require.Eventually(t, func() bool {
		started, _, _, _ := tailCmd.snapshot()
		return started
	}, 2*time.Second, 5*time.Millisecond)

	_, _ = tailPipe.Write([]byte("partial"))
	_ = ifaceCmd.Kill()

	// The 600ms drain timeout should kill tail & psml cleanly even though read != written.
	h.pump(t, "unexpected iface crash drain", cb.done, h.ops)

	select {
	case <-tailCmd.waitCh:
	case <-time.After(2 * time.Second):
		t.Fatal("tail process stayed orphaned after unexpected iface termination")
	}
	_, _, tailKilled, _ := tailCmd.snapshot()
	_, _, psmlKilled, _ := psmlCmd.snapshot()
	require.True(t, tailKilled)
	require.True(t, psmlKilled)
}

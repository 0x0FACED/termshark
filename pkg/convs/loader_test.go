// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package convs

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/summary"
	"github.com/gcla/gowid"
	"github.com/gcla/gowid/gwtest"
	"github.com/stretchr/testify/require"
)

type syncConvsApp struct {
	gowid.IApp
}

func (a syncConvsApp) Run(ev gowid.IAfterRenderEvent) error {
	ev.RunThenRenderEvent(a)
	return nil
}

type fakeConvsCmd struct {
	name     string
	pid      int
	out      string
	startErr error
	waitErr  error

	mu     sync.Mutex
	closed bool
	waited bool
	events []string
}

func (c *fakeConvsCmd) String() string          { return c.name }
func (c *fakeConvsCmd) Pid() int                { return c.pid }
func (c *fakeConvsCmd) Kill() error             { return nil }
func (c *fakeConvsCmd) StderrSummary() []string { return nil }
func (c *fakeConvsCmd) Start() error            { return c.startErr }
func (c *fakeConvsCmd) Wait() error {
	c.mu.Lock()
	c.waited = true
	c.events = append(c.events, "wait")
	c.mu.Unlock()
	return c.waitErr
}
func (c *fakeConvsCmd) StdoutReader() (io.ReadCloser, error) {
	return &convsTrackRC{
		rc: io.NopCloser(strings.NewReader(c.out)),
		onEOF: func() {
			c.mu.Lock()
			c.events = append(c.events, "read-eof")
			c.mu.Unlock()
		},
		onClose: func() {
			c.mu.Lock()
			c.closed = true
			c.mu.Unlock()
		},
	}, nil
}

type convsTrackRC struct {
	rc      io.ReadCloser
	onEOF   func()
	onClose func()
	eofOnce sync.Once
}

func (r *convsTrackRC) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if err == io.EOF {
		r.eofOnce.Do(r.onEOF)
	}
	return n, err
}

func (r *convsTrackRC) Close() error {
	r.onClose()
	return r.rc.Close()
}

type fakeConvsCmds struct {
	cmd pcap.IPcapCommand
}

func (f fakeConvsCmds) Convs(string, []string, string, bool, bool) pcap.IPcapCommand {
	return f.cmd
}

type convsTestCB struct {
	mu      sync.Mutex
	data    string
	success *bool
	errors  []error
	endCh   chan struct{}
}

func newConvsTestCB() *convsTestCB {
	return &convsTestCB{endCh: make(chan struct{})}
}

func (c *convsTestCB) OnData(d string) {
	c.mu.Lock()
	c.data = d
	c.mu.Unlock()
}

func (c *convsTestCB) AfterDataEnd(ok bool) {
	c.mu.Lock()
	c.success = &ok
	c.mu.Unlock()
}

func (c *convsTestCB) AfterEnd(code pcap.HandlerCode, _ gowid.IApp) {
	if code&pcap.ConvCode != 0 {
		close(c.endCh)
	}
}

func (c *convsTestCB) OnError(_ pcap.HandlerCode, _ gowid.IApp, err error) {
	c.mu.Lock()
	c.errors = append(c.errors, err)
	c.mu.Unlock()
}

func TestConvsLoaderWaitOrderAndErrors(t *testing.T) {
	var wg sync.WaitGroup
	oldWG, oldSummaryWG := Goroutinewg, summary.Goroutinewg
	Goroutinewg, summary.Goroutinewg = &wg, &wg
	t.Cleanup(func() {
		wg.Wait()
		Goroutinewg, summary.Goroutinewg = oldWG, oldSummaryWG
	})

	t.Run("reads stdout before Wait and marks success", func(t *testing.T) {
		cmd := &fakeConvsCmd{name: "convs-ok", pid: 21, out: "TCP Conversations\n"}
		cb := newConvsTestCB()
		l := NewLoader(fakeConvsCmds{cmd: cmd}, context.Background())
		l.StartLoad("test.pcap", []string{"tcp"}, "", false, false, syncConvsApp{gwtest.D}, cb)

		select {
		case <-cb.endCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for convs")
		}
		wg.Wait()

		require.Equal(t, []string{"read-eof", "wait"}, cmd.events)
		require.True(t, cmd.closed)
		require.True(t, cmd.waited)
		require.Equal(t, "TCP Conversations\n", cb.data)
		require.NotNil(t, cb.success)
		require.True(t, *cb.success)
		require.Empty(t, cb.errors)
	})

	t.Run("start error reports error and AfterDataEnd(false)", func(t *testing.T) {
		cmd := &fakeConvsCmd{name: "convs-missing", startErr: errors.New("no tshark")}
		cb := newConvsTestCB()
		l := NewLoader(fakeConvsCmds{cmd: cmd}, context.Background())
		l.StartLoad("test.pcap", []string{"tcp"}, "", false, false, syncConvsApp{gwtest.D}, cb)

		select {
		case <-cb.endCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for convs error")
		}
		wg.Wait()

		require.True(t, cmd.closed)
		require.NotEmpty(t, cb.errors)
		require.NotNil(t, cb.success)
		require.False(t, *cb.success)
	})

	t.Run("real non-zero exit reports error and AfterDataEnd(false)", func(t *testing.T) {
		cmd := &pcap.Command{Cmd: exec.Command("sh", "-c", "echo 'conv failed' >&2; exit 2")}
		cb := newConvsTestCB()
		l := NewLoader(fakeConvsCmds{cmd: cmd}, context.Background())
		l.StartLoad("bad.pcap", []string{"tcp"}, "", false, false, syncConvsApp{gwtest.D}, cb)

		select {
		case <-cb.endCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for convs exit error")
		}
		wg.Wait()

		require.NotEmpty(t, cb.errors)
		require.Contains(t, cb.errors[0].Error(), "conv failed")
		require.NotNil(t, cb.success)
		require.False(t, *cb.success)
	})
}

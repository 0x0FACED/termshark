// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package capinfo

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

type syncCapinfoApp struct {
	gowid.IApp
}

func (a syncCapinfoApp) Run(ev gowid.IAfterRenderEvent) error {
	ev.RunThenRenderEvent(a)
	return nil
}

type fakeCapinfoCmd struct {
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

func (c *fakeCapinfoCmd) String() string          { return c.name }
func (c *fakeCapinfoCmd) Pid() int                { return c.pid }
func (c *fakeCapinfoCmd) Kill() error             { return nil }
func (c *fakeCapinfoCmd) StderrSummary() []string { return nil }
func (c *fakeCapinfoCmd) Start() error            { return c.startErr }
func (c *fakeCapinfoCmd) Wait() error {
	c.mu.Lock()
	c.waited = true
	c.events = append(c.events, "wait")
	c.mu.Unlock()
	return c.waitErr
}
func (c *fakeCapinfoCmd) StdoutReader() (io.ReadCloser, error) {
	return &capinfoTrackRC{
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

type capinfoTrackRC struct {
	rc      io.ReadCloser
	onEOF   func()
	onClose func()
	eofOnce sync.Once
}

func (r *capinfoTrackRC) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if err == io.EOF {
		r.eofOnce.Do(r.onEOF)
	}
	return n, err
}

func (r *capinfoTrackRC) Close() error {
	r.onClose()
	return r.rc.Close()
}

type fakeCapinfoCmds struct {
	cmd pcap.IPcapCommand
}

func (f fakeCapinfoCmds) Capinfo(string) pcap.IPcapCommand { return f.cmd }

type capinfoTestCB struct {
	mu      sync.Mutex
	data    string
	success *bool
	errors  []error
	endCh   chan struct{}
}

func newCapinfoTestCB() *capinfoTestCB {
	return &capinfoTestCB{endCh: make(chan struct{})}
}

func (c *capinfoTestCB) OnCapinfoData(d string) {
	c.mu.Lock()
	c.data = d
	c.mu.Unlock()
}

func (c *capinfoTestCB) AfterCapinfoEnd(ok bool) {
	c.mu.Lock()
	c.success = &ok
	c.mu.Unlock()
}

func (c *capinfoTestCB) AfterEnd(code pcap.HandlerCode, _ gowid.IApp) {
	if code&pcap.CapinfoCode != 0 {
		close(c.endCh)
	}
}

func (c *capinfoTestCB) OnError(_ pcap.HandlerCode, _ gowid.IApp, err error) {
	c.mu.Lock()
	c.errors = append(c.errors, err)
	c.mu.Unlock()
}

func TestCapinfoLoaderWaitOrderAndErrors(t *testing.T) {
	var wg sync.WaitGroup
	oldWG, oldSummaryWG := Goroutinewg, summary.Goroutinewg
	Goroutinewg, summary.Goroutinewg = &wg, &wg
	t.Cleanup(func() {
		wg.Wait()
		Goroutinewg, summary.Goroutinewg = oldWG, oldSummaryWG
	})

	t.Run("reads stdout before Wait and marks success", func(t *testing.T) {
		cmd := &fakeCapinfoCmd{name: "capinfos-ok", pid: 10, out: "File name: test.pcap\n"}
		cb := newCapinfoTestCB()
		l := NewLoader(fakeCapinfoCmds{cmd: cmd}, context.Background())
		l.StartLoad("test.pcap", syncCapinfoApp{gwtest.D}, cb)

		select {
		case <-cb.endCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for capinfo")
		}
		wg.Wait()

		require.Equal(t, []string{"read-eof", "wait"}, cmd.events)
		require.True(t, cmd.closed)
		require.True(t, cmd.waited)
		require.Equal(t, "File name: test.pcap\n", cb.data)
		require.NotNil(t, cb.success)
		require.True(t, *cb.success)
		require.Empty(t, cb.errors)
	})

	t.Run("start error reports error and AfterCapinfoEnd(false)", func(t *testing.T) {
		cmd := &fakeCapinfoCmd{name: "capinfos-missing", startErr: errors.New("no capinfos")}
		cb := newCapinfoTestCB()
		l := NewLoader(fakeCapinfoCmds{cmd: cmd}, context.Background())
		l.StartLoad("test.pcap", syncCapinfoApp{gwtest.D}, cb)

		select {
		case <-cb.endCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for capinfo error")
		}
		wg.Wait()

		require.True(t, cmd.closed)
		require.NotEmpty(t, cb.errors)
		require.NotNil(t, cb.success)
		require.False(t, *cb.success)
	})

	t.Run("real non-zero exit reports error and AfterCapinfoEnd(false)", func(t *testing.T) {
		cmd := &pcap.Command{Cmd: exec.Command("sh", "-c", "echo 'capinfos error' >&2; exit 2")}
		cb := newCapinfoTestCB()
		l := NewLoader(fakeCapinfoCmds{cmd: cmd}, context.Background())
		l.StartLoad("bad.pcap", syncCapinfoApp{gwtest.D}, cb)

		select {
		case <-cb.endCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for capinfo exit error")
		}
		wg.Wait()

		require.NotEmpty(t, cb.errors)
		require.Contains(t, cb.errors[0].Error(), "capinfos error")
		require.NotNil(t, cb.success)
		require.False(t, *cb.success)
	})
}

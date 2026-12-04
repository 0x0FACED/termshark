// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package streams

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/gcla/gowid"
	"github.com/gcla/gowid/gwtest"
	"github.com/stretchr/testify/require"
)

type fakeStreamCmd struct {
	name     string
	pid      int
	out      string
	startErr error
	waitErr  error

	mu     sync.Mutex
	closed bool
	waited bool
}

func (c *fakeStreamCmd) String() string          { return c.name }
func (c *fakeStreamCmd) Pid() int                { return c.pid }
func (c *fakeStreamCmd) Kill() error             { return nil }
func (c *fakeStreamCmd) StderrSummary() []string { return nil }
func (c *fakeStreamCmd) Start() error            { return c.startErr }
func (c *fakeStreamCmd) Wait() error {
	c.mu.Lock()
	c.waited = true
	c.mu.Unlock()
	return c.waitErr
}
func (c *fakeStreamCmd) StdoutReader() (io.ReadCloser, error) {
	return &closeTrackRC{rc: io.NopCloser(strings.NewReader(c.out)), onClose: func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
	}}, nil
}

type closeTrackRC struct {
	rc      io.ReadCloser
	onClose func()
}

func (r *closeTrackRC) Read(p []byte) (int, error) { return r.rc.Read(p) }
func (r *closeTrackRC) Close() error {
	if r.onClose != nil {
		r.onClose()
	}
	return r.rc.Close()
}

type fakeStreamCmds struct {
	stream  pcap.IPcapCommand
	indexer pcap.IPcapCommand
}

func (f fakeStreamCmds) Stream(string, string, int) pcap.IPcapCommand  { return f.stream }
func (f fakeStreamCmds) Indexer(string, string, int) pcap.IPcapCommand { return f.indexer }

type streamFaultCB struct {
	mu      sync.Mutex
	errors  []error
	endCh   chan struct{}
	idxCh   chan bool
	chunks  int
	packets []int
}

func newStreamFaultCB() *streamFaultCB {
	return &streamFaultCB{
		endCh: make(chan struct{}),
		idxCh: make(chan bool, 1),
	}
}

func (s *streamFaultCB) OnStreamChunk(IChunk) {
	s.mu.Lock()
	s.chunks++
	s.mu.Unlock()
}
func (s *streamFaultCB) TrackPayloadPacket(pkt int) {
	s.mu.Lock()
	s.packets = append(s.packets, pkt)
	s.mu.Unlock()
}
func (s *streamFaultCB) AfterIndexEnd(success bool) { s.idxCh <- success }
func (s *streamFaultCB) AfterEnd(code pcap.HandlerCode, _ gowid.IApp) {
	if code&pcap.StreamCode != 0 {
		close(s.endCh)
	}
}
func (s *streamFaultCB) OnError(code pcap.HandlerCode, _ gowid.IApp, err error) {
	s.mu.Lock()
	s.errors = append(s.errors, err)
	s.mu.Unlock()
}

type syncStreamApp struct {
	gowid.IApp
}

func (a syncStreamApp) Run(ev gowid.IAfterRenderEvent) error {
	ev.RunThenRenderEvent(a)
	return nil
}

func TestDecodeStreamXmlMalformedTerminates(t *testing.T) {
	done := make(chan bool, 1)
	go func() {
		var pt payloadTracker
		ok := decodeStreamXml(strings.NewReader("<pdml><packet><proto name='tcp'><field"), "tcp", context.Background(), &pt)
		done <- ok
	}()

	select {
	case ok := <-done:
		require.False(t, ok)
	case <-time.After(2 * time.Second):
		t.Fatal("decodeStreamXml hung in infinite loop on malformed XML")
	}
}

func TestStreamLoaderFaultHandling(t *testing.T) {
	var wg sync.WaitGroup
	oldWG := Goroutinewg
	Goroutinewg = &wg
	t.Cleanup(func() {
		wg.Wait()
		Goroutinewg = oldWG
	})

	streamCmd := &fakeStreamCmd{name: "stream", pid: 11, startErr: errors.New("stream start failed")}
	indexerCmd := &fakeStreamCmd{name: "indexer", pid: 12, out: "<pdml><packet><broken"}
	cb := newStreamFaultCB()

	loader := NewLoader(fakeStreamCmds{stream: streamCmd, indexer: indexerCmd}, context.Background())
	loader.StartLoad("test.pcap", "tcp", 0, syncStreamApp{gwtest.D}, cb)

	select {
	case ok := <-cb.idxCh:
		require.False(t, ok, "malformed indexer XML must report AfterIndexEnd(false)")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stream indexer")
	}

	select {
	case <-cb.endCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stream reassembly end")
	}

	wg.Wait()
	cb.mu.Lock()
	require.NotEmpty(t, cb.errors)
	cb.mu.Unlock()
	require.True(t, streamCmd.closed)
	require.True(t, indexerCmd.closed)
	require.True(t, indexerCmd.waited)
}

// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package filter

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type recordValidateCB struct {
	mu      sync.Mutex
	filters []string
	ch      chan string
}

func newRecordValidateCB() *recordValidateCB {
	return &recordValidateCB{ch: make(chan string, 4)}
}

func (r *recordValidateCB) Call(filter string) {
	r.mu.Lock()
	r.filters = append(r.filters, filter)
	r.mu.Unlock()
	r.ch <- filter
}

func (r *recordValidateCB) Calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.filters))
	copy(out, r.filters)
	return out
}

func writeFakeTShark(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "tshark")
	err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0755)
	require.NoError(t, err)
	t.Setenv("PATH", dir)
}

func TestDisplayFilterValidatorExitCodes(t *testing.T) {
	tests := []struct {
		name        string
		script      string
		filter      string
		wantValid   int
		wantInvalid int
		wantKilled  int
		wantEmpty   int
	}{
		{
			name:      "empty filter",
			script:    "exit 99",
			filter:    "",
			wantEmpty: 1,
		},
		{
			name:      "valid filter exit 0",
			script:    "exit 0",
			filter:    "tcp",
			wantValid: 1,
		},
		{
			name:        "tshark 2/3 invalid filter exit 2",
			script:      "exit 2",
			filter:      "tcp ==",
			wantInvalid: 1,
		},
		{
			name:        "tshark 4 invalid filter exit 4",
			script:      "exit 4",
			filter:      "this_field_does_not_exist",
			wantInvalid: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writeFakeTShark(t, tt.script)

			validCB := newRecordValidateCB()
			invalidCB := newRecordValidateCB()
			killedCB := newRecordValidateCB()
			emptyCB := newRecordValidateCB()

			v := DisplayFilterValidator{
				Valid:    validCB,
				Invalid:  invalidCB,
				KilledCB: killedCB,
				EmptyCB:  emptyCB,
			}
			v.Validate(tt.filter)

			require.Len(t, validCB.Calls(), tt.wantValid, "valid calls")
			require.Len(t, invalidCB.Calls(), tt.wantInvalid, "invalid calls")
			require.Len(t, killedCB.Calls(), tt.wantKilled, "killed calls")
			require.Len(t, emptyCB.Calls(), tt.wantEmpty, "empty calls")
		})
	}
}

func TestDisplayFilterValidatorKill(t *testing.T) {
	dir := t.TempDir()
	startedFile := filepath.Join(dir, "started")
	p := filepath.Join(dir, "tshark")
	script := fmt.Sprintf("#!/bin/sh\ntouch %q\nsleep 10\n", startedFile)
	require.NoError(t, os.WriteFile(p, []byte(script), 0755))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	validCB := newRecordValidateCB()
	invalidCB := newRecordValidateCB()
	killedCB := newRecordValidateCB()
	v := DisplayFilterValidator{
		Valid:    validCB,
		Invalid:  invalidCB,
		KilledCB: killedCB,
	}

	done := make(chan struct{})
	go func() {
		v.Validate("tcp")
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(startedFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for fake tshark process to start")
		}
		time.Sleep(10 * time.Millisecond)
	}

	ok, err := v.Kill()
	require.NoError(t, err)
	require.True(t, ok)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Validate did not return after Kill")
	}

	require.Empty(t, validCB.Calls())
	require.Empty(t, invalidCB.Calls())
	require.Len(t, killedCB.Calls(), 1)
}

func TestDisplayFilterValidatorRealTShark(t *testing.T) {
	if _, err := exec.LookPath("tshark"); err != nil {
		t.Skip("tshark not found on PATH")
	}
	emptyPcap := filepath.Join(t.TempDir(), "empty.pcap")
	// Minimal 24-byte libpcap global header (little-endian, Ethernet linktype 1).
	ghdr := []byte{
		0xd4, 0xc3, 0xb2, 0xa1,
		0x02, 0x00, 0x04, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0xff, 0xff, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
	}
	require.NoError(t, os.WriteFile(emptyPcap, ghdr, 0644))

	validCB := newRecordValidateCB()
	invalidCB := newRecordValidateCB()
	killedCB := newRecordValidateCB()
	v := DisplayFilterValidator{
		Valid:     validCB,
		Invalid:   invalidCB,
		KilledCB:  killedCB,
		EmptyPcap: emptyPcap,
	}

	v.Validate("tcp")
	require.Equal(t, []string{"tcp"}, validCB.Calls())
	require.Empty(t, invalidCB.Calls())
	require.Empty(t, killedCB.Calls())

	v.Validate("this_field_does_not_exist")
	require.Equal(t, []string{"this_field_does_not_exist"}, invalidCB.Calls())
	require.Empty(t, killedCB.Calls())

	v.Validate("tcp ==")
	require.Equal(t, []string{"this_field_does_not_exist", "tcp =="}, invalidCB.Calls())
	require.Empty(t, killedCB.Calls())
}

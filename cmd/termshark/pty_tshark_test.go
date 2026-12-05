//go:build tshark && !windows
// +build tshark,!windows

// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/creack/pty"
	"github.com/stretchr/testify/require"
)

func buildTestBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "termshark-test")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "go build failed: %s", string(out))
	return bin
}

func isolatedTermsharkEnv(t *testing.T) []string {
	t.Helper()
	root := t.TempDir()
	env := make([]string, 0, len(os.Environ())+5)
	skip := map[string]bool{
		"HOME": true, "XDG_CONFIG_HOME": true, "XDG_CACHE_HOME": true,
		"XDG_DATA_HOME": true, "TERM": true, "GOWID_TTY": true,
	}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !skip[k] {
			env = append(env, kv)
		}
	}
	env = append(env,
		"HOME="+root,
		"XDG_CONFIG_HOME="+filepath.Join(root, "config"),
		"XDG_CACHE_HOME="+filepath.Join(root, "cache"),
		"XDG_DATA_HOME="+filepath.Join(root, "data"),
		"TERM=xterm-256color",
	)
	return env
}

type ptyCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (p *ptyCapture) Write(data []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.buf.Write(data)
}

func (p *ptyCapture) PlainString() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return ansi.Strip(p.buf.String())
}

func waitForPTYContains(t *testing.T, cap *ptyCapture, timeout time.Duration, substrs ...string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		plain := cap.PlainString()
		all := true
		for _, sub := range substrs {
			if !strings.Contains(plain, sub) {
				all = false
				break
			}
		}
		if all {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %v in PTY output; got:\n%s", timeout, substrs, cap.PlainString())
}

func TestPTYTermsharkDefaultBubbleTeaLoadResizeAndQuit(t *testing.T) {
	bin := buildTestBinary(t)
	absPcap, err := filepath.Abs(filepath.Join("..", "..", "pkg", "pcap", "testdata", "1.pcap"))
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, "-r", absPcap)
	cmd.Env = isolatedTermsharkEnv(t)

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 34, Cols: 110})
	require.NoError(t, err)
	defer ptmx.Close()

	cap := &ptyCapture{}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_, _ = io.Copy(cap, ptmx)
	}()

	waitForPTYContains(t, cap, 12*time.Second, "[1] Packet List", "[2] Packet Structure", "[3] Packet Bytes", "Frame 1:")

	// Resize PTY (SIGWINCH), navigate down, open :help cmdline, dismiss, then quit.
	require.NoError(t, pty.Setsize(ptmx, &pty.Winsize{Rows: 24, Cols: 90}))
	time.Sleep(80 * time.Millisecond)

	_, err = ptmx.Write([]byte("j"))
	require.NoError(t, err)
	_, err = ptmx.Write([]byte(":help cmdline\r"))
	require.NoError(t, err)
	waitForPTYContains(t, cap, 5*time.Second, "Command-Line Mode")

	_, err = ptmx.Write([]byte("\x1b"))
	require.NoError(t, err)
	time.Sleep(80 * time.Millisecond)

	// Open filter bar, type "tcp", and verify floating Suggestions dropdown appears with tcp.port.
	_, err = ptmx.Write([]byte("/tcp"))
	require.NoError(t, err)
	waitForPTYContains(t, cap, 5*time.Second, "Suggestions (", "tcp.port")
	_, err = ptmx.Write([]byte("\x1b"))
	require.NoError(t, err)
	time.Sleep(80 * time.Millisecond)

	_, err = ptmx.Write([]byte("q"))
	require.NoError(t, err)
	waitForPTYContains(t, cap, 5*time.Second, "Do you want to quit?")
	_, err = ptmx.Write([]byte("\r"))
	require.NoError(t, err)

	require.NoError(t, cmd.Wait())
	_ = ptmx.Close()
	<-readDone
	require.NotContains(t, cap.PlainString(), "ERR (Esc to clear):")
}

func TestPTYTermsharkRollbackGowidAndNonTTYPassThru(t *testing.T) {
	bin := buildTestBinary(t)
	absPcap, err := filepath.Abs(filepath.Join("..", "..", "pkg", "pcap", "testdata", "1.pcap"))
	require.NoError(t, err)
	env := isolatedTermsharkEnv(t)

	// 1) Non-TTY stdout triggers --pass-thru=auto fallback to tshark without alt-screen.
	passCmd := exec.Command(bin, "-r", absPcap)
	passCmd.Env = env
	passOut, err := passCmd.Output()
	require.NoError(t, err)
	require.NotEmpty(t, passOut)
	require.NotContains(t, string(passOut), "\x1b[?1049h")

	// 2) Explicit --ui=gowid rollback flag runs and exits cleanly in a PTY via ZZ.
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	gowidCmd := exec.CommandContext(ctx, bin, "--ui=gowid", "-r", absPcap)
	gowidCmd.Env = env

	ptmx, err := pty.StartWithSize(gowidCmd, &pty.Winsize{Rows: 30, Cols: 100})
	require.NoError(t, err)
	defer ptmx.Close()

	cap := &ptyCapture{}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_, _ = io.Copy(cap, ptmx)
	}()

	waitForPTYContains(t, cap, 12*time.Second, "Frame 1:")
	_, err = ptmx.Write([]byte("ZZ"))
	require.NoError(t, err)

	require.NoError(t, gowidCmd.Wait())
	_ = ptmx.Close()
	<-readDone
}

func TestPTYPipedStdinUsesControllingTTY(t *testing.T) {
	bin := buildTestBinary(t)
	absPcap, err := filepath.Abs(filepath.Join("..", "..", "pkg", "pcap", "testdata", "1.pcap"))
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	// Redirect stdin from /dev/null inside a PTY so stdin is NOT a terminal,
	// forcing btui.Run to open the controlling TTY (/dev/tty) for input/output.
	shellCmd := fmt.Sprintf("%q -r %q < /dev/null", bin, absPcap)
	cmd := exec.CommandContext(ctx, "sh", "-c", shellCmd)
	cmd.Env = isolatedTermsharkEnv(t)

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 32, Cols: 100})
	require.NoError(t, err)
	defer ptmx.Close()

	cap := &ptyCapture{}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_, _ = io.Copy(cap, ptmx)
	}()

	waitForPTYContains(t, cap, 12*time.Second, "[1] Packet List", "Frame 1:")
	_, err = ptmx.Write([]byte("ZZ"))
	require.NoError(t, err)

	require.NoError(t, cmd.Wait())
	_ = ptmx.Close()
	<-readDone

	// If dumpcap / tshark -i /dev/fd/0 is permitted in this environment (e.g. CI),
	// also verify `cat <pcap> | termshark` end-to-end inside a PTY.
	probeOut := filepath.Join(t.TempDir(), "probe.pcap")
	probe := exec.Command("sh", "-c", fmt.Sprintf("cat %q | tshark -i /dev/fd/0 -w %q", absPcap, probeOut))
	if probe.Run() == nil {
		ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel2()
		pipeCmd := exec.CommandContext(ctx2, "sh", "-c", fmt.Sprintf("cat %q | %q", absPcap, bin))
		pipeCmd.Env = isolatedTermsharkEnv(t)

		ptmx2, err := pty.StartWithSize(pipeCmd, &pty.Winsize{Rows: 32, Cols: 100})
		require.NoError(t, err)
		defer ptmx2.Close()

		cap2 := &ptyCapture{}
		done2 := make(chan struct{})
		go func() {
			defer close(done2)
			_, _ = io.Copy(cap2, ptmx2)
		}()
		// Pipe captures enable AutoScroll, so the final rendered frame may be Frame 18 rather than Frame 1.
		waitForPTYContains(t, cap2, 12*time.Second, "[1] Packet List", "Ready (18 packets)", "Frame ")
		_, err = ptmx2.Write([]byte("ZZ"))
		require.NoError(t, err)
		require.NoError(t, pipeCmd.Wait())
		_ = ptmx2.Close()
		<-done2
	}
}

func TestPTYTermsharkInterfacePickerAndCancel(t *testing.T) {
	bin := buildTestBinary(t)
	env := isolatedTermsharkEnv(t)

	out, err := exec.Command("tshark", "-D").Output()
	if err != nil || len(strings.TrimSpace(string(out))) == 0 {
		realTShark, lookErr := exec.LookPath("tshark")
		require.NoError(t, lookErr)
		wrapDir := t.TempDir()
		script := fmt.Sprintf("#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"-D\" ]; then\n    printf '1. wlan0 (Intel Wi-Fi 6)\\n2. eth0 (Realtek Ethernet)\\n'\n    exit 0\n  fi\ndone\nexec %q \"$@\"\n", realTShark)
		require.NoError(t, os.WriteFile(filepath.Join(wrapDir, "tshark"), []byte(script), 0755))
		env = append(env, "PATH="+wrapDir+":"+os.Getenv("PATH"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = env

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 30, Cols: 100})
	require.NoError(t, err)
	defer ptmx.Close()

	cap := &ptyCapture{}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_, _ = io.Copy(cap, ptmx)
	}()

	waitForPTYContains(t, cap, 10*time.Second, "Live Capture Interface Picker", "Capture Interfaces (")
	_, err = ptmx.Write([]byte("q"))
	require.NoError(t, err)

	require.NoError(t, cmd.Wait())
	_ = ptmx.Close()
	<-readDone
}

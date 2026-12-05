// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/psanford/wormhole-william/wormhole"
)

//======================================================================

type wormholeState int

const (
	wormholeNotStarted wormholeState = iota
	wormholeSending
	wormholeComplete
	wormholeFailed
)

type wormholeCodeMsg struct {
	gen  uint64
	code string
}

type wormholeProgressMsg struct {
	gen   uint64
	sent  int64
	total int64
}

type wormholeDoneMsg struct {
	gen uint64
	err error
}

// WormholeModal manages sending the active pcap file via magic-wormhole.
type WormholeModal struct {
	Filename   string
	State      wormholeState
	Code       string
	SentBytes  int64
	TotalBytes int64
	ErrorText  string
	Gen        uint64
	cancel     context.CancelFunc
}

func NewWormholeModal(filename string) WormholeModal {
	return WormholeModal{Filename: filename}
}

func (w *WormholeModal) Stop() {
	if w.cancel != nil {
		w.cancel()
		w.cancel = nil
	}
}

func (w *WormholeModal) Start(parentCtx context.Context, runner *Runner) error {
	w.Stop()
	if w.Filename == "" {
		return fmt.Errorf("no pcap file loaded to send")
	}
	f, err := os.Open(w.Filename)
	if err != nil {
		return fmt.Errorf("could not open pcap file %s: %w", w.Filename, err)
	}

	numWords := profiles.ConfInt("main.wormhole-length", 2)
	if numWords < 1 {
		numWords = 1
	} else if numWords > 8 {
		numWords = 8
	}

	client := wormhole.Client{
		PassPhraseComponentLength: numWords,
		RendezvousURL:             profiles.ConfString("main.wormhole-rendezvous-url", ""),
		TransitRelayAddress:       profiles.ConfString("main.wormhole-transit-relay", ""),
	}

	ctx, cancel := context.WithCancel(parentCtx)
	w.cancel = cancel
	w.Gen++
	gen := w.Gen
	w.State = wormholeSending
	w.Code = ""
	w.SentBytes = 0
	w.TotalBytes = 0
	w.ErrorText = ""

	go func() {
		defer f.Close()
		code, status, err := client.SendFile(ctx, filepath.Base(w.Filename), f, wormhole.WithProgress(func(sent, total int64) {
			runner.emit(wormholeProgressMsg{gen: gen, sent: sent, total: total})
		}))
		if err != nil {
			runner.emit(wormholeDoneMsg{gen: gen, err: err})
			return
		}
		runner.emit(wormholeCodeMsg{gen: gen, code: code})
		res := <-status
		runner.emit(wormholeDoneMsg{gen: gen, err: res.Error})
	}()

	return nil
}

func (w *WormholeModal) HandleKey(msg tea.KeyPressMsg, ctx context.Context, runner *Runner) (closeModal bool, err error) {
	switch msg.String() {
	case "esc", "q":
		w.Stop()
		return true, nil
	case "enter", "s":
		if w.State != wormholeSending {
			return false, w.Start(ctx, runner)
		}
	case "c":
		if w.State == wormholeSending {
			w.Stop()
			w.State = wormholeFailed
			w.ErrorText = "Transfer cancelled."
		}
	}
	return false, nil
}

func (w *WormholeModal) Render(width, height int, pal ThemePalette) string {
	var lines []string
	lines = append(lines, fmt.Sprintf("File: %s", truncatePlain(w.Filename, width-6)))
	lines = append(lines, "")

	switch w.State {
	case wormholeNotStarted:
		lines = append(lines, "Press Enter or 's' to start sending this capture via Magic Wormhole.")
	case wormholeSending:
		if w.Code == "" {
			lines = append(lines, "Connecting to wormhole relay...")
		} else {
			lines = append(lines, fmt.Sprintf("Receive with: wormhole receive %s", w.Code))
		}
		if w.TotalBytes > 0 {
			pct := (w.SentBytes * 100) / w.TotalBytes
			lines = append(lines, fmt.Sprintf("Progress: %d / %d bytes (%d%%)", w.SentBytes, w.TotalBytes, pct))
		}
		lines = append(lines, "", "Press 'c' to cancel or Esc to abort and close.")
	case wormholeComplete:
		lines = append(lines, fmt.Sprintf("Transfer complete! (%s)", w.Code))
		lines = append(lines, "", "Press Enter to send again, or Esc/q to close.")
	case wormholeFailed:
		lines = append(lines, pal.ErrorFooter.Render(truncatePlain("Error: "+w.ErrorText, width)))
		lines = append(lines, "", "Press Enter to retry, or Esc/q to close.")
	}

	for len(lines) < height {
		lines = append(lines, "")
	}
	return strings.Join(lines[:height], "\n")
}

var _ = io.EOF

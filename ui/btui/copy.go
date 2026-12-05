// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/0x0FACED/termshark/v2/pkg/format"
	"github.com/0x0FACED/termshark/v2/pkg/system"
)

//======================================================================

// CopyChoice represents one selectable clipboard payload format.
type CopyChoice struct {
	Name  string
	Value string
}

// CopyModeState tracks interactive copy-mode selection scope before copying.
type CopyModeState struct {
	Active bool
	Pane   ActivePane
	Level  int
	Max    int
	Anchor int
}

type copyFinishedMsg struct {
	desc string
	err  error
}

// CopyExecFunc executes a clipboard copy command with timeout and payload.
type CopyExecFunc func(ctx context.Context, copyCmd []string, payload string, timeout time.Duration) error

func defaultCopyExec(ctx context.Context, copyCmd []string, payload string, timeout time.Duration) error {
	if len(copyCmd) == 0 {
		return errors.New("config file has an invalid copy-command entry")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, copyCmd[0], copyCmd[1:]...)
	cmd.Stdin = strings.NewReader(payload)
	// Clipboard helpers such as wl-copy and xclip fork a background daemon that
	// inherits stderr; bound post-exit pipe draining so cmd.Run doesn't time out.
	cmd.WaitDelay = 150 * time.Millisecond
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		err = nil
	}
	if errors.Is(cctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("copy command %v timed out after %s", copyCmd, timeout)
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("copy command failed: %v (%s)", err, msg)
		}
		return fmt.Errorf("copy command failed: %v", err)
	}
	return nil
}

func (m *Model) enterCopyMode() {
	pane := m.ActivePane
	if pane != PaneList && pane != PaneTree && pane != PaneHex {
		pane = PaneList
	}

	maxLvl := 0
	switch pane {
	case PaneList:
		if len(m.Table.Rows) == 0 {
			m.ErrorText = "No packets to copy."
			return
		}
		maxLvl = 1
	case PaneTree:
		if m.Tree.Root == nil || len(m.Tree.Rows) == 0 {
			m.ErrorText = "No packet tree loaded to copy."
			return
		}
		maxLvl = m.Tree.SelectedCopyDepth()
	case PaneHex:
		if len(m.Hex.Data) == 0 {
			m.ErrorText = "No packet bytes loaded to copy."
			return
		}
		maxLvl = len(m.Hex.Layers)
	}

	m.CopyMode = CopyModeState{
		Active: true,
		Pane:   pane,
		Level:  0,
		Max:    maxLvl,
		Anchor: m.Table.Selected,
	}
	m.ActivePane = pane
	if pane == PaneList {
		m.StatusText = "COPY MODE: 1 packet | j/k: range | a/Left: all | Ctrl+C/Enter: copy | q/Esc: exit"
	} else {
		m.StatusText = "COPY MODE: Left/Right adjust scope | Ctrl+C/Enter copy | q/Esc exit"
	}
}

func (m *Model) listCopyRange() (lo, hi int, all bool) {
	n := len(m.Table.Rows)
	if n == 0 {
		return -1, -1, false
	}
	if m.CopyMode.Level > 0 {
		return 0, n - 1, true
	}
	a := clampInt(m.CopyMode.Anchor, 0, n-1)
	b := clampInt(m.Table.Selected, 0, n-1)
	if a > b {
		return b, a, false
	}
	return a, b, false
}

func (m *Model) buildCopyChoices() []CopyChoice {
	switch m.CopyMode.Pane {
	case PaneList:
		lo, hi, all := m.listCopyRange()
		if lo < 0 || hi < lo {
			return nil
		}
		if all {
			var lines []string
			if len(m.Table.Headers) > 0 {
				lines = append(lines, strings.Join(m.Table.displayHeaders(), "\t"))
			}
			for vis := lo; vis <= hi; vis++ {
				orig := m.Table.OriginalRow(vis)
				if orig >= 0 && orig < len(m.Table.Rows) {
					lines = append(lines, strings.Join(m.Table.Rows[orig], "\t"))
				}
			}
			return []CopyChoice{{
				Name:  fmt.Sprintf("All packet rows (%d)", len(m.Table.Rows)),
				Value: strings.Join(lines, "\n"),
			}}
		}
		if lo == hi {
			orig := m.Table.OriginalRow(lo)
			if orig < 0 || orig >= len(m.Table.Rows) {
				return nil
			}
			return []CopyChoice{{
				Name:  fmt.Sprintf("Selected packet row (#%d)", m.Table.SelectedFrame()),
				Value: strings.Join(m.Table.Rows[orig], "\t"),
			}}
		}
		lines := make([]string, 0, hi-lo+1)
		firstFrame, lastFrame := 0, 0
		for vis := lo; vis <= hi; vis++ {
			orig := m.Table.OriginalRow(vis)
			if orig >= 0 && orig < len(m.Table.Rows) {
				lines = append(lines, strings.Join(m.Table.Rows[orig], "\t"))
			}
			if orig >= 0 && orig < len(m.Table.FrameNums) {
				fn := m.Table.FrameNums[orig]
				if firstFrame == 0 {
					firstFrame = fn
				}
				lastFrame = fn
			}
		}
		return []CopyChoice{{
			Name:  fmt.Sprintf("%d packet rows (#%d-#%d)", len(lines), firstFrame, lastFrame),
			Value: strings.Join(lines, "\n"),
		}}

	case PaneTree:
		node := m.Tree.CopyTargetAtLevel(m.CopyMode.Level)
		if node == nil {
			return nil
		}
		atts := make([]string, 0, len(node.Attrs)+1)
		atts = append(atts, string(node.NodeName))
		for k, v := range node.Attrs {
			atts = append(atts, fmt.Sprintf("%s=%q", k, v))
		}
		messy := fmt.Sprintf("<%s>%s</%s>", strings.Join(atts, " "), node.Content, string(node.NodeName))
		tidy := messy
		var buf bytes.Buffer
		if termshark.IndentPdml(strings.NewReader(messy), &buf) == nil {
			tidy = buf.String()
		}
		return []CopyChoice{
			{Name: "Selected subtree", Value: node.String()},
			{Name: "Selected subtree PDML", Value: tidy},
		}

	case PaneHex:
		s, e := m.Hex.CopyRange(m.CopyMode.Level)
		if e <= s {
			return nil
		}
		slice := m.Hex.Data[s:e]
		return []CopyChoice{
			{Name: fmt.Sprintf("Copy bytes %d-%d as hex + ascii", s, e), Value: hex.Dump(slice)},
			{Name: fmt.Sprintf("Copy bytes %d-%d as escaped string", s, e), Value: format.MakeEscapedString(slice)},
			{Name: fmt.Sprintf("Copy bytes %d-%d as printable string", s, e), Value: format.MakePrintableString(slice)},
			{Name: fmt.Sprintf("Copy bytes %d-%d as hex stream", s, e), Value: format.MakeHexStream(slice)},
		}
	}
	return nil
}

func (m *Model) executeCopyChoiceCmd(choice CopyChoice) tea.Cmd {
	copyCmd := system.ResolveCopyCommand(profiles.ConfStringSlice("main.copy-command", nil))
	if len(copyCmd) == 1 && strings.EqualFold(copyCmd[0], "osc52") {
		return tea.Batch(
			tea.SetClipboard(choice.Value),
			func() tea.Msg {
				return copyFinishedMsg{desc: choice.Name + " (OSC52)"}
			},
		)
	}
	timeoutSec := profiles.ConfInt("main.copy-command-timeout", 5)
	timeout := time.Duration(timeoutSec) * time.Second
	execFn := m.opts.CopyExec
	if execFn == nil {
		execFn = defaultCopyExec
	}
	ctx := m.ctx
	return func() tea.Msg {
		err := execFn(ctx, copyCmd, choice.Value, timeout)
		return copyFinishedMsg{
			desc: choice.Name,
			err:  err,
		}
	}
}

func previewClip(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > 4 {
		lines = append(lines[:4], "...")
	}
	return strings.Join(lines, " / ")
}

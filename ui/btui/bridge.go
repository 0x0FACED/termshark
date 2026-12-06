// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

// Package btui implements the experimental Bubble Tea v2 terminal UI frontend
// on top of termshark's UI-free packet and analysis packages.
package btui

import (
	"context"
	"errors"

	tea "charm.land/bubbletea/v2"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
)

//======================================================================

type runFuncMsg struct {
	fn func()
}

type opFuncMsg struct {
	fn func()
}

type loaderEventKind int

const (
	eventClear loaderEventKind = iota
	eventNewSource
	eventBegin
	eventPsmlHeader
	eventEnd
	eventError
)

type loaderEventMsg struct {
	kind loaderEventKind
	code pcap.HandlerCode
	err  error
}

// Runner implements pcap.MainRunner by scheduling callbacks onto the Bubble Tea
// Update loop through a context-guarded event channel.
type Runner struct {
	ctx    context.Context
	events chan tea.Msg
}

var _ pcap.MainRunner = (*Runner)(nil)

func newRunner(ctx context.Context) *Runner {
	return &Runner{
		ctx:    ctx,
		events: make(chan tea.Msg, 1024),
	}
}

// Run schedules fn on the Bubble Tea Update loop, returning immediately if ctx is cancelled.
func (r *Runner) Run(fn func()) {
	if r == nil || fn == nil {
		return
	}
	select {
	case <-r.ctx.Done():
		return
	case r.events <- runFuncMsg{fn: fn}:
	}
}

func (r *Runner) emit(msg tea.Msg) {
	if r == nil || msg == nil {
		return
	}
	select {
	case <-r.ctx.Done():
		return
	case r.events <- msg:
	}
}

func waitEventCmd(ctx context.Context, events <-chan tea.Msg) tea.Cmd {
	return func() tea.Msg {
		select {
		case <-ctx.Done():
			return nil
		case msg := <-events:
			return msg
		}
	}
}

func waitOpsCmd(ctx context.Context, opsCh <-chan func()) tea.Cmd {
	return func() tea.Msg {
		select {
		case <-ctx.Done():
			return nil
		case fn := <-opsCh:
			return opFuncMsg{fn: fn}
		}
	}
}

//======================================================================

type loaderHandlers struct {
	emit func(tea.Msg)
}

var _ pcap.ClearHandler = (*loaderHandlers)(nil)
var _ pcap.NewSourceHandler = (*loaderHandlers)(nil)
var _ pcap.BeginHandler = (*loaderHandlers)(nil)
var _ pcap.EndHandler = (*loaderHandlers)(nil)
var _ pcap.PsmlHeaderHandler = (*loaderHandlers)(nil)
var _ pcap.ErrorHandler = (*loaderHandlers)(nil)

func (h *loaderHandlers) OnClear(code pcap.HandlerCode) {
	h.emit(loaderEventMsg{kind: eventClear, code: code})
}

func (h *loaderHandlers) OnNewSource(code pcap.HandlerCode) {
	h.emit(loaderEventMsg{kind: eventNewSource, code: code})
}

func (h *loaderHandlers) BeforeBegin(code pcap.HandlerCode) {
	h.emit(loaderEventMsg{kind: eventBegin, code: code})
}

func (h *loaderHandlers) OnPsmlHeader(code pcap.HandlerCode) {
	h.emit(loaderEventMsg{kind: eventPsmlHeader, code: code})
}

func (h *loaderHandlers) AfterEnd(code pcap.HandlerCode) {
	h.emit(loaderEventMsg{kind: eventEnd, code: code})
}

func (h *loaderHandlers) OnError(code pcap.HandlerCode, err error) {
	h.emit(loaderEventMsg{kind: eventError, code: code, err: err})
}

func formatLoaderError(err error) string {
	if err == nil {
		return ""
	}
	var cmdErr pcap.CommandError
	if errors.As(err, &cmdErr) {
		return cmdErr.FormatDetail()
	}
	return err.Error()
}

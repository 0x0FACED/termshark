// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package ui

import (
	"errors"
	"testing"

	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/gcla/gowid"
	"github.com/gcla/gowid/gwtest"
	"github.com/stretchr/testify/require"
)

type spyGowidHandler struct {
	events []string
	last   pcap.HandlerCode
	err    error
	app    gowid.IApp
}

func (s *spyGowidHandler) OnClear(code pcap.HandlerCode, app gowid.IApp) {
	s.events = append(s.events, "clear")
	s.last = code
	s.app = app
}
func (s *spyGowidHandler) OnNewSource(code pcap.HandlerCode, app gowid.IApp) {
	s.events = append(s.events, "new-source")
	s.last = code
	s.app = app
}
func (s *spyGowidHandler) BeforeBegin(code pcap.HandlerCode, app gowid.IApp) {
	s.events = append(s.events, "begin")
	s.last = code
	s.app = app
}
func (s *spyGowidHandler) OnPsmlHeader(code pcap.HandlerCode, app gowid.IApp) {
	s.events = append(s.events, "header")
	s.last = code
	s.app = app
}
func (s *spyGowidHandler) AfterEnd(code pcap.HandlerCode, app gowid.IApp) {
	s.events = append(s.events, "end")
	s.last = code
	s.app = app
}
func (s *spyGowidHandler) OnError(code pcap.HandlerCode, app gowid.IApp, err error) {
	s.events = append(s.events, "error")
	s.last = code
	s.app = app
	s.err = err
}

func TestWrapGowidHandlersBridgesAllEvents(t *testing.T) {
	spy := &spyGowidHandler{}
	wrapped := WrapGowidHandlers(gwtest.D, pcap.HandlerList{spy})

	pcap.HandleBegin(pcap.PsmlCode, wrapped)
	pcap.HandleError(pcap.PsmlCode, errors.New("boom"), wrapped)
	pcap.HandleEnd(pcap.PsmlCode, wrapped)

	require.Equal(t, []string{"begin", "error", "end"}, spy.events)
	require.Equal(t, gwtest.D, spy.app)
	require.EqualError(t, spy.err, "boom")
}

func TestGowidPacketColorConversion(t *testing.T) {
	require.Nil(t, gowidPacketColor(""))
	require.Nil(t, gowidPacketColor("invalid"))
	c := gowidPacketColor("#112233")
	require.NotNil(t, c)
}

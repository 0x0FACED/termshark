// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package ui

import (
	"sync"

	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/gcla/gowid"
)

// GowidRunner adapts gowid.IApp to the UI-neutral pcap.IMainRunner contract.
type GowidRunner struct {
	App gowid.IApp
}

var _ pcap.IMainRunner = GowidRunner{}

func (r GowidRunner) Run(fn func()) {
	r.App.Run(gowid.RunFunction(func(gowid.IApp) {
		fn()
	}))
}

// Gowid-specific loader callback interfaces implemented by ui handlers.
type IGowidClear interface {
	OnClear(code pcap.HandlerCode, app gowid.IApp)
}

type IGowidNewSource interface {
	OnNewSource(code pcap.HandlerCode, app gowid.IApp)
}

type IGowidOnError interface {
	OnError(code pcap.HandlerCode, app gowid.IApp, err error)
}

type IGowidBeforeBegin interface {
	BeforeBegin(code pcap.HandlerCode, app gowid.IApp)
}

type IGowidAfterEnd interface {
	AfterEnd(code pcap.HandlerCode, app gowid.IApp)
}

type IGowidPsmlHeader interface {
	OnPsmlHeader(code pcap.HandlerCode, app gowid.IApp)
}

// GowidHandlerAdapter bridges a Gowid callback object (expecting gowid.IApp)
// to the UI-free pcap loader callback interfaces.
type GowidHandlerAdapter struct {
	App     gowid.IApp
	Handler interface{}
}

var _ pcap.IClear = GowidHandlerAdapter{}
var _ pcap.INewSource = GowidHandlerAdapter{}
var _ pcap.IOnError = GowidHandlerAdapter{}
var _ pcap.IBeforeBegin = GowidHandlerAdapter{}
var _ pcap.IAfterEnd = GowidHandlerAdapter{}
var _ pcap.IPsmlHeader = GowidHandlerAdapter{}

func (a GowidHandlerAdapter) OnClear(code pcap.HandlerCode) {
	if h, ok := a.Handler.(IGowidClear); ok {
		h.OnClear(code, a.App)
	}
}

func (a GowidHandlerAdapter) OnNewSource(code pcap.HandlerCode) {
	if h, ok := a.Handler.(IGowidNewSource); ok {
		h.OnNewSource(code, a.App)
	}
}

func (a GowidHandlerAdapter) OnError(code pcap.HandlerCode, err error) {
	if h, ok := a.Handler.(IGowidOnError); ok {
		h.OnError(code, a.App, err)
	}
}

func (a GowidHandlerAdapter) BeforeBegin(code pcap.HandlerCode) {
	if h, ok := a.Handler.(IGowidBeforeBegin); ok {
		h.BeforeBegin(code, a.App)
	}
}

func (a GowidHandlerAdapter) AfterEnd(code pcap.HandlerCode) {
	if h, ok := a.Handler.(IGowidAfterEnd); ok {
		h.AfterEnd(code, a.App)
	}
}

func (a GowidHandlerAdapter) OnPsmlHeader(code pcap.HandlerCode) {
	if h, ok := a.Handler.(IGowidPsmlHeader); ok {
		h.OnPsmlHeader(code, a.App)
	}
}

// WrapGowidHandlers wraps one or more Gowid handlers (or nested pcap.IUnpack
// lists) into a UI-free pcap.HandlerList bound to app.
func WrapGowidHandlers(app gowid.IApp, handlers ...interface{}) pcap.HandlerList {
	out := make(pcap.HandlerList, 0, len(handlers))
	var appendWrapped func(h interface{})
	appendWrapped = func(h interface{}) {
		if h == nil {
			return
		}
		if u, ok := h.(pcap.IUnpack); ok {
			for _, sub := range u.Unpack() {
				appendWrapped(sub)
			}
			return
		}
		out = append(out, GowidHandlerAdapter{App: app, Handler: h})
	}
	for _, h := range handlers {
		appendWrapped(h)
	}
	return out
}

var (
	psmlColorCacheMu sync.RWMutex
	psmlColorCache   = make(map[string]gowid.IColor)
)

func gowidPacketColor(hex string) gowid.IColor {
	if hex == "" {
		return nil
	}
	psmlColorCacheMu.RLock()
	col, ok := psmlColorCache[hex]
	psmlColorCacheMu.RUnlock()
	if ok {
		return col
	}

	var res gowid.IColor
	if parsed, err := gowid.MakeRGBColorSafe(hex); err == nil {
		res = parsed
	}
	psmlColorCacheMu.Lock()
	psmlColorCache[hex] = res
	psmlColorCacheMu.Unlock()
	return res
}

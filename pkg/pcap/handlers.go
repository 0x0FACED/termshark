// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package pcap

//======================================================================

type HandlerCode int

const (
	NoneCode HandlerCode = 1 << iota
	PdmlCode
	PsmlCode
	TailCode
	IfaceCode
	ConvCode
	StreamCode
	CapinfoCode
)

type IClear interface {
	OnClear(code HandlerCode)
}

type INewSource interface {
	OnNewSource(code HandlerCode)
}

type IOnError interface {
	OnError(code HandlerCode, err error)
}

type IBeforeBegin interface {
	BeforeBegin(code HandlerCode)
}

type IAfterEnd interface {
	AfterEnd(code HandlerCode)
}

type IPsmlHeader interface {
	OnPsmlHeader(code HandlerCode)
}

type IUnpack interface {
	Unpack() []interface{}
}

type HandlerList []interface{}

func (h HandlerList) Unpack() []interface{} {
	return h
}

type unpackedHandlerFunc func(HandlerCode, interface{}) bool

func HandleUnpack(code HandlerCode, cb interface{}, handler unpackedHandlerFunc) bool {
	if c, ok := cb.(IUnpack); ok {
		handlers := c.Unpack()
		for _, cb := range handlers {
			handler(code, cb) // will wait on channel if it has to, doesn't matter if not
		}
		return true
	}
	return false
}

func HandleBegin(code HandlerCode, cb interface{}) bool {
	res := false
	if !HandleUnpack(code, cb, HandleBegin) {
		if c, ok := cb.(IBeforeBegin); ok {
			c.BeforeBegin(code)
			res = true
		}
	}
	return res
}

func HandleEnd(code HandlerCode, cb interface{}) bool {
	res := false
	if !HandleUnpack(code, cb, HandleEnd) {
		if c, ok := cb.(IAfterEnd); ok {
			c.AfterEnd(code)
			res = true
		}
	}
	return res
}

func HandleError(code HandlerCode, err error, cb interface{}) bool {
	res := false
	if !HandleUnpack(code, cb, func(code HandlerCode, cb2 interface{}) bool {
		return HandleError(code, err, cb2)
	}) {
		if ec, ok := cb.(IOnError); ok {
			ec.OnError(code, err)
			res = true
		}
	}
	return res
}

func handlePsmlHeader(code HandlerCode, cb interface{}) bool {
	res := false
	if !HandleUnpack(code, cb, handlePsmlHeader) {
		if c, ok := cb.(IPsmlHeader); ok {
			c.OnPsmlHeader(code)
			res = true
		}
	}
	return res
}

func handleClear(code HandlerCode, cb interface{}) bool {
	res := false
	if !HandleUnpack(code, cb, handleClear) {
		if c, ok := cb.(IClear); ok {
			c.OnClear(code)
			res = true
		}
	}
	return res
}

func handleNewSource(code HandlerCode, cb interface{}) bool {
	res := false
	if !HandleUnpack(code, cb, handleNewSource) {
		if c, ok := cb.(INewSource); ok {
			c.OnNewSource(code)
			res = true
		}
	}
	return res
}

//======================================================================
// Local Variables:
// mode: Go
// fill-column: 78
// End:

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

type ClearHandler interface {
	OnClear(code HandlerCode)
}

type NewSourceHandler interface {
	OnNewSource(code HandlerCode)
}

type ErrorHandler interface {
	OnError(code HandlerCode, err error)
}

type BeginHandler interface {
	BeforeBegin(code HandlerCode)
}

type EndHandler interface {
	AfterEnd(code HandlerCode)
}

type PsmlHeaderHandler interface {
	OnPsmlHeader(code HandlerCode)
}

func HandleBegin(code HandlerCode, cb interface{}) bool {
	if c, ok := cb.(BeginHandler); ok {
		c.BeforeBegin(code)
		return true
	}
	return false
}

func HandleEnd(code HandlerCode, cb interface{}) bool {
	if c, ok := cb.(EndHandler); ok {
		c.AfterEnd(code)
		return true
	}
	return false
}

func HandleError(code HandlerCode, err error, cb interface{}) bool {
	if ec, ok := cb.(ErrorHandler); ok {
		ec.OnError(code, err)
		return true
	}
	return false
}

func handlePsmlHeader(code HandlerCode, cb interface{}) bool {
	if c, ok := cb.(PsmlHeaderHandler); ok {
		c.OnPsmlHeader(code)
		return true
	}
	return false
}

func handleClear(code HandlerCode, cb interface{}) bool {
	if c, ok := cb.(ClearHandler); ok {
		c.OnClear(code)
		return true
	}
	return false
}

func handleNewSource(code HandlerCode, cb interface{}) bool {
	if c, ok := cb.(NewSourceHandler); ok {
		c.OnNewSource(code)
		return true
	}
	return false
}

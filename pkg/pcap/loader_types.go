// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package pcap

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/pkg/lifecycle"
	lru "github.com/hashicorp/golang-lru"
)

//======================================================================

var OpsChan chan func()

func init() {
	OpsChan = make(chan func(), 100)
}

//======================================================================

type LoaderState bool

const (
	NotLoading LoaderState = false
	Loading    LoaderState = true
)

func (t LoaderState) String() string {
	if t {
		return "loading"
	}
	return "not-loading"
}

//======================================================================

type ProcessState int

const (
	NotStarted ProcessState = 0
	Started    ProcessState = 1
	Terminated ProcessState = 2
)

func (p ProcessState) String() string {
	switch p {
	case NotStarted:
		return "NotStarted"
	case Started:
		return "Started"
	case Terminated:
		return "Terminated"
	default:
		return "Unknown"
	}
}

//======================================================================

type BasicCommand interface {
	fmt.Stringer
	Start() error
	Wait() error
	Pid() int
	Kill() error
	StderrSummary() []string
}

// GracefulTerminator is an optional interface implemented by commands that
// support SIGTERM before falling back to Kill() so capture writers can flush.
type GracefulTerminator interface {
	SignalTerm() error
}

type CommandError struct {
	Command string
	Err     error
	Stderr  string
}

func (e CommandError) Error() string {
	return fmt.Sprintf("Error running command %s (%v): %s", e.Command, e.Err, e.Stderr)
}

func (e CommandError) Unwrap() error {
	return e.Err
}

func (e CommandError) Is(target error) bool {
	return target == termshark.BadCommand
}

func (e CommandError) FormatDetail() string {
	return fmt.Sprintf("%v\n\ncommand: %v\n\nerror: %v\n\nstderr: %v",
		termshark.BadCommand, e.Command, e.Err, e.Stderr)
}

func MakeUsefulError(cmd BasicCommand, err error) CommandError {
	return CommandError{
		Command: cmd.String(),
		Err:     err,
		Stderr:  strings.Join(cmd.StderrSummary(), "\n"),
	}
}

type TailCommand interface {
	BasicCommand
	SetStdout(io.Writer)
	Close() error
}

type PcapCommand interface {
	BasicCommand
	StdoutReader() (io.ReadCloser, error)
}

type LoaderCmds interface {
	Iface(ifaces []string, captureFilter string, tmpfile string) BasicCommand
	Tail(tmpfile string) TailCommand
	Psml(pcap interface{}, displayFilter string) PcapCommand
	Pcap(pcap string, displayFilter string) PcapCommand
	Pdml(pcap string, displayFilter string) PcapCommand
}

//======================================================================

// PacketLoader supports swapping out loaders.
type PacketLoader struct {
	*ParentLoader
}

type ParentLoader struct {
	*InterfaceLoader // nil implies not handling a live packet source
	*PsmlLoader
	*PdmlLoader

	cmds LoaderCmds

	tailStoppedDeliberately uint32

	psrcs         []PacketSource
	displayFilter string
	captureFilter string

	ifaceFile string

	mainCtx      context.Context
	mainCancelFn context.CancelFunc

	loadWasCancelled atomic.Bool

	runner MainRunner
	opt    Options
}

type optInt64 struct {
	val   int64
	valid bool
}

func (o optInt64) isNone() bool { return !o.valid }
func (o optInt64) value() int64 { return o.val }
func someInt64(v int64) optInt64 {
	return optInt64{val: v, valid: true}
}

type InterfaceLoader struct {
	state LoaderState

	ifaceCtx      context.Context
	ifaceCancelFn context.CancelFunc

	ifaceCmd BasicCommand

	segmentFile  string
	gracefulStop uint32

	sync.Mutex
	totalFifoBytesWritten optInt64
	totalFifoBytesRead    optInt64
	fifoError             error
}

type PsmlLoader struct {
	state LoaderState

	PcapPsml interface{}

	psmlStoppedDeliberately uint32

	cancelMu     sync.Mutex
	psmlCtx      context.Context
	psmlCancelFn context.CancelFunc
	tailCtx      context.Context
	tailCancelFn context.CancelFunc

	startStage2Chan chan struct{}

	PsmlFinishedChan chan struct{}

	tailCmd TailCommand
	PsmlCmd PcapCommand

	sync.Mutex
	packetAverageLength []averageTracker
	packetMaxLength     []maxTracker
	packetPsmlData      [][]string
	packetFrameNumbers  []int
	packetPsmlColors    []PacketColors
	packetPsmlHeaders   []string
	PacketNumberMap     map[int]int
	PacketNumberOrder   map[int]int

	PacketCache *lru.Cache

	resumeSkipRows int

	opt Options
}

type PdmlLoader struct {
	state LoaderState

	PcapPdml string
	PcapPcap string

	stage2CancelFn context.CancelFunc

	stage2Tracker lifecycle.Tracker

	Stage2FinishedChan chan struct{}

	PdmlPid int
	PcapPid int

	sync.Mutex
	visible                  bool
	rowCurrentlyLoading      int
	highestCachedRow         int
	KillAfterReadingThisMany int

	opt Options
}

type PacketColors struct {
	FG string
	BG string
}

type Options struct {
	CacheSize      int
	PacketsPerLoad int
	Tracker        *lifecycle.Tracker
}

type loaderEnv interface {
	Commands() LoaderCmds
	MainRun(fn func())
	Context() context.Context
	Tracker() *lifecycle.Tracker
}

type psmlLoaderEnv interface {
	loaderEnv
	tailStopper
	PsmlStoppedDeliberately() bool
	TailStoppedDeliberately() bool
	LoadWasCancelled() bool
	DisplayFilter() string
	InterfaceFile() string
	PacketSources() []PacketSource
}

type pdmlLoaderEnv interface {
	loaderEnv
	DisplayFilter() string
	ReadingFromFifo() bool
	StartStage2ChanFn() chan struct{}
	PacketCacheFn() *lru.Cache
	updateCacheEntryWithPdml(row int, pdml []PdmlEntry, done bool)
	updateCacheEntryWithPcap(row int, pcap [][]byte, done bool)
	LengthOfPdmlCacheEntry(row int) (int, error)
	LengthOfPcapCacheEntry(row int) (int, error)
	CacheAt(row int) (CacheEntry, bool)
	filteredFrameRange(row, packetsPerLoad int) (first, end, limit int)
}

type tailStopper interface {
	stopTail()
}

type ifaceLoaderEnv interface {
	loaderEnv
	tailStopper
	PsmlStoppedDeliberately() bool
	InterfaceFile() string
	PacketSources() []PacketSource
	CaptureFilter() string
	stopTailAndPsml()
	PsmlDoneChan() <-chan struct{}
}

// MainRunner schedules callbacks on the frontend's main loop.
type MainRunner interface {
	Run(fn func())
}

type CacheEntry struct {
	Pdml         []PdmlEntry
	Pcap         [][]byte
	PdmlComplete bool
	PcapComplete bool
}

func (c CacheEntry) Complete() bool {
	return c.PdmlComplete && c.PcapComplete
}

type LoadPcapSlice struct {
	Row           int
	CancelCurrent bool
	Jump          int // 0 means no jump
}

func (m LoadPcapSlice) String() string {
	pieces := make([]string, 0, 3)
	pieces = append(pieces, fmt.Sprintf("loadslice: %d", m.Row))
	if m.CancelCurrent {
		pieces = append(pieces, fmt.Sprintf("cancelcurrent: %v", m.CancelCurrent))
	}
	if m.Jump != 0 {
		pieces = append(pieces, fmt.Sprintf("jumpto: %d", m.Jump))
	}
	return fmt.Sprintf("[%s]", strings.Join(pieces, ", "))
}

// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package pcap

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/pkg/lifecycle"
	log "github.com/sirupsen/logrus"
)

// NewPcapLoader constructs an initialized ParentLoader for managing PSML, PDML/hex, and interface loaders.
func NewPcapLoader(cmds LoaderCmds, runner MainRunner, opts ...Options) *ParentLoader {
	var opt Options
	if len(opts) > 0 {
		opt = opts[0]
	}

	if opt.CacheSize == 0 {
		opt.CacheSize = 32
	}
	if opt.PacketsPerLoad == 0 {
		opt.PacketsPerLoad = 1000
	} else if opt.PacketsPerLoad < 100 {
		opt.PacketsPerLoad = 100
	}

	res := &ParentLoader{
		PsmlLoader: &PsmlLoader{},
		PdmlLoader: &PdmlLoader{
			opt: opt,
		},
		cmds:   cmds,
		runner: runner,
		opt:    opt,
	}

	res.mainCtx, res.mainCancelFn = context.WithCancel(context.Background())

	res.RenewPsmlLoader()
	res.RenewPdmlLoader()

	return res
}

// Renew cancels all active loaders and replaces ParentLoader with a fresh instance.
func (c *PacketLoader) Renew() {
	if c.ParentLoader != nil {
		c.ParentLoader.CloseMain()
	}
	c.ParentLoader = NewPcapLoader(c.ParentLoader.cmds, c.runner, c.ParentLoader.opt)
}

func (p *ParentLoader) LoadingAnything() bool {
	return p.PsmlLoader.IsLoading() || p.PdmlLoader.IsLoading() || p.InterfaceLoader.IsLoading()
}

func (p *ParentLoader) InterfaceFile() string {
	return p.ifaceFile
}

func (p *ParentLoader) DisplayFilter() string {
	return p.displayFilter
}

func (p *ParentLoader) CaptureFilter() string {
	return p.captureFilter
}

func (p *ParentLoader) TurnOffPipe() {
	if p.PsmlLoader.PcapPsml != p.PdmlLoader.PcapPdml {
		log.Infof("Switching from interface/fifo mode to file mode")
		p.PsmlLoader.PcapPsml = p.PdmlLoader.PcapPdml
	}
}

func (p *ParentLoader) PacketSources() []PacketSource {
	return p.psrcs
}

func (p *ParentLoader) PsmlStoppedDeliberately() bool {
	return atomic.LoadUint32(&p.psmlStoppedDeliberately) != 0
}

func (p *ParentLoader) TailStoppedDeliberately() bool {
	return atomic.LoadUint32(&p.tailStoppedDeliberately) != 0
}

func (p *ParentLoader) LoadWasCancelled() bool {
	return p.loadWasCancelled.Load()
}

func (p *ParentLoader) Commands() LoaderCmds {
	return p.cmds
}

func (p *ParentLoader) Context() context.Context {
	return p.mainCtx
}

func (p *ParentLoader) MainRun(fn func()) {
	p.runner.Run(fn)
}

func (p *ParentLoader) stopTail() {
	atomic.StoreUint32(&p.tailStoppedDeliberately, 1)
	if p.PsmlLoader == nil {
		return
	}
	p.PsmlLoader.cancelMu.Lock()
	cancelFn := p.tailCancelFn
	p.PsmlLoader.cancelMu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
}

func (c *ParentLoader) stopTailAndPsml() {
	c.stopTail()
	c.stopLoadPsml()
}

func (c *ParentLoader) PsmlDoneChan() <-chan struct{} {
	if c.PsmlLoader == nil {
		return nil
	}
	return c.PsmlLoader.PsmlFinishedChan
}

// Tracker returns the centralized lifecycle tracker configured on this loader.
func (c *ParentLoader) Tracker() *lifecycle.Tracker {
	return c.opt.Tracker
}

func (c *ParentLoader) Empty() bool {
	return len(c.psrcs) == 0
}

func (c *ParentLoader) Pcap() string {
	for _, psrc := range c.psrcs {
		if psrc != nil && psrc.IsFile() {
			return psrc.Name()
		}
	}
	return ""
}

func (c *ParentLoader) Interfaces() []string {
	names := make([]string, 0, len(c.psrcs))
	for _, psrc := range c.psrcs {
		if psrc != nil && !psrc.IsFile() {
			names = append(names, psrc.Name())
		}
	}
	return names
}

func (c *ParentLoader) String() string {
	names := make([]string, 0, len(c.psrcs))
	for _, psrc := range c.psrcs {
		switch {
		case psrc.IsFile() || psrc.IsFifo():
			names = append(names, filepath.Base(psrc.Name()))
		case psrc.IsPipe():
			names = append(names, "<stdin>")
		case psrc.IsInterface():
			names = append(names, psrc.Name())
		default:
			names = append(names, "(no packet source)")
		}
	}
	return strings.Join(names, " + ")
}

// CloseMain shuts down the whole loader, including progress monitoring goroutines.
func (c *ParentLoader) CloseMain() {
	atomic.StoreUint32(&c.psmlStoppedDeliberately, 1)
	if c.mainCancelFn != nil {
		c.mainCancelFn()
		c.mainCancelFn = nil
	}
}

func (c *ParentLoader) StopLoadPsmlAndIface(cb interface{}) {
	log.Infof("Requested stop psml + iface")

	atomic.StoreUint32(&c.psmlStoppedDeliberately, 1)
	c.loadWasCancelled.Store(true)

	c.stopTail()
	c.stopLoadPsml()
	c.stopLoadIface()
	c.stopLoadPdml()
}

// PauseInterfaces gracefully stops the live capture child so buffered packets
// flush to the capture file and tail/PSML can drain remaining packets.
func (c *ParentLoader) PauseInterfaces(cb interface{}) {
	log.Infof("Requested pause iface")

	if c.InterfaceLoader == nil || !c.InterfaceLoader.IsLoading() {
		c.StopLoadPsmlAndIface(cb)
		return
	}

	atomic.StoreUint32(&c.psmlStoppedDeliberately, 1)
	c.loadWasCancelled.Store(true)
	atomic.StoreUint32(&c.InterfaceLoader.gracefulStop, 1)
	c.stopLoadPdml()
	c.stopLoadIface()
}

func (c *PacketLoader) Reload(filter string, cb interface{}) {
	c.stopTail()
	c.stopLoadPsml()
	c.stopLoadPdml()

	OpsChan <- func() {
		c.RenewPsmlLoader()
		c.RenewPdmlLoader()

		handleClear(NoneCode, cb)

		c.displayFilter = filter

		log.Infof("Applying display filter '%s'", filter)

		c.loadPsmlSync(c.InterfaceLoader, c, cb)
	}
}

func (c *PacketLoader) LoadPcap(pcap string, displayFilter string, cb interface{}) {
	log.Infof("Requested pcap file load for '%v'", pcap)

	curDisplayFilter := displayFilter
	if c.Pcap() == pcap && c.DisplayFilter() == curDisplayFilter {
		log.Infof("No operation - same pcap and filter.")
		HandleError(NoneCode, fmt.Errorf("Same pcap and filter - nothing to do."), cb)
		return
	}

	c.stopTail()
	c.stopLoadPsml()
	c.stopLoadPdml()
	c.stopLoadIface()

	OpsChan <- func() {
		c.Renew()

		handleClear(NoneCode, cb)

		c.psrcs = []PacketSource{FileSource{Filename: pcap}}
		c.ifaceFile = ""

		c.PcapPsml = pcap
		c.PcapPdml = pcap
		c.PcapPcap = pcap
		c.displayFilter = displayFilter

		handleNewSource(NoneCode, cb)

		log.Infof("Starting new pcap file load '%s'", pcap)
		c.loadPsmlSync(nil, c.ParentLoader, cb)
	}
}

func (c *PacketLoader) ClearPcap(cb interface{}) {
	startIfaceAgain := false

	if c.InterfaceLoader != nil {
		if !c.loadWasCancelled.Load() {
			startIfaceAgain = true
			for _, psrc := range c.psrcs {
				startIfaceAgain = startIfaceAgain && CanRestart(psrc)
			}
		}
		c.stopLoadIface()
	}

	if !startIfaceAgain {
		c.loadWasCancelled.Store(true)
	}
	c.stopTail()
	c.stopLoadPsml()
	c.stopLoadPdml()

	OpsChan <- func() {
		c.loadWasCancelled.Store(false)
		c.RenewPsmlLoader()
		c.RenewPdmlLoader()

		handleClear(NoneCode, cb)

		if !startIfaceAgain {
			c.psrcs = c.psrcs[:0]
			c.ifaceFile = ""
			c.PcapPsml = ""
			c.PcapPdml = ""
			c.PcapPcap = ""
			c.displayFilter = ""
		} else {
			c.RenewIfaceLoader()

			if err := c.loadInterfaces(c.psrcs, c.CaptureFilter(), c.DisplayFilter(), c.InterfaceFile(), cb); err != nil {
				HandleError(NoneCode, err, cb)
			}
		}
	}
}

func (c *PacketLoader) LoadInterfaces(psrcs []PacketSource, captureFilter string, displayFilter string, tmpfile string, cb interface{}) error {
	c.RenewIfaceLoader()

	return c.loadInterfaces(psrcs, captureFilter, displayFilter, tmpfile, cb)
}

// RestartInterfaces stops any active loads/captures and starts a fresh live capture
// once existing loaders have finished unwinding.
func (c *PacketLoader) RestartInterfaces(psrcs []PacketSource, captureFilter string, displayFilter string, tmpfile string, cb interface{}) {
	c.stopLoadIface()
	c.stopTail()
	c.stopLoadPsml()
	c.stopLoadPdml()

	OpsChan <- func() {
		c.Renew()
		handleClear(NoneCode, cb)
		if err := c.LoadInterfaces(psrcs, captureFilter, displayFilter, tmpfile, cb); err != nil {
			HandleError(NoneCode, err, cb)
		}
	}
}

// ResumeInterfaces resumes a paused interface capture, appending new packets to
// tmpfile while preserving existing PSML rows and packet details. If tmpfile has
// no usable packets yet, it starts a fresh live capture instead.
func (c *PacketLoader) ResumeInterfaces(psrcs []PacketSource, captureFilter string, displayFilter string, tmpfile string, cb interface{}) {
	c.stopLoadIface()
	c.stopTail()
	c.stopLoadPsml()
	c.stopLoadPdml()

	OpsChan <- func() {
		fi, statErr := os.Stat(tmpfile)
		fmtKind, fmtErr := detectCaptureFormat(tmpfile)
		if statErr != nil || fi.Size() == 0 || fmtErr != nil || fmtKind == captureFormatUnknown || c.PsmlLoader == nil || c.PsmlLoader.NumLoaded() == 0 {
			c.Renew()
			handleClear(NoneCode, cb)
			if err := c.LoadInterfaces(psrcs, captureFilter, displayFilter, tmpfile, cb); err != nil {
				HandleError(NoneCode, err, cb)
			}
			return
		}

		c.loadWasCancelled.Store(false)
		atomic.StoreUint32(&c.psmlStoppedDeliberately, 0)
		atomic.StoreUint32(&c.tailStoppedDeliberately, 0)
		c.RenewPsmlLoaderKeepingData()
		c.RenewPdmlLoader()
		c.RenewIfaceLoader()
		c.InterfaceLoader.segmentFile = fmt.Sprintf("%s.seg.%d", tmpfile, time.Now().UnixNano())

		if err := c.loadInterfaces(psrcs, captureFilter, displayFilter, tmpfile, cb); err != nil {
			HandleError(NoneCode, err, cb)
		}
	}
}

func (c *ParentLoader) loadPsmlForInterfaces(psrcs []PacketSource, captureFilter string, displayFilter string, tmpfile string, cb interface{}) error {
	resuming := c.InterfaceLoader != nil && c.InterfaceLoader.segmentFile != ""
	if !resuming {
		err := os.Remove(tmpfile)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
	}

	c.PcapPsml = nil
	c.PcapPdml = tmpfile
	c.PcapPcap = tmpfile

	c.psrcs = psrcs
	c.ifaceFile = tmpfile
	c.displayFilter = displayFilter
	c.captureFilter = captureFilter

	if !resuming {
		handleNewSource(NoneCode, cb)
	}

	log.Infof("Starting new interface/fifo load '%v' (resuming=%v)", SourcesString(psrcs), resuming)
	c.PsmlLoader.loadPsmlSync(c.InterfaceLoader, c, cb)

	return nil
}

func (c *ParentLoader) loadInterfaces(psrcs []PacketSource, captureFilter string, displayFilter string, tmpfile string, cb interface{}) error {
	if err := c.loadPsmlForInterfaces(psrcs, captureFilter, displayFilter, tmpfile, cb); err != nil {
		return err
	}

	c.InterfaceLoader.loadIfacesSync(c, cb)

	return nil
}

func (c *ParentLoader) loadIsNecessary(ev LoadPcapSlice) bool {
	res := true
	if ev.Row > c.NumLoaded() {
		res = false
	} else if ce, ok := c.CacheAt((ev.Row / c.opt.PacketsPerLoad) * c.opt.PacketsPerLoad); ok && ce.Complete() {
		res = false
	} else if c.LoadingRow() == ev.Row {
		res = false
	}
	return res
}

func ProcessPdmlRequests(requests []LoadPcapSlice, mloader *ParentLoader,
	loader *PdmlLoader, cb interface{}) []LoadPcapSlice {
Loop:
	for {
		if len(requests) == 0 {
			break
		}
		ev := requests[0]

		if !mloader.loadIsNecessary(ev) {
			requests = requests[1:]
			continue
		}
		if loader.state == Loading {
			if ev.CancelCurrent {
				loader.stopLoadPdml()
			}
		} else {
			mloader.RenewPdmlLoader()
			mloader.loadPcapSync(ev.Row, ev.CancelCurrent, mloader, cb)
			requests = requests[1:]
		}
		break Loop
	}
	return requests
}

// TempPcapFile builds a sanitized temporary pcap filename in PcapDir.
func TempPcapFile(tokens ...string) string {
	tokensClean := make([]string, 0, len(tokens))
	re := regexp.MustCompile(`[^a-zA-Z0-9.-]`)
	for _, token := range tokens {
		tokensClean = append(tokensClean, re.ReplaceAllString(token, "_"))
	}

	tokenClean := strings.Join(tokensClean, "-")

	return filepath.Join(termshark.PcapDir(), fmt.Sprintf("%s--%s.pcap",
		tokenClean,
		termshark.DateStringForFilename(),
	))
}

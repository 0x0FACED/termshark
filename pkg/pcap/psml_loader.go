// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package pcap

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/pkg/format"
	"github.com/fsnotify/fsnotify"
	lru "github.com/hashicorp/golang-lru"
	log "github.com/sirupsen/logrus"
)

func (c *ParentLoader) RenewPsmlLoader() {
	c.PsmlLoader = &PsmlLoader{
		PcapPsml:            c.PsmlLoader.PcapPsml,
		tailCmd:             c.PsmlLoader.tailCmd,
		PsmlCmd:             c.PsmlLoader.PsmlCmd,
		packetAverageLength: make([]averageTracker, 64),
		packetMaxLength:     make([]maxTracker, 64),
		packetPsmlData:      make([][]string, 0),
		packetPsmlColors:    make([]PacketColors, 0),
		packetPsmlHeaders:   make([]string, 0, 10),
		PacketNumberMap:     make(map[int]int),
		PacketNumberOrder:   make(map[int]int),
		startStage2Chan:     make(chan struct{}),
		PsmlFinishedChan:    make(chan struct{}),
		opt:                 c.opt,
	}
	cacheSize := c.opt.CacheSize
	if cacheSize <= 0 {
		cacheSize = 32
	}
	packetCache, err := lru.New(cacheSize)
	if err != nil {
		log.Fatal(err)
	}
	c.PacketCache = packetCache
}

func (c *ParentLoader) RenewPsmlLoaderKeepingData() {
	old := c.PsmlLoader
	old.Lock()
	avgLen := make([]averageTracker, len(old.packetAverageLength))
	copy(avgLen, old.packetAverageLength)
	maxLen := make([]maxTracker, len(old.packetMaxLength))
	copy(maxLen, old.packetMaxLength)
	data := append([][]string(nil), old.packetPsmlData...)
	frames := append([]int(nil), old.packetFrameNumbers...)
	colors := append([]PacketColors(nil), old.packetPsmlColors...)
	headers := append([]string(nil), old.packetPsmlHeaders...)
	numMap := make(map[int]int, len(old.PacketNumberMap))
	for k, v := range old.PacketNumberMap {
		numMap[k] = v
	}
	numOrder := make(map[int]int, len(old.PacketNumberOrder))
	for k, v := range old.PacketNumberOrder {
		numOrder[k] = v
	}
	cache := old.PacketCache
	old.Unlock()

	if cache != nil && len(data) > 0 {
		ppl := c.opt.PacketsPerLoad
		if ppl <= 0 {
			ppl = 1000
		}
		lastBatch := ((len(data) - 1) / ppl) * ppl
		cache.Remove(lastBatch)
	}

	c.PsmlLoader = &PsmlLoader{
		PcapPsml:            old.PcapPsml,
		tailCmd:             old.tailCmd,
		PsmlCmd:             old.PsmlCmd,
		packetAverageLength: avgLen,
		packetMaxLength:     maxLen,
		packetPsmlData:      data,
		packetFrameNumbers:  frames,
		packetPsmlColors:    colors,
		packetPsmlHeaders:   headers,
		PacketNumberMap:     numMap,
		PacketNumberOrder:   numOrder,
		PacketCache:         cache,
		resumeSkipRows:      len(data),
		startStage2Chan:     make(chan struct{}),
		PsmlFinishedChan:    make(chan struct{}),
		opt:                 c.opt,
	}
}

type tailReadTracker struct {
	tailReader io.Reader
	loader     *InterfaceLoader
	tail       tailStopper
	callback   interface{}
}

func (r *tailReadTracker) Read(p []byte) (int, error) {
	n, err := r.tailReader.Read(p)

	r.loader.Lock()
	if r.loader.totalFifoBytesRead.isNone() {
		r.loader.totalFifoBytesRead = someInt64(int64(n))
	} else {
		r.loader.totalFifoBytesRead = someInt64(int64(n) + r.loader.totalFifoBytesRead.value())
	}
	if err != nil && r.loader.fifoError == nil && err != io.EOF && !errIsAlreadyClosed(err) {
		r.loader.fifoError = err
	}
	r.loader.Unlock()

	r.loader.checkAllBytesRead(r.tail, r.callback)

	return n, err
}

func errIsAlreadyClosed(err error) bool {
	if err == os.ErrClosed {
		return true
	} else if err, ok := err.(*os.PathError); ok {
		return errIsAlreadyClosed(err.Err)
	}
	return false
}

func waitForFileData(ctx context.Context, filename string, errFn func(error)) {
OuterLoop:
	for {
		watcher, err := fsnotify.NewWatcher()
		if err != nil {
			errFn(fmt.Errorf("Could not create FS watch: %v", err))
			return
		}

		file, err := os.OpenFile(filename, os.O_RDWR|os.O_CREATE, 0644)
		if err != nil {
			watcher.Close()
			errFn(fmt.Errorf("Could not touch temporary pcap file %s: %v", filename, err))
			return
		}
		file.Close()

		if err := watcher.Add(filename); err != nil {
			watcher.Close()
			errFn(fmt.Errorf("Could not set up watcher for %s: %v", filename, err))
			return
		}

		removeWatcher := func(file string) {
			if watcher != nil {
				watcher.Remove(file)
				watcher.Close()
				watcher = nil
			}
		}

		// Data written between OpenFile(O_CREATE) and watcher.Add won't emit a new
		// fsnotify write event; treat a non-empty file as already ready.
		if fi, err := os.Stat(filename); err == nil && fi.Size() > 0 {
			removeWatcher(filename)
			return
		}

	NotifyLoop:
		for {
			select {
			case fe := <-watcher.Events:
				if fe.Name == filename {
					switch fe.Op {
					case fsnotify.Remove:
						removeWatcher(filename)
						continue OuterLoop
					default:
						break NotifyLoop
					}
				}
			case err := <-watcher.Errors:
				removeWatcher(filename)
				errFn(fmt.Errorf("Unexpected watcher error for %s: %v", filename, err))
				return
			case <-ctx.Done():
				removeWatcher(filename)
				return
			}
		}

		removeWatcher(filename)
		break OuterLoop
	}
}

func (p *PsmlLoader) loadPsmlSync(iloader *InterfaceLoader, e psmlLoaderEnv, cb interface{}) {
	psmlCtx, psmlCancelFn := context.WithCancel(e.Context())
	tailCtx, tailCancelFn := context.WithCancel(e.Context())
	p.cancelMu.Lock()
	p.psmlCtx, p.psmlCancelFn = psmlCtx, psmlCancelFn
	p.tailCtx, p.tailCancelFn = tailCtx, tailCancelFn
	p.cancelMu.Unlock()

	intPsmlCtx, intPsmlCancelFn := context.WithCancel(context.Background())

	p.state = Loading

	var psmlOut io.ReadCloser
	var err error
	var fifoPipeReader *os.File
	var fifoPipeWriter *os.File

	psmlPidChan := make(chan int)
	tailPidChan := make(chan int)
	psmlTermChan := make(chan error)
	tailTermChan := make(chan error)
	psmlPid := 0
	tailPid := 0

	e.Tracker().Go(func() {
		e.MainRun(func() {
			HandleBegin(PsmlCode, cb)
		})

		var monWg sync.WaitGroup
		psmlAborted := false

		defer func(ch chan struct{}) {
			monWg.Wait()

			close(p.PsmlFinishedChan)

			e.MainRun(func() {
				p.state = NotLoading
				p.cancelMu.Lock()
				p.psmlCancelFn = nil
				p.tailCancelFn = nil
				p.cancelMu.Unlock()
				HandleEnd(PsmlCode, cb)
			})
		}(p.PsmlFinishedChan)

		if e.DisplayFilter() == "" || p.ReadingFromFifo() {
			close(p.startStage2Chan)
		}

		closedPipe := false
		closePipe := func() {
			if !closedPipe {
				fifoPipeWriter.Close()
				fifoPipeReader.Close()
				closedPipe = true
			}
		}

		if p.ReadingFromFifo() {
			fifoPipeReader, fifoPipeWriter, err = os.Pipe()
			if err != nil {
				err = fmt.Errorf("Could not create pipe: %v", err)
				HandleError(PsmlCode, err, cb)
				intPsmlCancelFn()
				return
			}
			defer func() {
				closePipe()
			}()

			p.PcapPsml = &tailReadTracker{
				tailReader: fifoPipeReader,
				loader:     iloader,
				tail:       e,
				callback:   cb,
			}
		}

		p.PsmlCmd = e.Commands().Psml(p.PcapPsml, e.DisplayFilter())
		AttachTracker(p.PsmlCmd, e.Tracker())

		defer func() {
			if psmlPid == 0 {
				close(psmlPidChan)
			}
		}()

		monWg.Add(1)
		e.Tracker().Go(func() {
			defer monWg.Done()
			cancelledChan := p.psmlCtx.Done()
			intCancelledChan := intPsmlCtx.Done()

			var err error
			psmlCmd := p.PsmlCmd
			pidChan := psmlPidChan
			state := NotStarted

			kill := func() {
				if err := termshark.KillIfPossible(psmlCmd); err != nil {
					log.Infof("Did not kill tshark psml process: %v", err)
				}

				if p.ReadingFromFifo() {
					closePipe()
				}
			}

		loop:
			for {
				select {
				case err = <-psmlTermChan:
					state = Terminated
					if atomic.LoadUint32(&p.psmlStoppedDeliberately) == 0 && !psmlAborted {
						if err != nil {
							HandleError(PsmlCode, MakeUsefulError(psmlCmd, err), cb)
						}
					}

				case <-cancelledChan:
					intPsmlCancelFn()
					cancelledChan = nil

				case <-intCancelledChan:
					intCancelledChan = nil
					if state == Started {
						kill()
					}

				case pid := <-pidChan:
					pidChan = nil
					if pid != 0 {
						state = Started
						if intCancelledChan == nil {
							kill()
						}
					}
				}

				if state == Terminated || (pidChan == nil && state == NotStarted) {
					break loop
				}
			}
		})

		psmlOut, err = p.PsmlCmd.StdoutReader()
		if err != nil {
			err = fmt.Errorf("Could not access pipe output: %v", err)
			HandleError(PsmlCode, err, cb)
			intPsmlCancelFn()
			return
		}

		var closePsmlOutOnce sync.Once
		closePsmlOut := func() {
			closePsmlOutOnce.Do(func() {
				psmlOut.Close()
			})
		}
		defer closePsmlOut()
		defer intPsmlCancelFn()

		err = p.PsmlCmd.Start()
		if err != nil {
			err = fmt.Errorf("Error starting PSML command %v: %v", p.PsmlCmd, err)
			HandleError(PsmlCode, err, cb)
			intPsmlCancelFn()
			return
		}

		log.Infof("Started PSML command %v with pid %d", p.PsmlCmd, p.PsmlCmd.Pid())

		waitedForPsml := false
		waitForPsml := func() {
			if !waitedForPsml {
				psmlTermChan <- p.PsmlCmd.Wait()
				waitedForPsml = true
			}
		}
		defer waitForPsml()

		psmlPid = p.PsmlCmd.Pid()
		psmlPidChan <- psmlPid

		p.tailCmd = nil

		if p.ReadingFromFifo() {
			p.tailCmd = e.Commands().Tail(e.InterfaceFile())
			AttachTracker(p.tailCmd, e.Tracker())

			defer func() {
				if tailPid == 0 {
					close(tailPidChan)
				}
			}()

			monWg.Add(1)
			e.Tracker().Go(func() {
				defer monWg.Done()
				cancelledChan := p.tailCtx.Done()
				intCancelledChan := intPsmlCtx.Done()

				var err error
				tailCmd := p.tailCmd
				pidChan := tailPidChan
				state := NotStarted

				kill := func() {
					if err := termshark.KillIfPossible(tailCmd); err != nil {
						log.Infof("Did not kill tshark tail process: %v", err)
					}
				}

			loop:
				for {
					select {
					case err = <-tailTermChan:
						state = Terminated
						fifoPipeWriter.Close()
						if atomic.LoadUint32(&p.psmlStoppedDeliberately) == 0 && !e.TailStoppedDeliberately() && !psmlAborted {
							if err != nil {
								HandleError(PsmlCode, MakeUsefulError(tailCmd, err), cb)
							}
						}

					case <-cancelledChan:
						cancelledChan = nil
						if state == Started {
							kill()
						}

					case <-intCancelledChan:
						intCancelledChan = nil
						if state == Started {
							kill()
						}

					case pid := <-pidChan:
						pidChan = nil
						if pid != 0 {
							state = Started
							if cancelledChan == nil || intCancelledChan == nil {
								kill()
							}
						}
					}

					if state == Terminated || (pidChan == nil && state == NotStarted) {
						break loop
					}
				}
			})

			p.tailCmd.SetStdout(fifoPipeWriter)

			watchFile := e.InterfaceFile()
			if iloader != nil && iloader.segmentFile != "" {
				watchFile = iloader.segmentFile
			}
			waitForFileData(intPsmlCtx,
				watchFile,
				func(err error) {
					HandleError(PsmlCode, err, cb)
					intPsmlCancelFn()
					p.tailCancelFn()
				},
			)
			if intPsmlCtx.Err() != nil {
				return
			}

			log.Infof("Starting Tail command: %v", p.tailCmd)

			err = p.tailCmd.Start()
			if err != nil {
				err = fmt.Errorf("Could not start tail command %v: %v", p.tailCmd, err)
				HandleError(PsmlCode, err, cb)
				intPsmlCancelFn()
				p.tailCancelFn()
				return
			}

			e.Tracker().Go(func() {
				tailTermChan <- p.tailCmd.Wait()
			})

			tailPid = p.tailCmd.Pid()
			tailPidChan <- tailPid
		}

		defer func(ch chan struct{}) {
			select {
			case <-ch:
			default:
				close(ch)
			}

			closePsmlOut()
			if psmlAborted || intPsmlCtx.Err() != nil {
				intPsmlCancelFn()
			}
		}(p.startStage2Chan)

		p.consumePsmlXML(psmlOut, intPsmlCtx, e, cb, &psmlAborted)
	})
}

func (p *PsmlLoader) consumePsmlXML(
	psmlOut io.Reader,
	intPsmlCtx context.Context,
	e psmlLoaderEnv,
	cb interface{},
	psmlAborted *bool,
) {
	d := xml.NewDecoder(psmlOut)

	var curPsml []string
	var curCounts []int
	var inHeaders []string
	var fg string
	var bg string
	var pidx int
	seenPackets := 0
	ppidx := 0
	ready := false
	empty := true
	structure := false

xmlLoop:
	for {
		if intPsmlCtx.Err() != nil {
			*psmlAborted = true
			break
		}
		tok, err := d.Token()
		if err != nil {
			if err != io.EOF && !e.LoadWasCancelled() {
				*psmlAborted = true
				HandleError(PsmlCode, fmt.Errorf("Could not read PSML data: %v", err), cb)
			}
			break
		}
		switch tok := tok.(type) {
		case xml.EndElement:
			switch tok.Name.Local {
			case "structure":
				structure = false
				if p.resumeSkipRows == 0 {
					p.Lock()
					if len(p.packetPsmlHeaders) == 0 {
						p.Unlock()
						*psmlAborted = true
						HandleError(PsmlCode, fmt.Errorf("Could not read PSML data: empty structure header"), cb)
						break xmlLoop
					}
					p.packetPsmlHeaders = p.packetPsmlHeaders[1:]
					p.Unlock()
				} else if len(inHeaders) == 0 {
					*psmlAborted = true
					HandleError(PsmlCode, fmt.Errorf("Could not read PSML data: empty structure header"), cb)
					break xmlLoop
				}
			case "packet":
				if len(curPsml) == 0 {
					*psmlAborted = true
					HandleError(PsmlCode, fmt.Errorf("Could not read PSML data: packet missing frame number"), cb)
					break xmlLoop
				}
				var err error
				pidx, err = strconv.Atoi(curPsml[0])
				if err != nil {
					*psmlAborted = true
					HandleError(PsmlCode, fmt.Errorf("Could not read PSML data: invalid frame number %q: %v", curPsml[0], err), cb)
					break xmlLoop
				}

				if seenPackets < p.resumeSkipRows {
					seenPackets++
					ppidx = pidx
					continue
				}
				seenPackets++

				p.Lock()
				p.PacketNumberMap[pidx] = len(p.packetPsmlData)
				p.PacketNumberOrder[ppidx] = pidx
				ppidx = pidx

				p.packetPsmlData = append(p.packetPsmlData, curPsml[1:])
				p.packetFrameNumbers = append(p.packetFrameNumbers, pidx)

				if len(p.packetAverageLength) > len(curPsml)-1 {
					p.packetAverageLength = p.packetAverageLength[0 : len(curPsml)-1]
				}
				if len(p.packetMaxLength) > len(curPsml)-1 {
					p.packetMaxLength = p.packetMaxLength[0 : len(curPsml)-1]
				}

				for i, ct := range curCounts[1:] {
					if i < len(p.packetAverageLength) {
						p.packetAverageLength[i].update(ct)
					}
					if i < len(p.packetMaxLength) {
						p.packetMaxLength[i].update(ct)
					}
				}

				p.packetPsmlColors = append(p.packetPsmlColors, PacketColors{
					FG: normalizePsmlColor(fg),
					BG: normalizePsmlColor(bg),
				})
				p.Unlock()

			case "section":
				ready = false
				if empty {
					curCounts = append(curCounts, 0)
					curPsml = append(curPsml, "")
				}
			}
		case xml.StartElement:
			switch tok.Name.Local {
			case "structure":
				structure = true
				inHeaders = inHeaders[:0]
			case "packet":
				curPsml = make([]string, 0, 10)
				curCounts = make([]int, 0, 10)
				fg = ""
				bg = ""
				for _, attr := range tok.Attr {
					switch attr.Name.Local {
					case "foreground":
						fg = attr.Value
					case "background":
						bg = attr.Value
					}
				}
			case "section":
				ready = true
				empty = true
			}
		case xml.CharData:
			if ready {
				if structure {
					inHeaders = append(inHeaders, string(tok))
					if p.resumeSkipRows == 0 {
						p.Lock()
						p.packetPsmlHeaders = append(p.packetPsmlHeaders, string(tok))
						p.Unlock()
						e.MainRun(func() {
							handlePsmlHeader(PsmlCode, cb)
						})
					}
				} else {
					curPsml = append(curPsml, string(format.TranslateHexCodes(tok)))
					curCounts = append(curCounts, len(curPsml[len(curPsml)-1]))
					empty = false
				}
			}
		}
	}
}

// PacketAtRow returns the frame number and read-only summary for a row in PSML load order.
func (c *PsmlLoader) PacketAtRow(row int) (number int, summary []string, ok bool) {
	c.Lock()
	defer c.Unlock()
	if row < 0 || row >= len(c.packetFrameNumbers) {
		return 0, nil, false
	}
	return c.packetFrameNumbers[row], c.packetPsmlData[row], true
}

func (c *PsmlLoader) filteredFrameRange(row, packetsPerLoad int) (first, end, limit int) {
	c.Lock()
	defer c.Unlock()
	frames := c.packetFrameNumbers
	if row < 0 || row >= len(frames) {
		return -1, -1, packetsPerLoad
	}
	if next := row + packetsPerLoad + 1; next < len(frames) {
		return frames[row], frames[next], packetsPerLoad
	}
	return frames[row], frames[len(frames)-1] + 1, len(frames) - row
}

func (c *PsmlLoader) ReadingFromFifo() bool {
	_, ok := c.PcapPsml.(string)
	return !ok
}

func (c *PsmlLoader) IsLoading() bool {
	return c.state == Loading
}

func (c *PsmlLoader) StartStage2ChanFn() chan struct{} {
	return c.startStage2Chan
}

func (c *PsmlLoader) PacketCacheFn() *lru.Cache {
	return c.PacketCache
}

func (p *PsmlLoader) PacketsPerLoad() int {
	p.Lock()
	defer p.Unlock()
	return p.opt.PacketsPerLoad
}

func (p *PsmlLoader) stopLoadPsml() {
	if p == nil {
		return
	}
	atomic.StoreUint32(&p.psmlStoppedDeliberately, 1)
	p.cancelMu.Lock()
	cancelFn := p.psmlCancelFn
	p.cancelMu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
}

func (p *PsmlLoader) PsmlData() [][]string {
	return p.packetPsmlData
}

func (p *PsmlLoader) PsmlHeaders() []string {
	return p.packetPsmlHeaders
}

func (p *PsmlLoader) PsmlColors() []PacketColors {
	return p.packetPsmlColors
}

func (p *PsmlLoader) PsmlFrameNumbers() []int {
	return p.packetFrameNumbers
}

func (p *PsmlLoader) PsmlAverageLengths() []OptionalInt {
	res := make([]OptionalInt, 0, len(p.packetAverageLength))
	for _, avg := range p.packetAverageLength {
		res = append(res, avg.average())
	}
	return res
}

func (p *PsmlLoader) PsmlMaxLengths() []int {
	res := make([]int, 0, len(p.packetMaxLength))
	for _, maxer := range p.packetMaxLength {
		res = append(res, int(maxer.max()))
	}
	return res
}

func (p *PsmlLoader) updateCacheEntryWithPdml(row int, pdml []PdmlEntry, done bool) {
	var ce CacheEntry
	p.Lock()
	defer p.Unlock()
	if ce2, ok := p.PacketCache.Get(row); ok {
		ce = ce2.(CacheEntry)
	}
	ce.Pdml = pdml
	ce.PdmlComplete = done
	p.PacketCache.Add(row, ce)
}

func (p *PsmlLoader) updateCacheEntryWithPcap(row int, pcap [][]byte, done bool) {
	var ce CacheEntry
	p.Lock()
	defer p.Unlock()
	if ce2, ok := p.PacketCache.Get(row); ok {
		ce = ce2.(CacheEntry)
	}
	ce.Pcap = pcap
	ce.PcapComplete = done
	p.PacketCache.Add(row, ce)
}

func (p *PsmlLoader) LengthOfPdmlCacheEntry(row int) (int, error) {
	p.Lock()
	defer p.Unlock()
	if ce, ok := p.PacketCache.Get(row); ok {
		ce2 := ce.(CacheEntry)
		return len(ce2.Pdml), nil
	}
	return -1, fmt.Errorf("No cache entry found for row %d", row)
}

func (p *PsmlLoader) LengthOfPcapCacheEntry(row int) (int, error) {
	p.Lock()
	defer p.Unlock()
	if ce, ok := p.PacketCache.Get(row); ok {
		ce2 := ce.(CacheEntry)
		return len(ce2.Pcap), nil
	}
	return -1, fmt.Errorf("No cache entry found for row %d", row)
}

func (c *PsmlLoader) CacheAt(row int) (CacheEntry, bool) {
	if ce, ok := c.PacketCache.Get(row); ok {
		return ce.(CacheEntry), ok
	}
	return CacheEntry{}, false
}

func (c *PsmlLoader) NumLoaded() int {
	c.Lock()
	defer c.Unlock()
	return len(c.packetPsmlData)
}

func normalizePsmlColor(col string) string {
	if len(col) != 7 || col[0] != '#' {
		return ""
	}
	for i := 1; i < len(col); i++ {
		c := col[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return ""
		}
	}
	return col
}

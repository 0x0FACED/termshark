// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package pcap

import (
	"bufio"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/0x0FACED/termshark/v2"
	log "github.com/sirupsen/logrus"
)

func (c *ParentLoader) RenewPdmlLoader() {
	c.PdmlLoader = &PdmlLoader{
		PcapPdml:            c.PcapPdml,
		PcapPcap:            c.PcapPcap,
		rowCurrentlyLoading: -1,
		highestCachedRow:    -1,
		opt:                 c.opt,
	}
}

func (c *PdmlLoader) IsLoading() bool {
	return c.state == Loading
}

func (c *PdmlLoader) LoadIsVisible() bool {
	return c.visible
}

// Only call from main goroutine.
func (c *PdmlLoader) LoadingRow() int {
	return c.rowCurrentlyLoading
}

func (p *PdmlLoader) stopLoadPdml() {
	if p == nil {
		return
	}
	p.Lock()
	cancelFn := p.stage2CancelFn
	p.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
}

func (c *PdmlLoader) loadPcapSync(row int, visible bool, ps pdmlLoaderEnv, cb interface{}) {
	stage2Ctx, cancel := context.WithCancel(ps.Context())
	c.Lock()
	c.stage2CancelFn = cancel
	c.Unlock()

	c.state = Loading
	c.rowCurrentlyLoading = row
	c.visible = visible

	start := make(chan struct{})
	pdmlCtx, pdmlCancelFn := context.WithCancel(stage2Ctx)
	pcapCtx, pcapCancelFn := context.WithCancel(stage2Ctx)

	c.Stage2FinishedChan = make(chan struct{})

	unexpectedPdmlError := func(err error) bool {
		return pdmlCtx.Err() == nil && err != io.EOF
	}
	unexpectedPcapError := func(err error) bool {
		return pcapCtx.Err() == nil && err != io.EOF
	}

	ps.Tracker().Go(func() {
		ps.MainRun(func() {
			HandleBegin(PdmlCode, cb)
		})

		defer func(p *PdmlLoader) {
			p.stage2Tracker.Wait()
			ps.MainRun(func() {
				cancel()
				close(p.Stage2FinishedChan)
				p.state = NotLoading
				p.rowCurrentlyLoading = -1
				p.Lock()
				p.stage2CancelFn = nil
				p.Unlock()
				HandleEnd(PdmlCode, cb)
			})
		}(c)

		var pdmlCmd PcapCommand
		var pcapCmd PcapCommand

		// Prepare both commands before releasing either reader.
		ps.Tracker().Go(func() {
			select {
			case <-ps.StartStage2ChanFn():
			case <-stage2Ctx.Done():
				return
			}
			if stage2Ctx.Err() != nil {
				return
			}

			limit := c.opt.PacketsPerLoad
			filter := ps.DisplayFilter()
			var firstFrame, endFrame int
			if filter == "" {
				firstFrame = row + 1
				endFrame = row + limit + 2
			} else {
				firstFrame, endFrame, limit = ps.filteredFrameRange(row, limit)
			}
			c.KillAfterReadingThisMany = limit

			var displayFilterStr string
			if filter != "" {
				displayFilterStr = fmt.Sprintf("(%s) and (frame.number >= %d) and (frame.number < %d)", filter, firstFrame, endFrame)
			} else {
				displayFilterStr = fmt.Sprintf("(frame.number >= %d) and (frame.number < %d)", firstFrame, endFrame)
			}

			pdmlCmd = ps.Commands().Pdml(c.PcapPdml, displayFilterStr)
			pcapCmd = ps.Commands().Pcap(c.PcapPcap, displayFilterStr)
			AttachTracker(pdmlCmd, ps.Tracker())
			AttachTracker(pcapCmd, ps.Tracker())
			close(start)
		}, &c.stage2Tracker)

		pdmlPidChan := make(chan int)
		pcapPidChan := make(chan int)
		pdmlExited := make(chan struct{})
		pcapExited := make(chan struct{})

		// Do not exit on cancellation alone: a reader may already be in Start and
		// still need us to receive its PID and stop the process.
		ps.Tracker().Go(func() {
			pdmlPidChan, pcapPidChan := pdmlPidChan, pcapPidChan
			pdmlExited, pcapExited := pdmlExited, pcapExited
			pdmlCancelled, pcapCancelled := pdmlCtx.Done(), pcapCtx.Done()
			pdmlStarted, pcapStarted := false, false

			kill := func(cmd PcapCommand) {
				if err := termshark.KillIfPossible(cmd); err != nil {
					log.Infof("Did not kill %v: %v", cmd, err)
				}
			}
			for pdmlExited != nil || pcapExited != nil {
				select {
				case pid, started := <-pdmlPidChan:
					pdmlPidChan = nil
					if !started {
						pdmlExited = nil
					} else {
						pdmlStarted = true
						c.PdmlPid = pid
						if pdmlCancelled == nil {
							kill(pdmlCmd)
						}
					}
				case pid, started := <-pcapPidChan:
					pcapPidChan = nil
					if !started {
						pcapExited = nil
					} else {
						pcapStarted = true
						c.PcapPid = pid
						if pcapCancelled == nil {
							kill(pcapCmd)
						}
					}
				case <-pdmlCancelled:
					pdmlCancelled = nil
					if pdmlStarted && pdmlExited != nil {
						kill(pdmlCmd)
					}
				case <-pcapCancelled:
					pcapCancelled = nil
					if pcapStarted && pcapExited != nil {
						kill(pcapCmd)
					}
				case <-pdmlExited:
					pdmlExited = nil
				case <-pcapExited:
					pcapExited = nil
				}
			}
		}, &c.stage2Tracker)

		// Goroutine to run pdml process.
		ps.Tracker().Go(func() {
			defer close(pdmlPidChan)
			select {
			case <-start:
			case <-stage2Ctx.Done():
				return
			}
			if stage2Ctx.Err() != nil {
				return
			}

			pdmlOut, err := pdmlCmd.StdoutReader()
			if err != nil {
				HandleError(PdmlCode, err, cb)
				return
			}
			defer pdmlOut.Close()
			if stage2Ctx.Err() != nil {
				return
			}

			err = pdmlCmd.Start()
			if err != nil {
				HandleError(PdmlCode, fmt.Errorf("Error starting PDML process %v: %v", pdmlCmd, err), cb)
				return
			}

			pid := pdmlCmd.Pid()
			log.Infof("Started PDML command %v with pid %d", pdmlCmd, pid)
			pdmlPidChan <- pid

			d := xml.NewDecoder(pdmlOut)
			packets := make([]PdmlEntry, 0, c.opt.PacketsPerLoad)
			issuedKill := false
			readAllRequiredPdml := false
			var packet PdmlPacket
			var cpacket PdmlEntry
		Loop:
			for {
				tok, err := d.Token()
				if err != nil {
					if !issuedKill && unexpectedPdmlError(err) {
						issuedKill = true
						pdmlCancelFn()
						HandleError(PdmlCode, fmt.Errorf("Could not read PDML data: %v", err), cb)
					}
					if err == io.EOF {
						readAllRequiredPdml = true
					}
					break
				}
				switch tok := tok.(type) {
				case xml.StartElement:
					if tok.Name.Local == "packet" {
						if err := d.DecodeElement(&packet, &tok); err != nil {
							if !issuedKill && unexpectedPdmlError(err) {
								issuedKill = true
								pdmlCancelFn()
								HandleError(PdmlCode, fmt.Errorf("Could not decode PDML data: %v", err), cb)
							}
							break Loop
						}
						cpacket = SnappyPdmlPacket(packet)
						packets = append(packets, cpacket)
						reachedLimit := len(packets) == c.KillAfterReadingThisMany
						if len(packets) <= 4 || len(packets)%16 == 0 || reachedLimit {
							ps.updateCacheEntryWithPdml(row, packets, false)
						}
						if reachedLimit {
							issuedKill = true
							readAllRequiredPdml = true
							pdmlCancelFn()
						}
					}
				}
			}

			waitErr := pdmlCmd.Wait()
			close(pdmlExited)
			if waitErr != nil && !issuedKill && pdmlCtx.Err() == nil && stage2Ctx.Err() == nil {
				readAllRequiredPdml = false
				HandleError(PdmlCode, MakeUsefulError(pdmlCmd, waitErr), cb)
			}

			ps.MainRun(func() {
				ps.PacketCacheFn().Get(0)
				if c.highestCachedRow != -1 {
					ps.PacketCacheFn().Get(c.highestCachedRow)
				}
				markComplete := stage2Ctx.Err() == nil && !ps.ReadingFromFifo() && readAllRequiredPdml
				ps.updateCacheEntryWithPdml(row, packets, markComplete)
				if row > c.highestCachedRow {
					c.highestCachedRow = row
				}
			})
		}, &c.stage2Tracker)

		// Goroutine to run pcap (tshark -x) process.
		ps.Tracker().Go(func() {
			defer close(pcapPidChan)
			select {
			case <-start:
			case <-stage2Ctx.Done():
				return
			}
			if stage2Ctx.Err() != nil {
				return
			}

			pcapOut, err := pcapCmd.StdoutReader()
			if err != nil {
				HandleError(PdmlCode, err, cb)
				return
			}
			defer pcapOut.Close()
			if stage2Ctx.Err() != nil {
				return
			}

			err = pcapCmd.Start()
			if err != nil {
				HandleError(PdmlCode, fmt.Errorf("Error starting PCAP process %v: %v", pcapCmd, err), cb)
				return
			}

			pid := pcapCmd.Pid()
			log.Infof("Started pcap command %v with pid %d", pcapCmd, pid)
			pcapPidChan <- pid

			packets := make([][]byte, 0, c.opt.PacketsPerLoad)
			issuedKill := false
			readAllRequiredPcap := false
			rd := bufio.NewReaderSize(pcapOut, 64*1024)
			packet := make([]byte, 0, 256)
			inSecondarySource := false
			var lastLine string
			sawEOF := false

			for {
				lineBytes, err := rd.ReadBytes('\n')
				if err != nil {
					if err == io.EOF {
						lastLine = string(lineBytes)
						sawEOF = true
					} else if !issuedKill && unexpectedPcapError(err) {
						HandleError(PdmlCode, fmt.Errorf("Could not read PCAP packet: %v", err), cb)
					}
					break
				}

				if isBlankHexLine(lineBytes) {
					inSecondarySource = false
					if len(packet) > 0 {
						packets = append(packets, packet)
						packet = make([]byte, 0, 256)

						readEnough := len(packets) >= c.KillAfterReadingThisMany
						if len(packets) <= 4 || len(packets)%16 == 0 || readEnough {
							ps.updateCacheEntryWithPcap(row, packets, false)
						}

						if readEnough && !issuedKill {
							issuedKill = true
							readAllRequiredPcap = true
							pcapCancelFn()
						}
					}
					continue
				}

				if inSecondarySource {
					continue
				}

				if !appendHexdumpLineBytes(lineBytes, &packet) {
					if len(packet) > 0 {
						inSecondarySource = true
					}
				}
			}

			waitErr := pcapCmd.Wait()
			close(pcapExited)
			if waitErr != nil && !issuedKill && pcapCtx.Err() == nil && stage2Ctx.Err() == nil {
				HandleError(PdmlCode, MakeUsefulError(pcapCmd, waitErr), cb)
			} else if sawEOF {
				if !issuedKill && pcapCtx.Err() == nil && stage2Ctx.Err() == nil && (len(packet) > 0 || strings.TrimSpace(lastLine) != "") {
					HandleError(PdmlCode, fmt.Errorf("Could not read PCAP packet: truncated hexdump"), cb)
				} else {
					readAllRequiredPcap = true
				}
			}

			ps.MainRun(func() {
				ps.PacketCacheFn().Get(0)
				if c.highestCachedRow != -1 {
					ps.PacketCacheFn().Get(c.highestCachedRow)
				}
				markComplete := stage2Ctx.Err() == nil && !ps.ReadingFromFifo() && readAllRequiredPcap
				ps.updateCacheEntryWithPcap(row, packets, markComplete)
			})
		}, &c.stage2Tracker)
	})
}

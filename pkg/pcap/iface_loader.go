// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package pcap

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync/atomic"
	"time"

	"github.com/0x0FACED/termshark/v2"
	log "github.com/sirupsen/logrus"
)

func (c *ParentLoader) RenewIfaceLoader() {
	c.InterfaceLoader = &InterfaceLoader{}
}

func (i *InterfaceLoader) stopLoadIface() {
	if i == nil {
		return
	}
	i.Lock()
	cancelFn := i.ifaceCancelFn
	i.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
}

func (c *InterfaceLoader) IsLoading() bool {
	return c != nil && c.state == Loading
}

func (i *InterfaceLoader) loadIfacesSync(e ifaceLoaderEnv, cb interface{}) {
	i.Lock()
	i.totalFifoBytesWritten = optInt64{}
	ifaceCtx, ifaceCancelFn := context.WithCancel(e.Context())
	i.ifaceCtx, i.ifaceCancelFn = ifaceCtx, ifaceCancelFn
	i.Unlock()

	log.Infof("Starting Iface command: %v", i.ifaceCmd)

	pid := 0
	ifacePidChan := make(chan int)

	defer func() {
		if pid == 0 {
			close(ifacePidChan)
		}
	}()

	targetFile := e.InterfaceFile()
	var fwd *segmentForwarder
	if i.segmentFile != "" {
		var fwdErr error
		fwd, fwdErr = startSegmentForwarder(ifaceCtx, e.InterfaceFile(), i.segmentFile)
		if fwdErr != nil {
			HandleError(IfaceCode, fmt.Errorf("Error resuming capture into %s: %v", e.InterfaceFile(), fwdErr), cb)
			return
		}
		targetFile = i.segmentFile
	}

	i.ifaceCmd = e.Commands().Iface(SourcesNames(e.PacketSources()), e.CaptureFilter(), targetFile)
	AttachTracker(i.ifaceCmd, e.Tracker())

	if err := i.ifaceCmd.Start(); err != nil {
		if fwd != nil {
			fwd.StopAndFlush()
		}
		HandleError(IfaceCode, fmt.Errorf("Error starting interface reader %v: %v", i.ifaceCmd, err), cb)
		return
	}

	ifaceTermChan := make(chan error)
	i.state = Loading
	e.MainRun(func() {
		HandleBegin(IfaceCode, cb)
	})

	log.Infof("Started Iface command %v with pid %d", i.ifaceCmd, i.ifaceCmd.Pid())

	e.Tracker().Go(func() {
		ifaceTermChan <- i.ifaceCmd.Wait()
	})

	e.Tracker().Go(func() {
		defer func() {
			for _, psrc := range e.PacketSources() {
				if cl, ok := psrc.(io.Closer); ok {
					cl.Close()
				}
			}

			e.MainRun(func() {
				i.state = NotLoading
				i.Lock()
				i.ifaceCancelFn = nil
				i.Unlock()
				HandleEnd(IfaceCode, cb)
			})
		}()

		cancelledChan := ifaceCtx.Done()
		mainDoneChan := e.Context().Done()
		state := NotStarted

		var err error
		pidChan := ifacePidChan
		var termTimer *time.Timer
		var termTimerCh <-chan time.Time

		ifaceCmd := i.ifaceCmd

		killIface := func() {
			if err := termshark.KillIfPossible(i.ifaceCmd); err != nil {
				log.Infof("Did not kill iface process: %v", err)
			}
		}

		stopTermTimer := func() {
			if termTimer != nil {
				termTimer.Stop()
				termTimer = nil
				termTimerCh = nil
			}
		}
		defer stopTermTimer()

		stopGracefullyOrKill := func() {
			if atomic.LoadUint32(&i.gracefulStop) != 0 {
				if gt, ok := ifaceCmd.(GracefulTerminator); ok {
					_ = gt.SignalTerm()
					termTimer = time.NewTimer(400 * time.Millisecond)
					termTimerCh = termTimer.C
					return
				}
			}
			killIface()
		}

	loop:
		for {
			select {
			case err = <-ifaceTermChan:
				state = Terminated
				stopTermTimer()
				if !e.PsmlStoppedDeliberately() && err != nil {
					if _, ok := err.(*exec.ExitError); ok {
						HandleError(IfaceCode, MakeUsefulError(ifaceCmd, err), cb)
					}
				}

			case pid := <-pidChan:
				pidChan = nil
				if pid != 0 {
					state = Started
					if cancelledChan == nil {
						stopGracefullyOrKill()
					}
				}

			case <-cancelledChan:
				cancelledChan = nil
				if state == Started {
					stopGracefullyOrKill()
				}

			case <-termTimerCh:
				termTimerCh = nil
				if state == Started {
					killIface()
				}

			case <-mainDoneChan:
				mainDoneChan = nil
				if state == Started && termTimer != nil {
					stopTermTimer()
					killIface()
				}
			}

			if state == Terminated || (pidChan == nil && state == NotStarted) {
				break loop
			}
		}

		if fwd != nil {
			fwd.StopAndFlush()
		}

		termErr := err
		fi, statErr := os.Stat(e.InterfaceFile())
		i.Lock()
		if statErr != nil {
			log.Warn(statErr)
			if i.fifoError == nil && !os.IsNotExist(statErr) {
				i.fifoError = statErr
			}
		} else {
			i.totalFifoBytesWritten = someInt64(fi.Size())
		}
		hasFifoRead := !i.totalFifoBytesRead.isNone()
		i.Unlock()

		if atomic.LoadUint32(&i.gracefulStop) != 0 || termErr != nil {
			if e.Context().Err() != nil || statErr != nil || fi.Size() == 0 || !hasFifoRead {
				e.stopTailAndPsml()
				return
			}
			i.checkAllBytesRead(e, cb)
			if psmlDone := e.PsmlDoneChan(); psmlDone != nil {
				ctxDone := e.Context().Done()
				e.Tracker().Go(func() {
					t := time.NewTimer(600 * time.Millisecond)
					defer t.Stop()
					select {
					case <-psmlDone:
					case <-ctxDone:
						e.stopTailAndPsml()
					case <-t.C:
						e.stopTailAndPsml()
					}
				})
			}
			return
		}

		i.checkAllBytesRead(e, cb)
	})

	pid = i.ifaceCmd.Pid()
	ifacePidChan <- pid
}

func (i *InterfaceLoader) checkAllBytesRead(e tailStopper, cb interface{}) {
	i.Lock()
	cancel := false
	if !i.totalFifoBytesWritten.isNone() && !i.totalFifoBytesRead.isNone() {
		if i.totalFifoBytesRead.value() >= i.totalFifoBytesWritten.value() {
			cancel = true
		}
	}
	fifoErr := i.fifoError
	if fifoErr != nil {
		cancel = true
	}
	i.Unlock()

	if cancel {
		if fifoErr != nil {
			HandleError(IfaceCode, fmt.Errorf("Fifo error: %v", fifoErr), cb)
		}
		e.stopTail()
	}
}

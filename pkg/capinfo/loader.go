// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package capinfo

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"sync"

	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/pkg/lifecycle"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	log "github.com/sirupsen/logrus"
)

//======================================================================

type LoaderCmds interface {
	Capinfo(pcap string) pcap.PcapCommand
}

type commands struct{}

func MakeCommands() commands {
	return commands{}
}

var _ LoaderCmds = commands{}

func (c commands) Capinfo(pcapfile string) pcap.PcapCommand {
	args := []string{pcapfile}
	return &pcap.Command{
		Cmd: exec.Command(termshark.CapinfosBin(), args...),
	}
}

//======================================================================

type Loader struct {
	cmds    LoaderCmds
	tracker *lifecycle.Tracker

	SuppressErrors bool // if true, don't report process errors e.g. at shutdown

	mainCtx      context.Context // cancelling this cancels the dependent contexts
	mainCancelFn context.CancelFunc

	capinfoCtx      context.Context
	capinfoCancelFn context.CancelFunc

	capinfoCmd pcap.PcapCommand
}

func NewLoader(cmds LoaderCmds, ctx context.Context, trackers ...*lifecycle.Tracker) *Loader {
	res := &Loader{
		cmds:    cmds,
		tracker: lifecycle.First(trackers...),
	}
	res.mainCtx, res.mainCancelFn = context.WithCancel(ctx)
	return res
}

func (c *Loader) StopLoad() {
	if c.capinfoCancelFn != nil {
		c.capinfoCancelFn()
	}
}

//======================================================================

type Callbacks interface {
	OnCapinfoData(data string)
	AfterCapinfoEnd(success bool)
}

func (c *Loader) StartLoad(pcap string, runner pcap.MainRunner, cb Callbacks) {
	c.capinfoCtx, c.capinfoCancelFn = context.WithCancel(c.mainCtx)
	c.tracker.Go(func() {
		c.loadCapinfoAsync(pcap, runner, cb)
	})
}

func (c *Loader) loadCapinfoAsync(pcapf string, runner pcap.MainRunner, cb Callbacks) {

	var monWg sync.WaitGroup
	success := false
	begun := false

	defer func() {
		monWg.Wait()
		cb.AfterCapinfoEnd(success)
		if begun {
			runner.Run(func() {
				pcap.HandleEnd(pcap.CapinfoCode, cb)
			})
		}
	}()

	procChan := make(chan int)
	pid := 0

	defer func() {
		if pid == 0 {
			close(procChan)
		}
	}()

	c.capinfoCmd = c.cmds.Capinfo(pcapf)
	pcap.AttachTracker(c.capinfoCmd, c.tracker)

	termChan := make(chan error)
	monWg.Add(1)

	c.tracker.Go(func() {
		defer monWg.Done()
		var err error
		cmd := c.capinfoCmd
		cancelledChan := c.capinfoCtx.Done()
		procChan := procChan
		state := pcap.NotStarted

		kill := func() {
			err := termshark.KillIfPossible(cmd)
			if err != nil {
				log.Infof("Did not kill tshark capinfos process: %v", err)
			}
		}

	loop:
		for {
			select {
			case err = <-termChan:
				state = pcap.Terminated
				if !c.SuppressErrors && err != nil {
					pcap.HandleError(pcap.CapinfoCode, pcap.MakeUsefulError(c.capinfoCmd, err), cb)
				}

			case pid := <-procChan:
				procChan = nil
				if pid != 0 {
					state = pcap.Started
					if cancelledChan == nil {
						kill()
					}
				}

			case <-cancelledChan:
				cancelledChan = nil
				if state == pcap.Started {
					kill()
				}
			}

			if state == pcap.Terminated || (procChan == nil && state == pcap.NotStarted) {
				break loop
			}
		}
	})

	capinfoOut, err := c.capinfoCmd.StdoutReader()
	if err != nil {
		pcap.HandleError(pcap.CapinfoCode, err, cb)
		return
	}
	var closeOutOnce sync.Once
	closeOut := func() { closeOutOnce.Do(func() { capinfoOut.Close() }) }
	defer closeOut()

	begun = true
	runner.Run(func() {
		pcap.HandleBegin(pcap.CapinfoCode, cb)
	})

	err = c.capinfoCmd.Start()
	if err != nil {
		err = fmt.Errorf("Error starting capinfo %v: %v", c.capinfoCmd, err)
		pcap.HandleError(pcap.CapinfoCode, err, cb)
		return
	}

	log.Infof("Started capinfo command %v with pid %d", c.capinfoCmd, c.capinfoCmd.Pid())

	var readErr error
	var buf bytes.Buffer
	defer c.capinfoCancelFn()
	defer func() {
		closeOut()
		waitErr := c.capinfoCmd.Wait()
		if readErr == nil && waitErr == nil && c.capinfoCtx.Err() == nil {
			success = true
			cb.OnCapinfoData(buf.String())
		}
		termChan <- waitErr
	}()

	pid = c.capinfoCmd.Pid()
	procChan <- pid

	_, readErr = buf.ReadFrom(capinfoOut)
	closeOut()
}

//======================================================================
// Local Variables:
// mode: Go
// fill-column: 78
// End:

// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package convs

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
	Convs(pcapfile string, convs []string, filter string, abs bool, resolve bool) pcap.PcapCommand
}

type commands struct{}

func MakeCommands() commands {
	return commands{}
}

var _ LoaderCmds = commands{}

func (c commands) Convs(pcapfile string, convs []string, filter string, abs bool, resolve bool) pcap.PcapCommand {
	args := []string{"-q", "-r", pcapfile}
	if abs {
		args = append(args, "-t", "a")
	}
	if !resolve {
		args = append(args, "-n")
	}
	for _, conv := range convs {
		args = append(args, "-z", fmt.Sprintf("conv,%s", conv))
		if filter != "" {
			args[len(args)-1] = fmt.Sprintf("%s,%s", args[len(args)-1], filter)
		}
	}
	return &pcap.Command{
		Cmd: exec.Command(termshark.TSharkBin(), args...),
	}
}

//======================================================================

type Loader struct {
	cmds    LoaderCmds
	tracker *lifecycle.Tracker

	SuppressErrors bool // if true, don't report process errors e.g. at shutdown

	mainCtx      context.Context // cancelling this cancels the dependent contexts
	mainCancelFn context.CancelFunc

	convsCtx      context.Context
	convsCancelFn context.CancelFunc

	convsCmd pcap.PcapCommand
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
	if c.convsCancelFn != nil {
		c.convsCancelFn()
	}
}

//======================================================================

type Callbacks interface {
	OnData(data string)
	AfterDataEnd(success bool)
}

func (c *Loader) StartLoad(pcap string, convs []string, filter string, abs bool, resolve bool, runner pcap.MainRunner, cb Callbacks) {
	c.convsCtx, c.convsCancelFn = context.WithCancel(c.mainCtx)
	c.tracker.Go(func() {
		c.loadConvAsync(pcap, convs, filter, abs, resolve, runner, cb)
	})
}

func (c *Loader) loadConvAsync(pcapf string, convs []string, filter string, abs bool, resolve bool, runner pcap.MainRunner, cb Callbacks) {

	var monWg sync.WaitGroup
	success := false
	begun := false

	defer func() {
		monWg.Wait()
		cb.AfterDataEnd(success)
		if begun {
			runner.Run(func() {
				pcap.HandleEnd(pcap.ConvCode, cb)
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

	c.convsCmd = c.cmds.Convs(pcapf, convs, filter, abs, resolve)
	pcap.AttachTracker(c.convsCmd, c.tracker)

	termChan := make(chan error)
	monWg.Add(1)

	c.tracker.Go(func() {
		defer monWg.Done()
		var err error
		cmd := c.convsCmd
		cancelledChan := c.convsCtx.Done()
		procChan := procChan
		state := pcap.NotStarted

		kill := func() {
			err := termshark.KillIfPossible(cmd)
			if err != nil {
				log.Infof("Did not kill tshark conv process: %v", err)
			}
		}

	loop:
		for {
			select {
			case err = <-termChan:
				state = pcap.Terminated
				if !c.SuppressErrors && err != nil {
					pcap.HandleError(pcap.ConvCode, pcap.MakeUsefulError(c.convsCmd, err), cb)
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

	convsOut, err := c.convsCmd.StdoutReader()
	if err != nil {
		pcap.HandleError(pcap.ConvCode, err, cb)
		return
	}
	var closeOutOnce sync.Once
	closeOut := func() { closeOutOnce.Do(func() { convsOut.Close() }) }
	defer closeOut()

	begun = true
	runner.Run(func() {
		pcap.HandleBegin(pcap.ConvCode, cb)
	})

	err = c.convsCmd.Start()
	if err != nil {
		err = fmt.Errorf("Error starting %v: %v", c.convsCmd, err)
		pcap.HandleError(pcap.ConvCode, err, cb)
		return
	}

	log.Infof("Started command %v with pid %d", c.convsCmd, c.convsCmd.Pid())

	var readErr error
	var buf bytes.Buffer
	defer c.convsCancelFn()
	defer func() {
		closeOut()
		waitErr := c.convsCmd.Wait()
		if readErr == nil && waitErr == nil && c.convsCtx.Err() == nil {
			success = true
			cb.OnData(buf.String())
		}
		termChan <- waitErr
	}()

	pid = c.convsCmd.Pid()
	procChan <- pid

	_, readErr = buf.ReadFrom(convsOut)
	closeOut()
}

//======================================================================
// Local Variables:
// mode: Go
// fill-column: 78
// End:

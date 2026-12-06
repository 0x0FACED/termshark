// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package termshark

import (
	"io"
	"os/exec"
	"syscall"
	"time"

	"github.com/mattn/go-isatty"
	log "github.com/sirupsen/logrus"
	"github.com/xo/terminfo"
)

func RunForExitCode(prog string, args []string, env []string) (int, error) {
	return RunForStderr(prog, args, env, io.Discard)
}

func RunForStderr(prog string, args []string, env []string, stderr io.Writer) (int, error) {
	var err error
	exitCode := -1
	cmd := exec.Command(prog, args...)
	if env != nil {
		cmd.Env = env
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = stderr
	err = cmd.Run()
	if err != nil {
		if exerr, ok := err.(*exec.ExitError); ok {
			ws := exerr.Sys().(syscall.WaitStatus)
			exitCode = ws.ExitStatus()
		}
	} else {
		ws := cmd.ProcessState.Sys().(syscall.WaitStatus)
		exitCode = ws.ExitStatus()
	}

	return exitCode, err
}

// Process represents an OS process that can be terminated and queried for its PID.
type Process interface {
	Kill() error
	Pid() int
}

func KillIfPossible(p Process) error {
	if p == nil {
		return nil
	}
	err := p.Kill()
	if errProcessAlreadyFinished(err) {
		return nil
	}
	return err
}

func errProcessAlreadyFinished(err error) bool {
	if err == nil {
		return false
	}
	return err.Error() == "os: process already finished"
}

func ErrLogger(key string, val string) *io.PipeWriter {
	l := log.StandardLogger()
	return log.NewEntry(l).WithField(key, val).WriterLevel(log.ErrorLevel)
}

// DateStringForFilename returns a timestamp formatted for temporary capture filenames.
func DateStringForFilename() string {
	return time.Now().Format("2006-01-02--15-04-05")
}

func IsTerminal(fd uintptr) bool {
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

func ValidateTerm(term string) error {
	_, err := terminfo.Load(term)
	return err
}

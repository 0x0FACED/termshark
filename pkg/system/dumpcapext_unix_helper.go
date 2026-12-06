// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

//go:build !windows

package system

import (
	"errors"
	"os/exec"
	"syscall"
)

// wasTerminatedBySignal reports whether err is a child process exit caused by an OS signal.
func wasTerminatedBySignal(err error) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ProcessState == nil {
		return false
	}
	ws, ok := exitErr.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled()
}

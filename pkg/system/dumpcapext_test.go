// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

//go:build !windows

package system

import (
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWasTerminatedBySignal(t *testing.T) {
	sigErr := exec.Command("sh", "-c", "kill -TERM $$").Run()
	require.Error(t, sigErr)
	require.True(t, wasTerminatedBySignal(sigErr))

	exitErr := exec.Command("sh", "-c", "exit 1").Run()
	require.Error(t, exitErr)
	require.False(t, wasTerminatedBySignal(exitErr))
	require.False(t, wasTerminatedBySignal(nil))
}

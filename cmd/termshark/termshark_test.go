// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/stretchr/testify/require"
)

func TestDebugListenAddrDefaultsToLoopback(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "profiles"), 0o755))
	require.NoError(t, profiles.Use("default"))
	require.NoError(t, profiles.ReadDefaultConfig(dir))

	require.Equal(t, "127.0.0.1:6060", debugListenAddr())

	require.NoError(t, profiles.SetConfErr("main.debug-addr", "127.0.0.1:7070"))
	require.Equal(t, "127.0.0.1:7070", debugListenAddr())
}

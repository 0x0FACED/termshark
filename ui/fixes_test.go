// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package ui

import (
	"path/filepath"
	"testing"

	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/gcla/gowid/gwtest"
	"github.com/gcla/gowid/widgets/holder"
	"github.com/gcla/gowid/widgets/text"
	"github.com/stretchr/testify/require"
)

func TestSetCommandFixes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))

	oldAppView := appView
	appView = holder.New(text.New(""))
	DarkMode = true
	t.Cleanup(func() {
		appView = oldAppView
		DarkMode = false
		profiles.DeleteConf("main.disable-shark-fin")
		profiles.DeleteConf("main.copy-command-timeout")
	})

	cmd := setCommand{}
	require.NoError(t, cmd.Run(gwtest.D, "set", "disable-shark-fin", "false"))
	require.False(t, profiles.ConfBool("main.disable-shark-fin", true))

	require.NoError(t, cmd.Run(gwtest.D, "set", "disable-shark-fin", "true"))
	require.True(t, profiles.ConfBool("main.disable-shark-fin", false))

	require.NoError(t, cmd.Run(gwtest.D, "set", "copy-command-timeout", "12"))
	require.Equal(t, 12, profiles.ConfInt("main.copy-command-timeout", 0))

	require.NoError(t, cmd.Run(gwtest.D, "set", "copy-timeout", "7"))
	require.Equal(t, 7, profiles.ConfInt("main.copy-command-timeout", 0))
}

func TestClearMarksHandler(t *testing.T) {
	oldLastJump := lastJumpPos
	oldMarks := make(map[rune]termshark.JumpPos, len(marksMap))
	for k, v := range marksMap {
		oldMarks[k] = v
	}
	t.Cleanup(func() {
		lastJumpPos = oldLastJump
		for k := range marksMap {
			delete(marksMap, k)
		}
		for k, v := range oldMarks {
			marksMap[k] = v
		}
	})

	marksMap['a'] = termshark.JumpPos{Pos: 42}
	lastJumpPos = 42

	var h ClearMarksHandler
	h.OnClear(pcap.NoneCode, nil)
	require.Empty(t, marksMap)
	require.Equal(t, -1, lastJumpPos)

	marksMap['b'] = termshark.JumpPos{Pos: 99}
	lastJumpPos = 99
	h.OnNewSource(pcap.NoneCode, nil)
	require.Empty(t, marksMap)
	require.Equal(t, -1, lastJumpPos)
}

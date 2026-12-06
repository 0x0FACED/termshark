// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package pcap

import (
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/0x0FACED/termshark/v2/pkg/lifecycle"
	"github.com/stretchr/testify/require"
)

func TestCommandsDecodeAsAndProfileConsistency(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))

	prevProfile := profiles.ConfString("main.wireshark-profile", "")
	profiles.SetConf("main.wireshark-profile", "custom-ws-prof")
	t.Cleanup(func() {
		if prevProfile == "" {
			profiles.DeleteConf("main.wireshark-profile")
		} else {
			profiles.SetConf("main.wireshark-profile", prevProfile)
		}
	})

	cmds := MakeCommands(
		[]string{"tcp.port==443,telnet"},
		[]string{"-n"},
		nil,
		nil,
		false,
	)

	for name, cmd := range map[string]*Command{
		"psml": cmds.Psml("sample.pcap", "telnet").(*Command),
		"pdml": cmds.Pdml("sample.pcap", "telnet").(*Command),
		"pcap": cmds.Pcap("sample.pcap", "telnet").(*Command),
	} {
		args := cmd.Cmd.Args
		require.Contains(t, args, "-d", "%s missing -d", name)
		require.Contains(t, args, "tcp.port==443,telnet", "%s missing decode-as spec", name)
		require.Contains(t, args, "-C", "%s missing -C", name)
		require.Contains(t, args, "custom-ws-prof", "%s missing wireshark profile", name)
	}
}

func TestCommandStartFailureClosesSummaryPipe(t *testing.T) {
	tr := lifecycle.New()
	cmd := &Command{
		Cmd:     exec.Command(filepath.Join(t.TempDir(), "does-not-exist")),
		Tracker: tr,
	}

	require.Error(t, cmd.Start())
	require.True(t, tr.WaitTimeout(time.Second), "summary reader goroutine must exit when Start fails")
}

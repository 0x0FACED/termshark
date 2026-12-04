// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package pcap

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPacketSources(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "tmp.pcap")
	require.NoError(t, os.WriteFile(tmp, []byte("x"), 0644))

	fs := FileSource{Filename: "a.pcap"}
	ts := TemporaryFileSource{FileSource: FileSource{Filename: tmp}}
	is := InterfaceSource{Iface: "eth0"}
	fifo := FifoSource{Filename: "in.fifo"}
	pipe := PipeSource{Descriptor: "stdin", Fd: -1}

	require.True(t, fs.IsFile())
	require.False(t, fs.IsInterface() || fs.IsFifo() || fs.IsPipe())
	require.True(t, CanRestart(fs))
	require.Equal(t, "a.pcap", UIName(fs))

	require.True(t, ts.IsFile())
	require.NoError(t, ts.Remove())
	_, err := os.Stat(tmp)
	require.True(t, os.IsNotExist(err))

	require.True(t, is.IsInterface())
	require.True(t, CanRestart(is))
	require.Equal(t, "eth0", UIName(is))

	require.True(t, fifo.IsFifo())
	require.False(t, CanRestart(fifo))

	require.True(t, pipe.IsPipe())
	require.False(t, CanRestart(pipe))
	require.Equal(t, "<stdin>", UIName(pipe))

	all := []IPacketSource{fs, is, fifo, pipe}
	require.Equal(t, []IPacketSource{fs}, FileSystemSources(all))
	require.Equal(t, []string{"a.pcap", "eth0", "in.fifo", "stdin"}, SourcesNames(all))
	require.Equal(t, "a.pcap + eth0 + in.fifo + stdin", SourcesString(all))
}

// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package pcap

import (
	"bytes"
	"encoding/xml"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPdmlCompressionRoundTripAndCorruptNoPanic(t *testing.T) {
	orig := PdmlPacket{
		XMLName: xml.Name{Local: "packet"},
		Content: []byte(`<proto name="frame"><field name="frame.number" show="1"/></proto>`),
	}

	gz := GzipPdmlPacket(orig)
	require.Equal(t, orig.Content, gz.Packet().Content)
	require.Equal(t, orig.Content, gz.Packet().Content, "repeated decode must preserve buffer")

	sn := SnappyPdmlPacket(orig)
	require.Equal(t, orig.Content, sn.Packet().Content)
	require.Equal(t, orig.Content, sn.Packet().Content, "repeated decode must preserve buffer")

	badGz := GzippedPdmlPacket{Data: *bytes.NewBufferString("not-gzip")}
	require.Empty(t, badGz.Packet().Content)

	badSn := SnappiedPdmlPacket{Data: *bytes.NewBufferString("not-snappy")}
	require.Empty(t, badSn.Packet().Content)
}

func TestAppendHexdumpLineBytes(t *testing.T) {
	var dst []byte
	require.True(t, appendHexdumpLineBytes([]byte("0000  30 fd 38 d2 76 12 e8 de  27 19 de 6c 08 00 45 00   0.8.v...'..l..E.\n"), &dst))
	require.Equal(t, []byte{0x30, 0xfd, 0x38, 0xd2, 0x76, 0x12, 0xe8, 0xde, 0x27, 0x19, 0xde, 0x6c, 0x08, 0x00, 0x45, 0x00}, dst)

	// Short trailing line with single byte and ASCII preview (`ab cd` in ASCII must not be parsed!).
	dst = dst[:0]
	require.True(t, appendHexdumpLineBytes([]byte("0080  64                                                ab cd \n"), &dst))
	require.Equal(t, []byte{0x64}, dst)

	// Synthetic line with single space separator.
	dst = dst[:0]
	require.True(t, appendHexdumpLineBytes([]byte("0000 45 00 00 28\n"), &dst))
	require.Equal(t, []byte{0x45, 0x00, 0x00, 0x28}, dst)

	// Blank packet separator line.
	require.False(t, appendHexdumpLineBytes([]byte("\n"), &dst))
	require.False(t, appendHexdumpLineBytes([]byte("not-hex\n"), &dst))
}

func BenchmarkSnappyPdmlRoundTrip(b *testing.B) {
	pkt := PdmlPacket{
		XMLName: xml.Name{Local: "packet"},
		Content: bytes.Repeat([]byte(`<proto name="tcp"><field name="tcp.port" show="443"/></proto>`), 25),
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		c := SnappyPdmlPacket(pkt)
		_ = c.Packet()
	}
}

func BenchmarkAppendHexdumpLineBytes(b *testing.B) {
	line := []byte("0000  30 fd 38 d2 76 12 e8 de  27 19 de 6c 08 00 45 00   0.8.v...'..l..E.\n")
	var dst []byte
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dst = dst[:0]
		_ = appendHexdumpLineBytes(line, &dst)
	}
}

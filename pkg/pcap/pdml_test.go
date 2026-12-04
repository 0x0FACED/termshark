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

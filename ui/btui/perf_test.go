// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/pdmltree"
	"github.com/0x0FACED/termshark/v2/pkg/streams"
)

func makeLargePacketTable(n int) PacketTable {
	rows := make([][]string, n)
	frames := make([]int, n)
	colors := make([]pcap.PacketColors, n)
	for i := 0; i < n; i++ {
		rows[i] = []string{
			fmt.Sprintf("%.6f", float64(i)*0.001),
			fmt.Sprintf("10.0.%d.%d", (i>>8)&0xff, i&0xff),
			"10.0.0.1",
			"TCP",
			"1420",
			fmt.Sprintf("443 -> 52000 [ACK] Seq=%d Ack=%d Win=65535", i*100, i*50),
		}
		frames[i] = i + 1
		colors[i] = pcap.PacketColors{FG: "#ffffff", BG: "#1c2430"}
	}
	return PacketTable{
		Headers:   []string{"Time", "Source", "Dest", "Proto", "Len", "Info"},
		Rows:      rows,
		FrameNums: frames,
		Colors:    colors,
		SortCol:   -1,
	}
}

func BenchmarkPacketTableRender10K(b *testing.B) {
	tbl := makeLargePacketTable(10000)
	pal := DefaultTheme(true)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tbl.Selected = (i * 17) % 10000
		_ = tbl.RenderThemed(120, 24, true, true, pal, false, -1, -1)
	}
}

func BenchmarkPacketTableSort10K(b *testing.B) {
	tbl := makeLargePacketTable(10000)
	tbl.ActiveCol = 5
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tbl.ToggleSort(24)
	}
}

func BenchmarkTreeFlattenAndRender(b *testing.B) {
	var sb strings.Builder
	sb.WriteString(`<packet>`)
	for p := 0; p < 6; p++ {
		sb.WriteString(fmt.Sprintf(`<proto name="proto%d" showname="Protocol %d" size="20" pos="%d">`, p, p, p*20))
		for f := 0; f < 15; f++ {
			sb.WriteString(fmt.Sprintf(`<field name="proto%d.f%d" showname="Field %d: %d" size="1" pos="%d" show="%d"/>`, p, f, f, f*10, p*20+f, f))
		}
		sb.WriteString(`</proto>`)
	}
	sb.WriteString(`</packet>`)
	pkt := pdmltree.DecodePacket([]byte(sb.String()))
	for _, ch := range pkt.Children_ {
		ch.Expanded = true
	}

	pane := NewTreePane()
	pane.SetPacket(pkt)
	pal := DefaultTheme(true)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pane.SetPacket(pkt)
		_ = pane.RenderThemed(100, 20, true, pal, false, 0)
	}
}

func BenchmarkHexRender1500Bytes(b *testing.B) {
	data := make([]byte, 1500)
	for i := range data {
		data[i] = byte(i)
	}
	pane := NewHexPane()
	pane.SetPacket(data, []pdmltree.HexLayer{
		{Start: 0, End: 14, Kind: pdmltree.HexLayerProto},
		{Start: 14, End: 34, Kind: pdmltree.HexLayerProto},
		{Start: 24, End: 28, Kind: pdmltree.HexLayerField},
	}, 20)
	pal := DefaultTheme(true)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pane.RenderThemed(100, 20, true, pal, false, 0)
	}
}

type benchChunk struct {
	dir  streams.Direction
	data []byte
}

func (c benchChunk) Direction() streams.Direction { return c.dir }
func (c benchChunk) StreamData() []byte           { return c.data }

func BenchmarkStreamView10KChunksRender(b *testing.B) {
	sv := NewStreamView()
	for i := 0; i < 10000; i++ {
		dir := streams.Client
		if i%2 == 1 {
			dir = streams.Server
		}
		sv.AddChunk(benchChunk{
			dir:  dir,
			data: []byte(fmt.Sprintf("HTTP/1.1 200 OK chunk=%05d Content-Length: 123\r\n", i)),
		})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sv.SelectedChunk = (i * 13) % 10000
		_ = sv.Render(110, 24)
	}
}

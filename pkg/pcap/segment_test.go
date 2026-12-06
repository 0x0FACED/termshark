// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package pcap

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func makeTestPcapNGBlock(blockType uint32, body []byte) []byte {
	pad := (4 - (len(body) % 4)) % 4
	totalLen := uint32(12 + len(body) + pad)
	out := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(out[0:4], blockType)
	binary.LittleEndian.PutUint32(out[4:8], totalLen)
	copy(out[8:8+len(body)], body)
	binary.LittleEndian.PutUint32(out[totalLen-4:totalLen], totalLen)
	return out
}

func makeTestPcapNGSHB() []byte {
	body := make([]byte, 16)
	binary.LittleEndian.PutUint32(body[0:4], pcapngByteOrderMagic)
	binary.LittleEndian.PutUint16(body[4:6], 1)
	binary.LittleEndian.PutUint16(body[6:8], 0)
	binary.LittleEndian.PutUint64(body[8:16], ^uint64(0))
	return makeTestPcapNGBlock(pcapngSHBType, body)
}

func makeTestClassicPcapHeader() []byte {
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 65535)
	binary.LittleEndian.PutUint32(hdr[20:24], 1)
	return hdr
}

func makeTestClassicPcapPacket(payload []byte) []byte {
	rec := make([]byte, 16+len(payload))
	binary.LittleEndian.PutUint32(rec[8:12], uint32(len(payload)))
	binary.LittleEndian.PutUint32(rec[12:16], uint32(len(payload)))
	copy(rec[16:], payload)
	return rec
}

func TestExtractCompleteChunkPcapNGHandlesPartialBlocks(t *testing.T) {
	shb := makeTestPcapNGSHB()
	epb := makeTestPcapNGBlock(0x00000006, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	full := append(append([]byte(nil), shb...), epb...)

	var skipped, bigEndian bool
	splitAt := len(shb) + 10
	consumed, fwd, ok := extractCompleteChunk(full[:splitAt], captureFormatPcapNG, &skipped, &bigEndian)
	require.True(t, ok)
	require.Equal(t, len(shb), consumed)
	require.Equal(t, shb, fwd)

	// Feed remaining bytes of partial block plus leftover from previous call.
	rem := append(append([]byte(nil), full[consumed:splitAt]...), full[splitAt:]...)
	consumed2, fwd2, ok2 := extractCompleteChunk(rem, captureFormatPcapNG, &skipped, &bigEndian)
	require.True(t, ok2)
	require.Equal(t, len(epb), consumed2)
	require.Equal(t, epb, fwd2)
}

func TestSegmentForwarderAppendsClassicPcapWithoutDuplicateHeader(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "main.pcap")
	src := filepath.Join(dir, "seg.pcap")

	pkt1 := makeTestClassicPcapPacket([]byte{0xaa, 0xbb, 0xcc, 0xdd})
	pkt2 := makeTestClassicPcapPacket([]byte{0x11, 0x22, 0x33})
	initial := append(makeTestClassicPcapHeader(), pkt1...)
	require.NoError(t, os.WriteFile(dst, initial, 0o644))

	fwd, err := startSegmentForwarder(context.Background(), dst, src)
	require.NoError(t, err)

	segData := append(makeTestClassicPcapHeader(), pkt2...)
	// Write header + partial packet first, then rest of packet.
	require.NoError(t, os.WriteFile(src, segData[:24+8], 0o644))
	time.Sleep(60 * time.Millisecond)

	f, err := os.OpenFile(src, os.O_WRONLY|os.O_APPEND, 0o644)
	require.NoError(t, err)
	_, err = f.Write(segData[24+8:])
	require.NoError(t, err)
	require.NoError(t, f.Close())

	time.Sleep(60 * time.Millisecond)
	forwarded := fwd.StopAndFlush()
	require.Equal(t, int64(len(pkt2)), forwarded)

	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	require.Equal(t, append(initial, pkt2...), got)
	_, statErr := os.Stat(src)
	require.True(t, os.IsNotExist(statErr))
}

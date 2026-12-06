// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/pkg/format"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/streams"
)

//======================================================================

type StreamFormat int

const (
	StreamAscii StreamFormat = iota
	StreamHex
	StreamRaw
)

func (f StreamFormat) String() string {
	switch f {
	case StreamHex:
		return "Hex"
	case StreamRaw:
		return "Raw"
	default:
		return "ASCII"
	}
}

type StreamDirectionFilter int

const (
	StreamEntire StreamDirectionFilter = iota
	StreamClientOnly
	StreamServerOnly
)

func (d StreamDirectionFilter) String(hdr streams.FollowHeader) string {
	switch d {
	case StreamClientOnly:
		if hdr.Node0 != "" {
			return fmt.Sprintf("Client (%s)", hdr.Node0)
		}
		return "Client only"
	case StreamServerOnly:
		if hdr.Node1 != "" {
			return fmt.Sprintf("Server (%s)", hdr.Node1)
		}
		return "Server only"
	default:
		if hdr.Node0 != "" && hdr.Node1 != "" {
			return fmt.Sprintf("Entire (%s ↔ %s)", hdr.Node0, hdr.Node1)
		}
		return "Entire conversation"
	}
}

type streamHeaderMsg struct {
	gen    uint64
	header streams.FollowHeader
}

type streamChunkMsg struct {
	gen   uint64
	chunk streams.Chunk
}

type streamPayloadPktMsg struct {
	gen uint64
	pkt int
}

type streamEndMsg struct {
	gen     uint64
	success bool
}

type streamIndexEndMsg struct {
	gen     uint64
	success bool
}

type streamErrorMsg struct {
	gen uint64
	err error
}

type streamHandlers struct {
	gen  uint64
	emit func(tea.Msg)
}

var _ streams.HeaderHandler = (*streamHandlers)(nil)
var _ streams.ChunkHandler = (*streamHandlers)(nil)
var _ streams.IndexerCallbacks = (*streamHandlers)(nil)
var _ pcap.BeginHandler = (*streamHandlers)(nil)
var _ pcap.EndHandler = (*streamHandlers)(nil)
var _ pcap.ErrorHandler = (*streamHandlers)(nil)

func (h *streamHandlers) OnStreamHeader(hdr streams.FollowHeader) {
	h.emit(streamHeaderMsg{gen: h.gen, header: hdr})
}

func (h *streamHandlers) OnStreamChunk(chunk streams.Chunk) {
	h.emit(streamChunkMsg{gen: h.gen, chunk: chunk})
}

func (h *streamHandlers) TrackPayloadPacket(pkt int) {
	h.emit(streamPayloadPktMsg{gen: h.gen, pkt: pkt})
}

func (h *streamHandlers) AfterIndexEnd(success bool) {
	h.emit(streamIndexEndMsg{gen: h.gen, success: success})
}

func (h *streamHandlers) BeforeBegin(pcap.HandlerCode) {}

func (h *streamHandlers) AfterEnd(code pcap.HandlerCode) {
	if code&pcap.StreamCode != 0 {
		h.emit(streamEndMsg{gen: h.gen, success: true})
	}
}

func (h *streamHandlers) OnError(code pcap.HandlerCode, err error) {
	if code&pcap.StreamCode != 0 {
		h.emit(streamErrorMsg{gen: h.gen, err: err})
	}
}

type streamKey struct {
	pcap  string
	mod   time.Time
	proto string
	idx   int
}

type streamChunkItem struct {
	EntireIdx int
	Chunk     streams.Chunk
}

// StreamView manages TCP/UDP follow-stream reassembly and chunk navigation.
type StreamView struct {
	Gen        uint64
	Loader     *streams.Loader
	Proto      string
	StreamIdx  int
	PcapFile   string
	CachedKey  streamKey
	Header     streams.FollowHeader
	Chunks     []streams.Chunk
	PktIndices []int

	Format        StreamFormat
	DirFilter     StreamDirectionFilter
	SelectedChunk int
	OffsetLine    int

	ClientPkts  int
	ClientBytes int
	ServerPkts  int
	ServerBytes int
	Turns       int
	hasPrevTurn bool
	lastTurn    streams.Direction

	ReassemblyDone bool
	IndexerDone    bool
	ErrorText      string
}

func NewStreamView() StreamView {
	return StreamView{
		Format: StreamAscii,
	}
}

func (v *StreamView) ResetCache() {
	v.Stop()
	v.Gen++
	v.CachedKey = streamKey{}
	v.Chunks = nil
	v.PktIndices = nil
	v.SelectedChunk = 0
	v.OffsetLine = 0
	v.ErrorText = ""
}

func (v *StreamView) Stop() {
	if v.Loader != nil {
		if !v.ReassemblyDone || !v.IndexerDone {
			v.Loader.StopLoad()
			v.Gen++
		}
		v.Loader = nil
	}
}

func (v *StreamView) StartOrShow(pcapFile, proto string, idx int, cmds streams.LoaderCmds, runner *Runner, parentLoader *pcap.ParentLoader) string {
	if pcapFile == "" {
		return "No pcap loaded."
	}
	var mod time.Time
	if fi, err := os.Stat(pcapFile); err == nil {
		mod = fi.ModTime()
	}
	key := streamKey{pcap: pcapFile, mod: mod, proto: proto, idx: idx}
	if v.CachedKey == key && v.ReassemblyDone && len(v.Chunks) > 0 {
		v.ErrorText = ""
		return ""
	}

	v.Stop()
	v.Gen++
	v.PcapFile = pcapFile
	v.Proto = proto
	v.StreamIdx = idx
	v.CachedKey = key
	v.Header = streams.FollowHeader{}
	v.Chunks = nil
	v.PktIndices = nil
	v.SelectedChunk = 0
	v.OffsetLine = 0
	v.ClientPkts = 0
	v.ClientBytes = 0
	v.ServerPkts = 0
	v.ServerBytes = 0
	v.Turns = 0
	v.hasPrevTurn = false
	v.ReassemblyDone = false
	v.IndexerDone = false
	v.ErrorText = ""

	if cmds == nil {
		cmds = streams.MakeCommands()
	}
	v.Loader = streams.NewLoader(cmds, parentLoader.Context(), parentLoader.Tracker())
	v.Loader.StartLoad(pcapFile, proto, idx, runner, &streamHandlers{
		gen:  v.Gen,
		emit: runner.emit,
	})
	return ""
}

func (v *StreamView) AddChunk(ch streams.Chunk) {
	if ch == nil {
		return
	}
	v.Chunks = append(v.Chunks, ch)
	n := len(ch.StreamData())
	if ch.Direction() == streams.Client {
		v.ClientPkts++
		v.ClientBytes += n
	} else {
		v.ServerPkts++
		v.ServerBytes += n
	}
	if !v.hasPrevTurn || v.lastTurn != ch.Direction() {
		v.Turns++
		v.hasPrevTurn = true
		v.lastTurn = ch.Direction()
	}
}

func (v *StreamView) visibleChunks() []streamChunkItem {
	items := make([]streamChunkItem, 0, len(v.Chunks))
	for i, ch := range v.Chunks {
		switch v.DirFilter {
		case StreamClientOnly:
			if ch.Direction() != streams.Client {
				continue
			}
		case StreamServerOnly:
			if ch.Direction() != streams.Server {
				continue
			}
		}
		items = append(items, streamChunkItem{EntireIdx: i, Chunk: ch})
	}
	return items
}

func (v *StreamView) SelectedPayloadPacket() (int, bool) {
	items := v.visibleChunks()
	if v.SelectedChunk < 0 || v.SelectedChunk >= len(items) {
		return 0, false
	}
	eidx := items[v.SelectedChunk].EntireIdx
	if eidx < 0 || eidx >= len(v.PktIndices) {
		return 0, false
	}
	return v.PktIndices[eidx], true
}

func (v *StreamView) FilterExpression() string {
	return fmt.Sprintf("%s.stream eq %d", v.Proto, v.StreamIdx)
}

func (v *StreamView) FilterOutExpression() string {
	return fmt.Sprintf("!(%s.stream eq %d)", v.Proto, v.StreamIdx)
}

// StreamAction captures commands triggered by user keys inside StreamView.
type StreamAction struct {
	Close     bool
	JumpToRow int
	HasJump   bool
	FilterOut bool
}

func (v *StreamView) HandleKey(msg tea.KeyPressMsg, viewHeight int) StreamAction {
	items := v.visibleChunks()
	switch msg.String() {
	case "esc", "q":
		v.Stop()
		return StreamAction{Close: true}
	case "m":
		v.Format = (v.Format + 1) % 3
		v.OffsetLine = 0
	case "d":
		v.DirFilter = (v.DirFilter + 1) % 3
		v.SelectedChunk = 0
		v.OffsetLine = 0
	case "up", "k":
		if v.SelectedChunk > 0 {
			v.SelectedChunk--
		}
	case "down", "j":
		if v.SelectedChunk+1 < len(items) {
			v.SelectedChunk++
		}
	case "pgup", "ctrl+u":
		v.OffsetLine = max(0, v.OffsetLine-max(1, viewHeight/2))
		if v.SelectedChunk > 0 {
			v.SelectedChunk = max(0, v.SelectedChunk-3)
		}
	case "pgdown", "ctrl+d":
		v.OffsetLine += max(1, viewHeight/2)
		if len(items) > 0 {
			v.SelectedChunk = min(len(items)-1, v.SelectedChunk+3)
		}
	case "g", "home":
		v.SelectedChunk = 0
		v.OffsetLine = 0
	case "G", "end":
		if len(items) > 0 {
			v.SelectedChunk = len(items) - 1
		}
	case "enter":
		if pktRow, ok := v.SelectedPayloadPacket(); ok {
			v.Stop()
			return StreamAction{Close: true, JumpToRow: pktRow, HasJump: true}
		}
	case "o":
		v.Stop()
		return StreamAction{Close: true, FilterOut: true}
	}
	return StreamAction{}
}

func (v *StreamView) chunkLineCount(ch streams.Chunk) int {
	data := ch.StreamData()
	switch v.Format {
	case StreamHex:
		if len(data) == 0 {
			return 1
		}
		return (len(data) + 15) / 16
	case StreamRaw:
		return 1
	default:
		trimmed := bytes.TrimRight(data, "\n")
		if len(trimmed) == 0 {
			return 1
		}
		return bytes.Count(trimmed, []byte{'\n'}) + 1
	}
}

func (v *StreamView) formatChunkLines(ch streams.Chunk) []string {
	var body string
	switch v.Format {
	case StreamHex:
		body = format.HexDump(ch.StreamData())
	case StreamRaw:
		body = format.MakeHexStream(ch.StreamData())
	default:
		body = format.MakePrintableStringWithNewlines(ch.StreamData())
	}
	body = strings.TrimRight(body, "\n")
	if body == "" {
		return []string{"(empty payload)"}
	}
	return strings.Split(body, "\n")
}

func (v *StreamView) Render(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	if v.ErrorText != "" {
		return renderMessageLines(fmt.Sprintf("Error following stream:\n%s", v.ErrorText), width, height)
	}
	if !v.ReassemblyDone && len(v.Chunks) == 0 {
		return renderMessageLines(fmt.Sprintf("Reassembling %s stream %d...", strings.ToUpper(v.Proto), v.StreamIdx), width, height)
	}

	status := "done"
	if !v.ReassemblyDone || !v.IndexerDone {
		status = "loading..."
	}
	summaryLine := fmt.Sprintf("%s stream %d | %s | Format:%s | Client:%dp/%dB Server:%dp/%dB Turns:%d [%s]",
		strings.ToUpper(v.Proto), v.StreamIdx, v.DirFilter.String(v.Header), v.Format.String(),
		v.ClientPkts, v.ClientBytes, v.ServerPkts, v.ServerBytes, v.Turns, status)
	summaryStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("252")).Background(lipgloss.Color("236")).MaxWidth(width).Inline(true)

	lines := make([]string, 0, height)
	lines = append(lines, summaryStyle.Render(padRightPlain(summaryLine, width)))
	bodyH := max(1, height-1)

	items := v.visibleChunks()
	if len(items) == 0 {
		msgLines := strings.Split(renderMessageLines("No stream payload data.", width, bodyH), "\n")
		lines = append(lines, msgLines...)
		return strings.Join(lines[:min(height, len(lines))], "\n")
	}

	if v.SelectedChunk < 0 {
		v.SelectedChunk = 0
	}
	if v.SelectedChunk >= len(items) {
		v.SelectedChunk = len(items) - 1
	}

	// Pass 1: count virtual lines per chunk without formatting/styling offscreen chunks.
	totalLines := 0
	selStartLine, selEndLine := 0, 0
	for ci, item := range items {
		cnt := v.chunkLineCount(item.Chunk)
		if ci == v.SelectedChunk {
			selStartLine = totalLines
			selEndLine = totalLines + cnt - 1
		}
		totalLines += cnt
	}

	if selStartLine < v.OffsetLine {
		v.OffsetLine = selStartLine
	}
	if selEndLine >= v.OffsetLine+bodyH {
		v.OffsetLine = selEndLine - bodyH + 1
	}
	maxOff := max(0, totalLines-bodyH)
	if v.OffsetLine > maxOff {
		v.OffsetLine = maxOff
	}
	if v.OffsetLine < 0 {
		v.OffsetLine = 0
	}

	viewStart := v.OffsetLine
	viewEnd := min(totalLines, v.OffsetLine+bodyH)

	clientStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("117"))
	serverStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("212"))
	selectedStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("39")).MaxWidth(width).Inline(true)

	// Pass 2: format and style only chunks intersecting [viewStart, viewEnd).
	curLine := 0
	for ci, item := range items {
		cnt := v.chunkLineCount(item.Chunk)
		chunkEnd := curLine + cnt
		if chunkEnd <= viewStart {
			curLine = chunkEnd
			continue
		}
		if curLine >= viewEnd {
			break
		}

		dirTag := "C>"
		st := clientStyle
		if item.Chunk.Direction() == streams.Server {
			dirTag = "S<"
			st = serverStyle
		}
		rawLines := v.formatChunkLines(item.Chunk)
		for li, rl := range rawLines {
			absLine := curLine + li
			if absLine < viewStart || absLine >= viewEnd {
				continue
			}
			prefix := "   "
			if li == 0 {
				prefix = dirTag + " "
			}
			txt := truncatePlain(prefix+rl, width)
			if ci == v.SelectedChunk {
				txt = selectedStyle.Render(padRightPlain(txt, width))
			} else {
				txt = st.Render(txt)
			}
			lines = append(lines, txt)
		}
		curLine = chunkEnd
	}

	for len(lines) < height {
		lines = append(lines, "")
	}
	return strings.Join(lines[:height], "\n")
}

// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"os"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/pkg/capinfo"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
)

//======================================================================

type capinfoDataMsg struct {
	gen     uint64
	pcap    string
	data    string
	modTime time.Time
}

type capinfoEndMsg struct {
	gen     uint64
	success bool
}

type capinfoErrorMsg struct {
	gen uint64
	err error
}

type capinfoHandlers struct {
	gen  uint64
	pcap string
	emit func(tea.Msg)
}

var _ capinfo.Callbacks = (*capinfoHandlers)(nil)
var _ pcap.BeginHandler = (*capinfoHandlers)(nil)
var _ pcap.EndHandler = (*capinfoHandlers)(nil)
var _ pcap.ErrorHandler = (*capinfoHandlers)(nil)

func (h *capinfoHandlers) OnCapinfoData(data string) {
	var modTime time.Time
	if fi, err := os.Stat(h.pcap); err == nil {
		modTime = fi.ModTime()
	}
	h.emit(capinfoDataMsg{
		gen:     h.gen,
		pcap:    h.pcap,
		data:    strings.ReplaceAll(data, "\r\n", "\n"),
		modTime: modTime,
	})
}

func (h *capinfoHandlers) AfterCapinfoEnd(success bool) {
	h.emit(capinfoEndMsg{gen: h.gen, success: success})
}

func (h *capinfoHandlers) BeforeBegin(pcap.HandlerCode) {}
func (h *capinfoHandlers) AfterEnd(pcap.HandlerCode)    {}
func (h *capinfoHandlers) OnError(_ pcap.HandlerCode, err error) {
	h.emit(capinfoErrorMsg{gen: h.gen, err: err})
}

// CapinfoView displays `capinfos` output in a scrollable Bubble Tea view.
type CapinfoView struct {
	Gen        uint64
	Loader     *capinfo.Loader
	PcapFile   string
	CachedFile string
	CachedMod  time.Time
	Lines      []string
	Offset     int
	Loading    bool
	ErrorText  string
}

func NewCapinfoView() CapinfoView {
	return CapinfoView{}
}

func (v *CapinfoView) ResetCache() {
	v.Stop()
	v.Gen++
	v.CachedFile = ""
	v.CachedMod = time.Time{}
	v.Lines = nil
	v.Offset = 0
	v.Loading = false
	v.ErrorText = ""
}

func (v *CapinfoView) Stop() {
	if v.Loader != nil {
		if v.Loading {
			v.Loader.StopLoad()
			v.Loading = false
			v.Gen++
		}
		v.Loader = nil
	}
}

func (v *CapinfoView) StartOrShow(pcapFile string, cmds capinfo.LoaderCmds, runner *Runner, parentLoader *pcap.ParentLoader) string {
	if pcapFile == "" {
		return "No pcap loaded."
	}
	fi, err := os.Stat(pcapFile)
	if err == nil && v.CachedFile == pcapFile && !v.CachedMod.Before(fi.ModTime()) && len(v.Lines) > 0 {
		v.Offset = 0
		v.ErrorText = ""
		return ""
	}

	v.Stop()
	v.Gen++
	v.PcapFile = pcapFile
	v.Lines = nil
	v.Offset = 0
	v.Loading = true
	v.ErrorText = ""

	if cmds == nil {
		cmds = capinfo.MakeCommands()
	}
	v.Loader = capinfo.NewLoader(cmds, parentLoader.Context(), parentLoader.Tracker())
	v.Loader.StartLoad(pcapFile, runner, &capinfoHandlers{
		gen:  v.Gen,
		pcap: pcapFile,
		emit: runner.emit,
	})
	return ""
}

func (v *CapinfoView) HandleKey(msg tea.KeyPressMsg, viewHeight int) (closeView bool) {
	switch msg.String() {
	case "esc", "q":
		v.Stop()
		return true
	case "up", "k":
		v.scroll(-1, viewHeight)
	case "down", "j":
		v.scroll(1, viewHeight)
	case "pgup", "ctrl+u":
		v.scroll(-max(1, viewHeight/2), viewHeight)
	case "pgdown", "ctrl+d":
		v.scroll(max(1, viewHeight/2), viewHeight)
	case "g", "home":
		v.Offset = 0
	case "G", "end":
		v.Offset = max(0, len(v.Lines)-viewHeight)
	}
	return false
}

func (v *CapinfoView) scroll(delta int, viewHeight int) {
	v.Offset += delta
	maxOff := len(v.Lines) - viewHeight
	if maxOff < 0 {
		maxOff = 0
	}
	if v.Offset > maxOff {
		v.Offset = maxOff
	}
	if v.Offset < 0 {
		v.Offset = 0
	}
}

func (v *CapinfoView) Render(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	if v.ErrorText != "" {
		return renderMessageLines(fmt.Sprintf("Error running capinfos:\n%s", v.ErrorText), width, height)
	}
	if v.Loading {
		return renderMessageLines(fmt.Sprintf("Loading capinfos for %s...", v.PcapFile), width, height)
	}
	if len(v.Lines) == 0 {
		return renderMessageLines("No capture statistics available.", width, height)
	}

	v.scroll(0, height)
	end := v.Offset + height
	if end > len(v.Lines) {
		end = len(v.Lines)
	}

	out := make([]string, 0, height)
	style := lipgloss.NewStyle().MaxWidth(width).Inline(true)
	for i := v.Offset; i < end; i++ {
		out = append(out, style.Render(truncatePlain(v.Lines[i], width)))
	}
	for len(out) < height {
		out = append(out, "")
	}
	return strings.Join(out, "\n")
}

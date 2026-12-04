// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"context"
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/pkg/capinfo"
	"github.com/0x0FACED/termshark/v2/pkg/convs"
	"github.com/0x0FACED/termshark/v2/pkg/fields"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/pdmltree"
	"github.com/0x0FACED/termshark/v2/pkg/streams"
)

//======================================================================

type ActivePane int

const (
	PaneList ActivePane = iota
	PaneTree
	PaneHex
	PaneFilter
	PaneSearch
)

type ActiveOverlay int

const (
	OverlayNone ActiveOverlay = iota
	OverlayCapinfo
	OverlayConvs
	OverlayStream
)

type tickMsg struct{}

type startInitialLoadMsg struct{}

// RunOptions configures a Bubble Tea frontend session.
type RunOptions struct {
	SourceLabel   string
	PcapFile      string
	IfaceSources  []pcap.IPacketSource
	CaptureFilter string
	DisplayFilter string
	IfaceTmpFile  string
	AutoScroll    bool
	UseColors     bool
	WarmFields    bool
	Cmds          pcap.ILoaderCmds
	Opts          pcap.Options
	Loader        *pcap.PacketLoader
	OpsChan       <-chan func()
	Validator     fields.IValidator
	Completer     fields.IPrefixCompleter
	CapinfoCmds   capinfo.ILoaderCmds
	ConvsCmds     convs.ILoaderCmds
	StreamCmds    streams.ILoaderCmds
}

// Model is the Bubble Tea v2 model for termshark's workspace and analysis overlays.
type Model struct {
	opts RunOptions

	ctx      context.Context
	cancel   context.CancelFunc
	runner   *Runner
	handlers *loaderHandlers
	Loader   *pcap.PacketLoader

	Filter FilterBar
	Search SearchBar
	Table  PacketTable
	Tree   TreePane
	Hex    HexPane

	Overlay          ActiveOverlay
	Capinfo          CapinfoView
	Convs            ConvsView
	Stream           StreamView
	streamPrevFilter string

	ActivePane ActivePane
	Width      int
	Height     int

	psmlLoading        bool
	pdmlLoading        bool
	ifaceLoading       bool
	wasLoadingAnything bool
	captureStopped     bool
	tickArmed          bool
	opsListening       bool
	pendingOps         []func()
	cacheReqs          []pcap.LoadPcapSlice

	loadedRow      int // PSML load row index (not visual row)
	loadedPdmlDone bool
	loadedPcapDone bool

	SourceLabel string
	StatusText  string
	ErrorText   string
}

// NewModel builds an initialized Bubble Tea model for the given options.
func NewModel(parentCtx context.Context, opts RunOptions) *Model {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	runner := newRunner(ctx)

	loader := opts.Loader
	if loader == nil {
		cmds := opts.Cmds
		if cmds == nil {
			cmds = pcap.PcapCmds
		}
		loader = &pcap.PacketLoader{
			ParentLoader: pcap.NewPcapLoader(cmds, runner, opts.Opts),
		}
	}

	srcLabel := opts.SourceLabel
	if srcLabel == "" {
		if opts.PcapFile != "" {
			srcLabel = opts.PcapFile
		} else if len(opts.IfaceSources) > 0 {
			srcLabel = pcap.SourcesString(opts.IfaceSources)
		}
	}

	m := &Model{
		opts:        opts,
		ctx:         ctx,
		cancel:      cancel,
		runner:      runner,
		Loader:      loader,
		Filter:      NewFilterBar(opts.DisplayFilter, opts.Validator, opts.Completer),
		Search:      NewSearchBar(),
		Table:       NewPacketTable(opts.AutoScroll),
		Tree:        NewTreePane(),
		Hex:         NewHexPane(),
		Capinfo:     NewCapinfoView(),
		Convs:       NewConvsView(),
		Stream:      NewStreamView(),
		ActivePane:  PaneList,
		Width:       100,
		Height:      32,
		loadedRow:   -1,
		SourceLabel: srcLabel,
		StatusText:  "Starting capture loader...",
	}
	m.handlers = &loaderHandlers{emit: runner.emit}
	if opts.OpsChan == nil {
		m.opts.OpsChan = pcap.OpsChan
	}
	return m
}

// Runner returns the UI-free pcap.IMainRunner wired into this model.
func (m *Model) Runner() *Runner {
	return m.runner
}

// Handlers returns the loader callback receiver wired into this model.
func (m *Model) Handlers() *loaderHandlers {
	return m.handlers
}

// Close cancels pending background callbacks, validators, and shuts down all loaders.
func (m *Model) Close() {
	m.Capinfo.Stop()
	m.Convs.Stop()
	m.Stream.Stop()
	if m.Filter.Validator != nil {
		_, _ = m.Filter.Validator.Kill()
	}
	if m.cancel != nil {
		m.cancel()
	}
	if m.Loader != nil && m.Loader.ParentLoader != nil {
		m.Loader.CloseMain()
	}
}

func (m *Model) Init() tea.Cmd {
	cmds := []tea.Cmd{
		waitEventCmd(m.ctx, m.runner.events),
		m.startInitialLoadCmd(),
	}
	if m.opts.WarmFields {
		if tf, ok := m.Filter.Completer.(*fields.TSharkFields); ok {
			cmds = append(cmds, func() tea.Msg {
				_ = tf.Init()
				return nil
			})
		}
	}
	if cmd := m.maybeListenOps(); cmd != nil {
		cmds = append(cmds, cmd)
	}
	return tea.Batch(cmds...)
}

func (m *Model) startInitialLoadCmd() tea.Cmd {
	if m.opts.PcapFile == "" && len(m.opts.IfaceSources) == 0 {
		return nil
	}
	return func() tea.Msg {
		return startInitialLoadMsg{}
	}
}

func (m *Model) runInitialLoad() tea.Cmd {
	if m.opts.PcapFile != "" {
		pcapFile := m.opts.PcapFile
		displayFilter := m.opts.DisplayFilter
		return func() tea.Msg {
			m.Loader.LoadPcap(pcapFile, displayFilter, m.handlers)
			return nil
		}
	}
	if len(m.opts.IfaceSources) > 0 {
		if err := m.Loader.LoadInterfaces(
			m.opts.IfaceSources,
			m.opts.CaptureFilter,
			m.opts.DisplayFilter,
			m.opts.IfaceTmpFile,
			m.handlers,
		); err != nil {
			m.handleLoaderEvent(loaderEventMsg{kind: eventError, code: pcap.IfaceCode, err: err})
		}
	}
	return nil
}

func (m *Model) applyFilterCmd(expr string) tea.Cmd {
	if m.Loader == nil || m.Loader.ParentLoader == nil || m.Loader.Empty() {
		return nil
	}
	m.Filter.Applied = expr
	m.ErrorText = ""
	m.StatusText = fmt.Sprintf("Applying filter %q...", expr)
	if expr == "" {
		m.StatusText = "Clearing filter..."
	}
	return func() tea.Msg {
		m.Loader.Reload(expr, m.handlers)
		return nil
	}
}

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case startInitialLoadMsg:
		if cmd := m.runInitialLoad(); cmd != nil {
			cmds = append(cmds, cmd)
		}

	case tea.WindowSizeMsg:
		m.Width = msg.Width
		m.Height = msg.Height
		listH, treeH, hexH := m.paneBodyHeights()
		m.Table.EnsureVisible(listH)
		m.Tree.EnsureVisible(treeH)
		m.Hex.EnsureVisible(hexH)

	case runFuncMsg:
		msg.fn()
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case loaderEventMsg:
		m.handleLoaderEvent(msg)
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case opFuncMsg:
		m.opsListening = false
		m.pendingOps = append(m.pendingOps, msg.fn)

	case filterDebounceMsg:
		if cmd := m.Filter.HandleDebounce(msg); cmd != nil {
			cmds = append(cmds, cmd)
		}

	case filterValidatedMsg:
		submitNow, errText := m.Filter.HandleValidation(msg)
		if errText != "" {
			m.ErrorText = errText
		}
		if submitNow {
			if m.ActivePane == PaneFilter {
				m.ActivePane = PaneList
			}
			if cmd := m.applyFilterCmd(m.Filter.Text); cmd != nil {
				cmds = append(cmds, cmd)
			}
		}

	case filterCompletionsMsg:
		m.Filter.HandleCompletions(msg)

	case capinfoDataMsg:
		if msg.gen == m.Capinfo.Gen {
			m.Capinfo.CachedFile = msg.pcap
			m.Capinfo.CachedMod = msg.modTime
			m.Capinfo.Lines = strings.Split(strings.TrimRight(msg.data, "\n"), "\n")
			m.Capinfo.Loading = false
		}
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case capinfoEndMsg:
		if msg.gen == m.Capinfo.Gen {
			m.Capinfo.Loading = false
		}
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case capinfoErrorMsg:
		if msg.gen == m.Capinfo.Gen {
			m.Capinfo.Loading = false
			m.Capinfo.ErrorText = formatLoaderError(msg.err)
		}
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case convsDataMsg:
		if msg.gen == m.Convs.Gen {
			m.Convs.SetSections(convs.ParseConversations(msg.data))
		}
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case convsEndMsg:
		if msg.gen == m.Convs.Gen {
			m.Convs.Loading = false
		}
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case convsErrorMsg:
		if msg.gen == m.Convs.Gen {
			m.Convs.Loading = false
			m.Convs.ErrorText = formatLoaderError(msg.err)
		}
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case streamHeaderMsg:
		if msg.gen == m.Stream.Gen {
			m.Stream.Header = msg.header
		}
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case streamChunkMsg:
		if msg.gen == m.Stream.Gen {
			m.Stream.AddChunk(msg.chunk)
		}
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case streamPayloadPktMsg:
		if msg.gen == m.Stream.Gen {
			m.Stream.PktIndices = append(m.Stream.PktIndices, msg.pkt)
		}
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case streamEndMsg:
		if msg.gen == m.Stream.Gen {
			m.Stream.ReassemblyDone = true
		}
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case streamIndexEndMsg:
		if msg.gen == m.Stream.Gen {
			m.Stream.IndexerDone = true
		}
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case streamErrorMsg:
		if msg.gen == m.Stream.Gen {
			m.Stream.ReassemblyDone = true
			m.Stream.IndexerDone = true
			m.Stream.ErrorText = formatLoaderError(msg.err)
		}
		cmds = append(cmds, waitEventCmd(m.ctx, m.runner.events))

	case tickMsg:
		m.tickArmed = false
		m.syncFromLoader()

	case tea.ResumeMsg:
		m.syncFromLoader()

	case tea.KeyPressMsg:
		quit, keyCmd := m.handleKey(msg)
		if keyCmd != nil {
			cmds = append(cmds, keyCmd)
		}
		if quit {
			return m, keyCmd
		}
	}

	m.flushPendingOps()
	m.processPdmlRequests()
	m.checkPipeTransition()

	if cmd := m.maybeListenOps(); cmd != nil {
		cmds = append(cmds, cmd)
	}
	if cmd := m.maybeArmTick(); cmd != nil {
		cmds = append(cmds, cmd)
	}

	if len(cmds) == 0 {
		return m, nil
	}
	return m, tea.Batch(cmds...)
}

func (m *Model) handleLoaderEvent(ev loaderEventMsg) {
	switch ev.kind {
	case eventClear:
		m.Table.Clear("Loading packets...")
		m.Tree.Clear("Loading packet structure...")
		m.Hex.Clear("Loading packet bytes...")
		m.loadedRow = -1
		m.loadedPdmlDone = false
		m.loadedPcapDone = false
		m.captureStopped = false
		m.cacheReqs = m.cacheReqs[:0]
		m.ErrorText = ""
		m.StatusText = "Cleared"
		if m.Loader != nil && m.Loader.ParentLoader != nil {
			m.Filter.SetInitialText(m.Loader.DisplayFilter())
		}

	case eventNewSource:
		if m.Loader != nil && len(m.Loader.PacketSources()) > 0 {
			m.SourceLabel = pcap.SourcesString(m.Loader.PacketSources())
		}
		m.captureStopped = false
		m.Capinfo.ResetCache()
		m.Convs.ResetCache()
		m.Stream.ResetCache()
		m.Overlay = OverlayNone
		m.StatusText = "Loading source..."

	case eventBegin:
		if ev.code&pcap.PsmlCode != 0 {
			m.psmlLoading = true
			m.captureStopped = false
			if m.isInterfaceSource() {
				m.StatusText = "Capturing packets..."
			} else {
				m.StatusText = "Loading packets..."
			}
		}
		if ev.code&pcap.PdmlCode != 0 {
			m.pdmlLoading = true
		}
		if ev.code&pcap.IfaceCode != 0 {
			m.ifaceLoading = true
			m.StatusText = "Capturing packets..."
		}

	case eventPsmlHeader:
		m.syncFromLoader()
		m.StatusText = fmt.Sprintf("Loaded %d packets", len(m.Table.Rows))

	case eventEnd:
		if ev.code&pcap.PsmlCode != 0 {
			m.psmlLoading = false
		}
		if ev.code&pcap.PdmlCode != 0 {
			m.pdmlLoading = false
		}
		if ev.code&pcap.IfaceCode != 0 {
			m.ifaceLoading = false
		}
		m.syncFromLoader()
		if !m.psmlLoading && !m.ifaceLoading {
			if m.Loader != nil && m.Loader.ParentLoader != nil && m.Loader.LoadWasCancelled() {
				m.captureStopped = true
			}
			if m.captureStopped {
				m.StatusText = fmt.Sprintf("Capture stopped (%d packets)", len(m.Table.Rows))
				if len(m.Table.Rows) == 0 {
					m.Tree.Clear("Capture stopped (no packets).")
					m.Hex.Clear("Capture stopped (no packets).")
				}
			} else if len(m.Table.Rows) == 0 {
				m.StatusText = "No packets loaded"
				m.Tree.Clear("No packets loaded.")
				m.Hex.Clear("No packets loaded.")
			} else {
				m.StatusText = fmt.Sprintf("Ready (%d packets)", len(m.Table.Rows))
			}
		}

	case eventError:
		if ev.code&pcap.PsmlCode != 0 {
			m.psmlLoading = false
		}
		if ev.code&pcap.PdmlCode != 0 {
			m.pdmlLoading = false
		}
		if ev.code&pcap.IfaceCode != 0 {
			m.ifaceLoading = false
		}
		m.ErrorText = formatLoaderError(ev.err)
		if ev.code&pcap.PdmlCode != 0 {
			m.Tree.Message = "Error loading PDML details."
			m.Hex.Message = "Error loading packet bytes."
		}
	}
}

func (m *Model) syncFromLoader() {
	listH, _, _ := m.paneBodyHeights()
	m.Table.SyncFromLoader(m.Loader, listH)
	m.syncSelectedDetails()
}

func (m *Model) syncSelectedDetails() {
	if len(m.Table.Rows) == 0 || m.Loader == nil || m.Loader.PsmlLoader == nil || m.Loader.PdmlLoader == nil {
		return
	}
	origRow := m.Table.OriginalRow(m.Table.Selected)
	if origRow < 0 {
		return
	}
	_, treeH, hexH := m.paneBodyHeights()

	pktsPerLoad := m.Loader.PacketsPerLoad()
	if pktsPerLoad <= 0 {
		pktsPerLoad = 1000
	}
	batchKey := (origRow / pktsPerLoad) * pktsPerLoad
	idx := origRow % pktsPerLoad

	m.Loader.PdmlLoader.Lock()
	entry, ok := m.Loader.CacheAt(batchKey)
	havePdmlNow := ok && idx < len(entry.Pdml)
	havePcapNow := ok && idx < len(entry.Pcap)
	if !ok || (!entry.Complete() && (!havePdmlNow || !havePcapNow)) {
		m.requestSliceForRow(origRow)
	}

	if !ok {
		m.Loader.PdmlLoader.Unlock()
		if m.loadedRow != origRow {
			m.loadedRow = origRow
			m.loadedPdmlDone = false
			m.loadedPcapDone = false
			m.Tree.Clear("Loading packet structure...")
			m.Hex.Clear("Loading packet bytes...")
		}
		return
	}

	pdmlChanged := m.loadedRow != origRow || (!m.loadedPdmlDone && havePdmlNow)
	pcapChanged := m.loadedRow != origRow || (!m.loadedPcapDone && havePcapNow)

	var pdmlData []byte
	var pdmlErr error
	hasPdml := false
	if pdmlChanged && havePdmlNow {
		pdmlData, pdmlErr = xml.Marshal(entry.Pdml[idx].Packet())
		hasPdml = true
	}

	var rawHex []byte
	hasHex := false
	if pcapChanged && havePcapNow {
		rawHex = append([]byte(nil), entry.Pcap[idx]...)
		hasHex = true
	}
	m.Loader.PdmlLoader.Unlock()

	if pdmlChanged {
		if pdmlErr != nil {
			m.Tree.Clear(fmt.Sprintf("Error decoding packet structure: %v", pdmlErr))
			m.loadedPdmlDone = true
		} else if hasPdml {
			treeModel := pdmltree.DecodePacket(pdmlData)
			m.Tree.SetPacket(treeModel)
			m.Tree.EnsureVisible(treeH)
			m.loadedPdmlDone = true
		} else {
			m.Tree.Clear("Loading packet structure...")
		}
	}

	if pcapChanged {
		if hasHex {
			m.Hex.SetPacket(rawHex, m.Tree.CurrentLayers(), hexH)
			m.loadedPcapDone = true
		} else {
			m.Hex.Clear("Loading packet bytes...")
		}
	} else if pdmlChanged && m.loadedPcapDone {
		m.Hex.SetLayers(m.Tree.CurrentLayers(), true, hexH)
	}

	m.loadedRow = origRow
}

func (m *Model) requestSliceForRow(row int) {
	if m.Loader == nil || m.Loader.PsmlLoader == nil {
		return
	}
	pktsPerLoad := m.Loader.PacketsPerLoad()
	if pktsPerLoad <= 0 {
		pktsPerLoad = 1000
	}
	base := (row / pktsPerLoad) * pktsPerLoad
	rowMod := row % pktsPerLoad

	neighbor := base - pktsPerLoad
	if rowMod > pktsPerLoad/2 {
		neighbor = base + pktsPerLoad
	}
	if neighbor < 0 {
		neighbor = 0
	}

	m.cacheReqs = m.cacheReqs[:0]
	m.cacheReqs = append(m.cacheReqs, pcap.LoadPcapSlice{
		Row:           base,
		CancelCurrent: true,
	})
	if neighbor != base {
		m.cacheReqs = append(m.cacheReqs, pcap.LoadPcapSlice{
			Row: neighbor,
		})
	}
}

func (m *Model) processPdmlRequests() {
	if len(m.cacheReqs) == 0 || m.Loader == nil || m.Loader.ParentLoader == nil || m.Loader.PdmlLoader == nil {
		return
	}
	if m.Loader.PdmlLoader.IsLoading() {
		return
	}
	m.cacheReqs = pcap.ProcessPdmlRequests(m.cacheReqs, m.Loader.ParentLoader, m.Loader.PdmlLoader, m.handlers)
}

func (m *Model) flushPendingOps() {
	if len(m.pendingOps) == 0 || m.isLoaderBusy() {
		return
	}
	fn := m.pendingOps[0]
	m.pendingOps = m.pendingOps[1:]
	fn()
}

func (m *Model) isLoaderBusy() bool {
	if m.Loader == nil || m.Loader.ParentLoader == nil {
		return false
	}
	return (m.Loader.PdmlLoader != nil && m.Loader.PdmlLoader.IsLoading()) ||
		(m.Loader.PsmlLoader != nil && m.Loader.PsmlLoader.IsLoading())
}

func (m *Model) maybeListenOps() tea.Cmd {
	if m.opsListening || m.isLoaderBusy() {
		return nil
	}
	m.opsListening = true
	return waitOpsCmd(m.ctx, m.opts.OpsChan)
}

func (m *Model) maybeArmTick() tea.Cmd {
	if m.tickArmed {
		return nil
	}
	if !m.psmlLoading && !m.pdmlLoading && !m.ifaceLoading &&
		(m.Loader == nil || m.Loader.ParentLoader == nil || !m.Loader.LoadingAnything()) {
		return nil
	}
	m.tickArmed = true
	return tea.Tick(200*time.Millisecond, func(time.Time) tea.Msg {
		return tickMsg{}
	})
}

func (m *Model) handleKey(msg tea.KeyPressMsg) (bool, tea.Cmd) {
	key := msg.String()
	listH, treeH, hexH := m.paneBodyHeights()

	if key == "ctrl+z" {
		return false, tea.Suspend
	}
	if key == "ctrl+c" {
		if m.Overlay != OverlayNone {
			m.Capinfo.Stop()
			m.Convs.Stop()
			m.Stream.Stop()
			m.Overlay = OverlayNone
			return false, nil
		}
		if m.isCapturingOrLoading() {
			m.stopCapture()
			return false, nil
		}
		m.Close()
		return true, tea.Quit
	}

	if m.Overlay != OverlayNone {
		return false, m.handleOverlayKey(msg)
	}

	if key == "ctrl+f" {
		m.Search.Toggle(m.ActivePane)
		if m.Search.Open {
			m.ActivePane = PaneSearch
		} else {
			m.ActivePane = PaneList
		}
		return false, nil
	}

	if m.ActivePane == PaneFilter {
		cmd, applyNow, blur, errText := m.Filter.HandleKey(msg)
		if errText != "" {
			m.ErrorText = errText
		}
		if blur {
			m.ActivePane = PaneList
		}
		if applyNow {
			if reloadCmd := m.applyFilterCmd(m.Filter.Text); reloadCmd != nil {
				return false, tea.Batch(cmd, reloadCmd)
			}
		}
		return false, cmd
	}

	if m.ActivePane == PaneSearch {
		execNow, closeBar := m.Search.HandleKey(msg)
		if closeBar {
			m.ActivePane = PaneList
		}
		if execNow {
			m.runSearch(true)
		}
		return false, nil
	}

	switch key {
	case "q":
		m.Close()
		return true, tea.Quit
	case "esc":
		m.ErrorText = ""
		return false, nil
	case "x", "ctrl+e":
		if m.isCapturingOrLoading() {
			m.stopCapture()
		}
		return false, nil
	case "c":
		return false, m.clearCaptureCmd()
	case "R":
		return false, m.restartCaptureCmd()
	case "I":
		m.openCapinfoOverlay()
		return false, nil
	case "V":
		m.openConvsOverlay()
		return false, nil
	case "F":
		return false, m.openStreamOverlayCmd()
	case "/":
		m.ActivePane = PaneFilter
		m.Filter.Cursor = len(m.Filter.Text)
		return false, nil
	case "n":
		if m.Search.Query != "" {
			m.runSearch(true)
		}
		return false, nil
	case "N":
		if m.Search.Query != "" {
			m.runSearch(false)
		}
		return false, nil
	case "tab":
		m.ActivePane = (m.ActivePane + 1) % 3
		return false, nil
	case "shift+tab":
		m.ActivePane = (m.ActivePane + 2) % 3
		return false, nil
	case "1":
		m.ActivePane = PaneList
		return false, nil
	case "2":
		m.ActivePane = PaneTree
		return false, nil
	case "3":
		m.ActivePane = PaneHex
		return false, nil
	}

	switch m.ActivePane {
	case PaneList:
		changed := false
		switch key {
		case "up", "k":
			changed = m.Table.Move(-1, listH)
		case "down", "j":
			changed = m.Table.Move(1, listH)
		case "<", "[":
			m.Table.MoveColumn(-1)
		case ">", "]":
			m.Table.MoveColumn(1)
		case "s":
			m.Table.ToggleSort(listH)
			m.syncSelectedDetails()
		case "a":
			if m.Table.ToggleAutoScroll(listH) {
				m.syncSelectedDetails()
			}
		case "pgup", "ctrl+u":
			step := listH / 2
			if step < 1 {
				step = 1
			}
			changed = m.Table.Move(-step, listH)
		case "pgdown", "ctrl+d":
			step := listH / 2
			if step < 1 {
				step = 1
			}
			changed = m.Table.Move(step, listH)
		case "g", "home":
			changed = m.Table.GotoTop(listH)
		case "G", "end":
			changed = m.Table.GotoBottom(listH)
		}
		if changed {
			m.syncSelectedDetails()
		}

	case PaneTree:
		changed := false
		switch key {
		case "up", "k":
			changed = m.Tree.Move(-1, treeH)
		case "down", "j":
			changed = m.Tree.Move(1, treeH)
		case "pgup", "ctrl+u":
			step := treeH / 2
			if step < 1 {
				step = 1
			}
			changed = m.Tree.Move(-step, treeH)
		case "pgdown", "ctrl+d":
			step := treeH / 2
			if step < 1 {
				step = 1
			}
			changed = m.Tree.Move(step, treeH)
		case "right", "l":
			changed = m.Tree.ExpandOrRight(treeH)
		case "left", "h":
			changed = m.Tree.CollapseOrLeft(treeH)
		case "enter", "space":
			changed = m.Tree.ToggleCurrent(treeH)
		case "g", "home":
			changed = m.Tree.GotoTop(treeH)
		case "G", "end":
			changed = m.Tree.GotoBottom(treeH)
		}
		if changed {
			m.Hex.SetLayers(m.Tree.CurrentLayers(), true, hexH)
		}

	case PaneHex:
		changed := false
		switch key {
		case "left", "h":
			changed = m.Hex.MoveByte(-1, hexH)
		case "right", "l":
			changed = m.Hex.MoveByte(1, hexH)
		case "up", "k":
			changed = m.Hex.MoveByte(-hexBytesPerLine, hexH)
		case "down", "j":
			changed = m.Hex.MoveByte(hexBytesPerLine, hexH)
		case "pgup", "ctrl+u":
			step := (hexH / 2) * hexBytesPerLine
			if step < hexBytesPerLine {
				step = hexBytesPerLine
			}
			changed = m.Hex.MoveByte(-step, hexH)
		case "pgdown", "ctrl+d":
			step := (hexH / 2) * hexBytesPerLine
			if step < hexBytesPerLine {
				step = hexBytesPerLine
			}
			changed = m.Hex.MoveByte(step, hexH)
		case "0", "home":
			changed = m.Hex.GotoLineStart(hexH)
		case "$", "end":
			changed = m.Hex.GotoLineEnd(hexH)
		case "g":
			changed = m.Hex.GotoTop(hexH)
		case "G":
			changed = m.Hex.GotoBottom(hexH)
		}
		if changed {
			m.Tree.SelectByteOffset(m.Hex.Cursor, treeH)
			m.Hex.SetLayers(m.Tree.CurrentLayers(), false, hexH)
		}
	}

	return false, nil
}

func (m *Model) runSearch(forward bool) {
	var startPath []int
	if row, ok := m.Tree.Selected(); ok {
		startPath = row.IndexPath
	}
	hit, ok := findSearchMatch(
		m.Search.Query,
		m.Search.Target,
		forward,
		&m.Table,
		m.Loader,
		startPath,
		m.Hex.Cursor,
	)
	if !ok {
		m.StatusText = fmt.Sprintf("No match for %q (%s)", m.Search.Query, m.Search.Target.String())
		return
	}

	listH, treeH, hexH := m.paneBodyHeights()
	m.Table.SelectVisualRow(hit.VisualRow, listH)
	m.syncSelectedDetails()

	if len(hit.TreePath) > 0 {
		m.Tree.SelectIndexPath(hit.TreePath, treeH)
		m.Hex.SetLayers(m.Tree.CurrentLayers(), true, hexH)
		m.ActivePane = PaneTree
	} else if hit.BytePos >= 0 {
		m.Hex.JumpToByte(hit.BytePos, hexH)
		m.Tree.SelectByteOffset(m.Hex.Cursor, treeH)
		m.Hex.SetLayers(m.Tree.CurrentLayers(), false, hexH)
		m.ActivePane = PaneHex
	} else {
		m.ActivePane = PaneList
	}
	m.StatusText = fmt.Sprintf("Match %q at frame %d", m.Search.Query, m.Table.SelectedFrame())
}

func (m *Model) extraTopLines() int {
	extra := 1 // FilterBar always occupies 1 line
	if m.ActivePane == PaneFilter && len(m.Filter.Completions) > 0 {
		extra++
	}
	if m.Search.Open {
		extra++
	}
	return extra
}

// paneBodyHeights splits available terminal height across List, Tree, and Hex panes,
// reserving header, footer, filter/search lines, and 2 border lines per pane.
func (m *Model) paneBodyHeights() (int, int, int) {
	avail := m.Height - 8 - m.extraTopLines()
	if avail < 6 {
		return 2, 2, 2
	}
	listH := avail * 40 / 100
	treeH := avail * 35 / 100
	if listH < 3 {
		listH = 3
	}
	if treeH < 2 {
		treeH = 2
	}
	hexH := avail - listH - treeH
	if hexH < 2 {
		hexH = 2
		if listH > 3 {
			listH--
		} else if treeH > 2 {
			treeH--
		}
	}
	return listH, treeH, hexH
}

func (m *Model) View() tea.View {
	w := m.Width
	if w < 20 {
		w = 20
	}
	innerW := w - 2
	if innerW < 10 {
		innerW = 10
	}
	listH, treeH, hexH := m.paneBodyHeights()

	rows := []string{
		m.renderHeader(w),
		m.Filter.Render(w, m.ActivePane == PaneFilter),
	}
	if m.ActivePane == PaneFilter && len(m.Filter.Completions) > 0 {
		rows = append(rows, m.Filter.RenderCompletions(w))
	}
	if m.Search.Open && m.Overlay == OverlayNone {
		rows = append(rows, m.Search.Render(w))
	}
	switch m.Overlay {
	case OverlayCapinfo:
		bodyH := m.overlayBodyHeight()
		rows = append(rows, m.renderBox("Capture File Properties (capinfos)", m.Capinfo.Render(innerW, bodyH), w, bodyH, true))
	case OverlayConvs:
		bodyH := m.overlayBodyHeight()
		rows = append(rows, m.renderBox("Conversations", m.Convs.Render(innerW, bodyH), w, bodyH, true))
	case OverlayStream:
		bodyH := m.overlayBodyHeight()
		title := fmt.Sprintf("Follow %s Stream %d", strings.ToUpper(m.Stream.Proto), m.Stream.StreamIdx)
		rows = append(rows, m.renderBox(title, m.Stream.Render(innerW, bodyH), w, bodyH, true))
	default:
		rows = append(rows,
			m.renderBox("[1] Packet List", m.Table.Render(innerW, listH, m.ActivePane == PaneList, m.opts.UseColors), w, listH, m.ActivePane == PaneList),
			m.renderBox("[2] Packet Structure", m.Tree.Render(innerW, treeH, m.ActivePane == PaneTree), w, treeH, m.ActivePane == PaneTree),
			m.renderBox("[3] Packet Bytes", m.Hex.Render(innerW, hexH, m.ActivePane == PaneHex), w, hexH, m.ActivePane == PaneHex),
		)
	}
	rows = append(rows, m.renderFooter(w))

	v := tea.NewView(lipgloss.JoinVertical(lipgloss.Left, rows...))
	v.AltScreen = true
	return v
}

func (m *Model) renderBox(title, body string, totalW, bodyH int, focused bool) string {
	borderColor := lipgloss.Color("240")
	titleStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("248"))
	if focused {
		borderColor = lipgloss.Color("39")
		titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	}

	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(borderColor).
		Width(totalW).
		Height(bodyH + 2).
		Render(body)

	lines := strings.Split(box, "\n")
	if len(lines) > 0 && totalW > 6 {
		renderedTitle := " " + title + " "
		fillLen := totalW - 3 - len(renderedTitle)
		if fillLen >= 1 {
			borderStyle := lipgloss.NewStyle().Foreground(borderColor)
			lines[0] = borderStyle.Render("╭─") +
				titleStyle.Render(renderedTitle) +
				borderStyle.Render(strings.Repeat("─", fillLen)+"╮")
		}
	}
	return strings.Join(lines, "\n")
}

func (m *Model) renderHeader(width int) string {
	parts := []string{"termshark (bubbletea)"}
	if m.SourceLabel != "" {
		parts = append(parts, m.SourceLabel)
	}
	if m.Filter.Applied != "" {
		parts = append(parts, fmt.Sprintf("filter:%s", m.Filter.Applied))
	}
	if len(m.Table.Rows) > 0 {
		parts = append(parts, fmt.Sprintf("pkt %d/%d", m.Table.Selected+1, len(m.Table.Rows)))
	}
	if m.Table.AutoScroll && m.isInterfaceSource() {
		parts = append(parts, "[AUTO]")
	}
	switch {
	case m.ifaceLoading || (m.Loader != nil && m.Loader.ParentLoader != nil && m.Loader.InterfaceLoader.IsLoading()):
		parts = append(parts, "[capturing]")
	case m.psmlLoading || m.pdmlLoading:
		parts = append(parts, "[loading]")
	case m.captureStopped:
		parts = append(parts, "[stopped]")
	}
	text := padRightPlain(strings.Join(parts, " | "), width)
	return lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("15")).
		Background(lipgloss.Color("24")).
		MaxWidth(width).
		Inline(true).
		Render(text)
}

func (m *Model) renderFooter(width int) string {
	if m.ErrorText != "" {
		msg := padRightPlain("ERR (Esc to clear): "+strings.ReplaceAll(m.ErrorText, "\n", " "), width)
		return lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("15")).
			Background(lipgloss.Color("160")).
			MaxWidth(width).
			Inline(true).
			Render(msg)
	}

	var help string
	switch m.Overlay {
	case OverlayCapinfo:
		help = "j/k/PgUp/PgDn/g/G: scroll | Esc/q: back"
	case OverlayConvs:
		help = "1-5/Tab: proto | j/k: row | </> s: sort | Enter/a/b: filter | p: prepare | t/n: toggle | Esc/q: back"
	case OverlayStream:
		help = "m: ASCII/Hex/Raw | d: dir | j/k: chunk | Enter: jump packet | o: filter out | Esc/q: back"
	default:
		help = "/: filter | I/V/F: capinfo/convs/stream | x/c/R: capture | Ctrl+F: search | q: quit"
	}
	if m.StatusText != "" && m.Overlay == OverlayNone {
		help = m.StatusText + " | " + help
	}
	return lipgloss.NewStyle().
		Foreground(lipgloss.Color("250")).
		Background(lipgloss.Color("235")).
		MaxWidth(width).
		Inline(true).
		Render(padRightPlain(help, width))
}

func (m *Model) isInterfaceSource() bool {
	if len(m.opts.IfaceSources) > 0 {
		return true
	}
	if m.Loader != nil && m.Loader.ParentLoader != nil {
		for _, psrc := range m.Loader.PacketSources() {
			if psrc != nil && !psrc.IsFile() {
				return true
			}
		}
	}
	return false
}

func (m *Model) isCapturingOrLoading() bool {
	if m.psmlLoading || m.ifaceLoading {
		return true
	}
	if m.Loader == nil || m.Loader.ParentLoader == nil {
		return false
	}
	return (m.Loader.PsmlLoader != nil && m.Loader.PsmlLoader.IsLoading()) ||
		(m.Loader.InterfaceLoader != nil && m.Loader.InterfaceLoader.IsLoading())
}

func (m *Model) stopCapture() {
	if m.Loader == nil || m.Loader.ParentLoader == nil {
		return
	}
	m.captureStopped = true
	m.StatusText = "Stopping capture..."
	m.Loader.StopLoadPsmlAndIface(m.handlers)
}

func (m *Model) clearCaptureCmd() tea.Cmd {
	if m.Loader == nil || m.Loader.ParentLoader == nil || m.Loader.Empty() {
		return nil
	}
	m.ErrorText = ""
	m.StatusText = "Clearing..."
	return func() tea.Msg {
		m.Loader.ClearPcap(m.handlers)
		return nil
	}
}

func (m *Model) restartCaptureCmd() tea.Cmd {
	if m.Loader == nil || m.Loader.ParentLoader == nil || len(m.opts.IfaceSources) == 0 {
		return nil
	}
	for _, psrc := range m.opts.IfaceSources {
		if !pcap.CanRestart(psrc) {
			m.StatusText = "Cannot restart non-interface capture source"
			return nil
		}
	}
	m.ErrorText = ""
	m.captureStopped = false
	m.StatusText = "Restarting capture..."
	filterExpr := m.Filter.Applied
	return func() tea.Msg {
		m.Loader.RestartInterfaces(
			m.opts.IfaceSources,
			m.opts.CaptureFilter,
			filterExpr,
			m.opts.IfaceTmpFile,
			m.handlers,
		)
		return nil
	}
}

func (m *Model) checkPipeTransition() {
	if m.Loader == nil || m.Loader.ParentLoader == nil {
		m.wasLoadingAnything = false
		return
	}
	nowLoading := m.Loader.LoadingAnything()
	if nowLoading {
		if m.Loader.InterfaceLoader != nil && m.Loader.InterfaceLoader.IsLoading() {
			m.ifaceLoading = true
		}
	} else {
		m.ifaceLoading = false
		if m.wasLoadingAnything {
			m.Loader.TurnOffPipe()
			if m.captureStopped && len(m.Table.Rows) > 0 {
				m.StatusText = fmt.Sprintf("Capture stopped (%d packets)", len(m.Table.Rows))
			}
		}
	}
	m.wasLoadingAnything = nowLoading
}

func (m *Model) activePcapFile() string {
	if m.Loader == nil || m.Loader.ParentLoader == nil {
		return ""
	}
	if m.Loader.PdmlLoader != nil && m.Loader.PcapPdml != "" {
		return m.Loader.PcapPdml
	}
	return m.Loader.Pcap()
}

func (m *Model) overlayBodyHeight() int {
	// header (1) + filter (1..2) + box borders (2) + footer (1)
	extra := 1
	if m.ActivePane == PaneFilter && len(m.Filter.Completions) > 0 {
		extra++
	}
	h := m.Height - 4 - extra
	if h < 4 {
		return 4
	}
	return h
}

func (m *Model) openCapinfoOverlay() {
	pcapf := m.activePcapFile()
	if errMsg := m.Capinfo.StartOrShow(pcapf, m.opts.CapinfoCmds, m.runner, m.Loader.ParentLoader); errMsg != "" {
		m.ErrorText = errMsg
		return
	}
	m.Overlay = OverlayCapinfo
}

func (m *Model) openConvsOverlay() {
	pcapf := m.activePcapFile()
	if errMsg := m.Convs.StartOrShow(pcapf, m.Filter.Applied, m.opts.ConvsCmds, m.runner, m.Loader.ParentLoader); errMsg != "" {
		m.ErrorText = errMsg
		return
	}
	m.Overlay = OverlayConvs
}

func (m *Model) openStreamOverlayCmd() tea.Cmd {
	pcapf := m.activePcapFile()
	if pcapf == "" {
		m.ErrorText = "No pcap loaded."
		return nil
	}
	model := m.currentSelectedPdmlModel()
	if model == nil {
		m.ErrorText = "No packets available."
		return nil
	}

	proto := "tcp"
	streamIdx := model.TCPStreamIndex()
	if streamIdx.IsNone() {
		proto = "udp"
		streamIdx = model.UDPStreamIndex()
		if streamIdx.IsNone() {
			m.ErrorText = "Please select a TCP or UDP packet."
			return nil
		}
	}

	m.streamPrevFilter = m.Filter.Applied
	streamFilter := fmt.Sprintf("%s.stream eq %d", proto, streamIdx.Val())
	m.Filter.SetInitialText(streamFilter)

	if errMsg := m.Stream.StartOrShow(pcapf, proto, streamIdx.Val(), m.opts.StreamCmds, m.runner, m.Loader.ParentLoader); errMsg != "" {
		m.ErrorText = errMsg
		return nil
	}
	m.Overlay = OverlayStream
	return m.applyFilterCmd(streamFilter)
}

func (m *Model) currentSelectedPdmlModel() *pdmltree.Model {
	if m.Tree.Root != nil {
		return m.Tree.Root
	}
	if len(m.Table.Rows) == 0 || m.Loader == nil || m.Loader.PsmlLoader == nil || m.Loader.PdmlLoader == nil {
		return nil
	}
	origRow := m.Table.OriginalRow(m.Table.Selected)
	if origRow < 0 {
		return nil
	}
	pktsPerLoad := m.Loader.PacketsPerLoad()
	if pktsPerLoad <= 0 {
		pktsPerLoad = 1000
	}
	batchKey := (origRow / pktsPerLoad) * pktsPerLoad
	idx := origRow % pktsPerLoad

	m.Loader.PdmlLoader.Lock()
	entry, ok := m.Loader.CacheAt(batchKey)
	if !ok || idx >= len(entry.Pdml) {
		m.Loader.PdmlLoader.Unlock()
		return nil
	}
	raw, err := xml.Marshal(entry.Pdml[idx].Packet())
	m.Loader.PdmlLoader.Unlock()
	if err != nil {
		return nil
	}
	return pdmltree.DecodePacket(raw)
}

func (m *Model) handleOverlayKey(msg tea.KeyPressMsg) tea.Cmd {
	bodyH := m.overlayBodyHeight()
	switch m.Overlay {
	case OverlayCapinfo:
		if m.Capinfo.HandleKey(msg, bodyH) {
			m.Overlay = OverlayNone
		}
	case OverlayConvs:
		act := m.Convs.HandleKey(msg, bodyH)
		if act.Reload {
			m.Convs.Reload(m.activePcapFile(), m.Filter.Applied, m.opts.ConvsCmds, m.runner, m.Loader.ParentLoader)
			return nil
		}
		if act.Close {
			m.Overlay = OverlayNone
		}
		if act.Prepare {
			m.Filter.Text = act.FilterExpr
			m.Filter.Cursor = len(act.FilterExpr)
			m.Filter.Status = FilterValid
			m.ActivePane = PaneFilter
			m.StatusText = "Conversation filter prepared"
		} else if act.Apply {
			m.Filter.SetInitialText(act.FilterExpr)
			m.ActivePane = PaneList
			return m.applyFilterCmd(act.FilterExpr)
		}
	case OverlayStream:
		act := m.Stream.HandleKey(msg, bodyH)
		if act.Close {
			m.Overlay = OverlayNone
		}
		if act.HasJump {
			listH, _, _ := m.paneBodyHeights()
			if vis, ok := m.Table.VisualRowForOriginal(act.JumpToRow); ok {
				m.Table.SelectVisualRow(vis, listH)
				m.syncSelectedDetails()
				m.ActivePane = PaneList
			} else {
				m.StatusText = fmt.Sprintf("Packet %d not yet loaded in packet list", act.JumpToRow+1)
			}
		} else if act.FilterOut {
			outExpr := m.Stream.FilterOutExpression()
			if m.streamPrevFilter != "" {
				outExpr = fmt.Sprintf("(%s) && %s", m.streamPrevFilter, outExpr)
			}
			m.Filter.SetInitialText(outExpr)
			m.ActivePane = PaneList
			return m.applyFilterCmd(outExpr)
		}
	}
	return nil
}

// Run launches the experimental Bubble Tea v2 frontend until the user quits.
func Run(opts RunOptions) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	m := NewModel(ctx, opts)
	defer m.Close()

	p := tea.NewProgram(m)
	_, err := p.Run()
	return err
}

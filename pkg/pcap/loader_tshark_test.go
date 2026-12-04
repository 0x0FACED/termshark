// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source code is governed by the MIT license
// that can be found in the LICENSE file.

//go:build tshark
// +build tshark

package pcap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gcla/gowid"
	"github.com/0x0FACED/termshark/v2/pkg/summary"
	"github.com/stretchr/testify/require"
)

const tsharkTestTimeout = 15 * time.Second

var tsharkFixture = filepath.Join("testdata", "1.pcap")

func TestTSharkOfflineLoad(t *testing.T) {
	h := newTSharkTestLoader(t, Commands{Args: []string{"-n"}})

	load := newTSharkCallbacks(t, PsmlCode)
	h.LoadPcap(tsharkFixture, "", load, nil)
	h.pump(t, "unfiltered summaries", load.done, OpsChan)
	require.False(t, h.LoadingAnything())
	require.False(t, h.LoadWasCancelled())
	require.Equal(t, tsharkFixture, h.Pcap())
	require.Equal(t, 18, h.NumLoaded())
	requireTSharkSummary(t, h.PsmlData()[0], "1", "192.168.86.246", "52.20.230.126", "129")
	require.Equal(t, "18", h.PsmlData()[17][0])

	cache := h.loadDetails(t)
	require.Len(t, cache.Pdml, 18)
	require.Len(t, cache.Pcap, 18)
	requireTSharkFrame(t, cache, 0, "1", "129", "8931443893c43a4c271b5007a912ee728a4f430f9397385c9a2188df1374caba")

	// Sparse matches expose any mixup between the visible row and the original frame.
	const filter = "frame.number == 2 || frame.number == 7"
	load = newTSharkCallbacks(t, PsmlCode)
	h.Reload(filter, load, nil)
	h.pump(t, "filtered summaries", load.done, OpsChan)
	require.False(t, h.LoadingAnything())
	require.False(t, h.LoadWasCancelled())
	require.Equal(t, tsharkFixture, h.Pcap())
	require.Equal(t, filter, h.DisplayFilter())
	require.Equal(t, 2, h.NumLoaded())
	requireTSharkSummary(t, h.PsmlData()[0], "2", "52.20.230.126", "192.168.86.246", "103")
	requireTSharkSummary(t, h.PsmlData()[1], "7", "192.168.86.246", "239.255.255.250", "143")
	require.Equal(t, map[int]int{2: 0, 7: 1}, h.PacketNumberMap)
	require.Equal(t, map[int]int{0: 2, 2: 7}, h.PacketNumberOrder)
	_, cached := h.CacheAt(0)
	require.False(t, cached, "unfiltered packet details must not survive reload")

	cache = h.loadDetails(t)
	require.Len(t, cache.Pdml, 2)
	require.Len(t, cache.Pcap, 2)
	requireTSharkFrame(t, cache, 0, "2", "103", "e022a710823b2f9eee043296b85da35705cce9480bda2883e07dc0d453893cae")
	requireTSharkFrame(t, cache, 1, "7", "143", "2cc748c76914ea6b255c83d52ae834d0896567250995778828eb56cb4cf914cb")

	clear := newTSharkCallbacks(t, NoneCode)
	h.ClearPcap(clear)
	h.pump(t, "clear capture", clear.done, OpsChan)
	require.False(t, h.LoadingAnything())
	require.True(t, h.Empty())
	require.Empty(t, h.Pcap())
	require.Empty(t, h.DisplayFilter())
	require.Empty(t, h.PsmlHeaders())
	h.requireNoPackets(t)

	// An open capture with no matching frames is distinct from a cleared loader.
	load = newTSharkCallbacks(t, PsmlCode)
	h.LoadPcap(tsharkFixture, "frame.number == 999", load, nil)
	h.pump(t, "EOF with no matching packets", load.done, OpsChan)
	require.False(t, h.LoadingAnything())
	require.False(t, h.LoadWasCancelled())
	require.Equal(t, tsharkFixture, h.Pcap())
	h.requireNoPackets(t)
}

func TestTSharkDecodeAsMatchesPdmlAndBytes(t *testing.T) {
	h := newTSharkTestLoader(t, Commands{
		Args:     []string{"-n"},
		DecodeAs: []string{"tcp.port==443,telnet"},
	})

	load := newTSharkCallbacks(t, PsmlCode)
	h.LoadPcap(tsharkFixture, "telnet", load, nil)
	h.pump(t, "decode-as summaries", load.done, OpsChan)
	require.Greater(t, h.NumLoaded(), 0)

	cache := h.loadDetails(t)
	require.Equal(t, h.NumLoaded(), len(cache.Pdml))
	require.Equal(t, h.NumLoaded(), len(cache.Pcap))
	for i, pkt := range cache.Pcap {
		require.NotEmpty(t, pkt, "captured bytes missing for row %d", i)
	}
}

func TestTSharkFrameIdentityWithCustomColumns(t *testing.T) {
	tests := []struct {
		name   string
		format string
		rows   [][]string
	}{
		{
			name:   "no visible number column",
			format: `"Internal frame","%m","Source","%s"`,
			rows:   [][]string{{"52.20.230.126"}, {"192.168.86.246"}},
		},
		{
			name:   "number column moved",
			format: `"Internal frame","%m","Source","%s","No.","%m"`,
			rows:   [][]string{{"52.20.230.126", "2"}, {"192.168.86.246", "7"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Override the displayed columns in TShark without changing global profiles.
			h := newTSharkTestLoader(t, Commands{
				Args:     []string{"-n"},
				PsmlArgs: []string{"-o", "gui.column.format:" + tt.format},
			})
			load := newTSharkCallbacks(t, PsmlCode)
			h.LoadPcap(tsharkFixture, "frame.number == 2 || frame.number == 7", load, nil)
			h.pump(t, "custom column summaries", load.done, OpsChan)
			require.Equal(t, len(tt.rows), h.NumLoaded())
			for row, want := range []int{2, 7} {
				number, summary, ok := h.PacketAtRow(row)
				require.True(t, ok)
				require.Equal(t, want, number)
				require.Equal(t, tt.rows[row], summary)
			}

			cache := h.loadDetails(t)
			require.Len(t, cache.Pdml, 2)
			require.Len(t, cache.Pcap, 2)
			requireTSharkFrame(t, cache, 0, "2", "103", "e022a710823b2f9eee043296b85da35705cce9480bda2883e07dc0d453893cae")
			requireTSharkFrame(t, cache, 1, "7", "143", "2cc748c76914ea6b255c83d52ae834d0896567250995778828eb56cb4cf914cb")
		})
	}
}

func TestTSharkCancelOfflineSummaries(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	h := newTSharkTestLoader(t, gatedPsmlCommands{
		Commands: Commands{Args: []string{"-n"}},
		started:  started,
		release:  release,
	})
	var once sync.Once
	resume := func() { once.Do(func() { close(release) }) }
	t.Cleanup(resume)

	load := newTSharkCallbacks(t, PsmlCode)
	h.LoadPcap(tsharkFixture, "", load, nil)
	h.pump(t, "TShark summary process startup", started, OpsChan)
	require.True(t, h.LoadingAnything())
	h.StopLoadPsmlAndIface(load)
	resume()
	h.pump(t, "cancelled summary load", load.done, OpsChan)
	require.False(t, h.LoadingAnything())
	require.True(t, h.LoadWasCancelled())
	require.Equal(t, tsharkFixture, h.Pcap())
}

func TestTSharkCancelOfflineDetails(t *testing.T) {
	t.Run("before PID publication", func(t *testing.T) {
		release := make(chan struct{})
		pdml := newGatedStage2Command("PDML", 41, release)
		pcap := newGatedStage2Command("captured bytes", 42, release)
		h := loadStage2Fixture(t, &gatedStage2Commands{
			Commands: Commands{Args: []string{"-n"}},
			pdml:     pdml,
			pcap:     pcap,
		})
		var once sync.Once
		resume := func() { once.Do(func() { close(release) }) }
		t.Cleanup(resume)

		details := h.startDetails(t)
		h.pump(t, "PDML process startup", pdml.started, nil)
		h.pump(t, "captured bytes process startup", pcap.started, nil)
		// Both processes have started, but Start has not returned, so the
		// supervisor cannot have received either PID yet.
		h.stopLoadPdml()
		resume()
		h.requireCancelledDetails(t, details.done)
		for _, cmd := range []*gatedStage2Command{pdml, pcap} {
			select {
			case <-cmd.waited:
			default:
				t.Errorf("%s command did not finish Wait before stage 2 ended", cmd.name)
			}
		}

		// EOF caused by Kill must not turn a cancelled chunk into a cache
		// hit that skips the next request for the same row.
		if cache, ok := h.CacheAt(0); ok {
			require.False(t, cache.Complete(), "cancelled details must not be cached as complete")
		}
		cache := h.loadDetails(t)
		require.Len(t, cache.Pdml, 18)
		require.Len(t, cache.Pcap, 18)
		requireTSharkFrame(t, cache, 0, "1", "129", "8931443893c43a4c271b5007a912ee728a4f430f9397385c9a2188df1374caba")
	})

	t.Run("during command construction", func(t *testing.T) {
		building, release := make(chan struct{}), make(chan struct{})
		pdml := newGatedStage2Command("PDML", 41, nil)
		pcap := newGatedStage2Command("captured bytes", 42, nil)
		h := loadStage2Fixture(t, &gatedStage2Commands{
			Commands:     Commands{Args: []string{"-n"}},
			pdml:         pdml,
			pcap:         pcap,
			building:     building,
			releaseBuild: release,
		})
		var once sync.Once
		resume := func() { once.Do(func() { close(release) }) }
		t.Cleanup(resume)

		details := h.startDetails(t)
		h.pump(t, "PDML command construction", building, nil)
		const filter = "frame.number == 7"
		load := newTSharkCallbacks(t, PsmlCode)
		h.Reload(filter, load, nil)
		resume()
		h.requireCancelledDetails(t, details.done)
		for _, cmd := range []*gatedStage2Command{pdml, pcap} {
			select {
			case <-cmd.started:
				t.Errorf("%s command started after cancellation", cmd.name)
			default:
			}
		}

		h.pump(t, "filtered summaries after stage 2 cancellation", load.done, OpsChan)
		require.Equal(t, filter, h.DisplayFilter())
		require.Equal(t, 1, h.NumLoaded())
		_, cached := h.CacheAt(0)
		require.False(t, cached, "old details must not survive the filter change")
		cache := h.loadDetails(t)
		require.Len(t, cache.Pdml, 1)
		require.Len(t, cache.Pcap, 1)
		requireTSharkFrame(t, cache, 0, "7", "143", "2cc748c76914ea6b255c83d52ae834d0896567250995778828eb56cb4cf914cb")
	})
}

func loadStage2Fixture(t *testing.T, cmds ILoaderCmds) *tsharkTestLoader {
	t.Helper()
	h := newTSharkTestLoader(t, cmds)
	load := newTSharkCallbacks(t, PsmlCode)
	h.LoadPcap(tsharkFixture, "", load, nil)
	h.pump(t, "summaries before stage 2", load.done, OpsChan)
	require.False(t, h.LoadingAnything())
	require.Equal(t, 18, h.NumLoaded())
	return h
}

func (h *tsharkTestLoader) requireCancelledDetails(t *testing.T, done <-chan struct{}) {
	t.Helper()
	h.pump(t, "cancelled PDML and captured bytes", done, nil)
	select {
	case <-h.Stage2FinishedChan:
	default:
		t.Fatal("stage 2 end callback ran without closing Stage2FinishedChan")
	}
	require.False(t, h.LoadingAnything())
}

// Only the first PDML and bytes commands are gated. Subsequent requests use
// the real offline TShark commands to verify that details can load again.
type gatedStage2Commands struct {
	Commands
	pdml, pcap   *gatedStage2Command
	building     chan<- struct{}
	releaseBuild <-chan struct{}
}

func (c *gatedStage2Commands) Pdml(source, filter string) IPcapCommand {
	if c.pdml == nil {
		return c.Commands.Pdml(source, filter)
	}
	if c.building != nil {
		close(c.building)
		<-c.releaseBuild
	}
	cmd := c.pdml
	c.pdml = nil
	return cmd
}

func (c *gatedStage2Commands) Pcap(source, filter string) IPcapCommand {
	if c.pcap == nil {
		return c.Commands.Pcap(source, filter)
	}
	cmd := c.pcap
	c.pcap = nil
	return cmd
}

type gatedStage2Command struct {
	name         string
	pid          int
	releaseStart <-chan struct{}
	started      chan struct{}
	killed       chan struct{}
	waited       chan struct{}
	killOnce     sync.Once
}

func newGatedStage2Command(name string, pid int, releaseStart <-chan struct{}) *gatedStage2Command {
	return &gatedStage2Command{
		name:         name,
		pid:          pid,
		releaseStart: releaseStart,
		started:      make(chan struct{}),
		killed:       make(chan struct{}),
		waited:       make(chan struct{}),
	}
}

func (c *gatedStage2Command) String() string          { return c.name }
func (c *gatedStage2Command) Pid() int                { return c.pid }
func (c *gatedStage2Command) StderrSummary() []string { return nil }
func (c *gatedStage2Command) StdoutReader() (io.ReadCloser, error) {
	return io.NopCloser(c), nil
}

func (c *gatedStage2Command) Start() error {
	close(c.started)
	if c.releaseStart == nil {
		return errors.New("unexpected stage 2 process start")
	}
	<-c.releaseStart
	return nil
}

func (c *gatedStage2Command) Read([]byte) (int, error) {
	<-c.killed
	return 0, io.EOF
}

func (c *gatedStage2Command) Kill() error {
	c.killOnce.Do(func() { close(c.killed) })
	return nil
}

func (c *gatedStage2Command) Wait() error {
	<-c.killed
	close(c.waited)
	return nil
}

// Hold the loader at the real process's Start return so cancellation happens
// before it can consume the fixture, independent of how fast TShark runs.
type gatedPsmlCommands struct {
	Commands
	started chan<- struct{}
	release <-chan struct{}
}

func (c gatedPsmlCommands) Psml(source interface{}, filter string) IPcapCommand {
	return gatedPsmlCommand{c.Commands.Psml(source, filter), c.started, c.release}
}

type gatedPsmlCommand struct {
	IPcapCommand
	started chan<- struct{}
	release <-chan struct{}
}

func (c gatedPsmlCommand) Start() error {
	if err := c.IPcapCommand.Start(); err != nil {
		return err
	}
	close(c.started)
	<-c.release
	return nil
}

type queuedTSharkRunner chan gowid.RunFunction

func (r queuedTSharkRunner) Run(fn gowid.RunFunction) {
	r <- fn
}

type tsharkTestLoader struct {
	*PacketLoader
	runner queuedTSharkRunner
}

func newTSharkTestLoader(t *testing.T, cmds ILoaderCmds) *tsharkTestLoader {
	t.Helper()
	_, err := exec.LookPath("tshark")
	require.NoError(t, err, "the tshark build tag requires TShark on PATH")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("WIRESHARK_CONFIG_DIR", home)
	t.Setenv("LC_ALL", "C")

	var workers sync.WaitGroup
	oldWG, oldSummaryWG, oldOps := Goroutinewg, summary.Goroutinewg, OpsChan
	Goroutinewg, summary.Goroutinewg, OpsChan = &workers, &workers, make(chan gowid.RunFunction, 100)
	runner := make(queuedTSharkRunner)
	h := &tsharkTestLoader{
		PacketLoader: &PacketLoader{ParentLoader: NewPcapLoader(cmds, runner)},
		runner:       runner,
	}
	t.Cleanup(func() {
		h.CloseMain()
		stopped := make(chan struct{})
		go func() {
			workers.Wait()
			close(stopped)
		}()
		h.pump(t, "loader shutdown", stopped, nil)
		Goroutinewg, summary.Goroutinewg, OpsChan = oldWG, oldSummaryWG, oldOps
	})
	return h
}

// Run queued main-loop work on the test goroutine. New operations may start
// only when the previous stages' end callbacks and state updates have run.
func (h *tsharkTestLoader) pump(t *testing.T, action string, done <-chan struct{}, ops <-chan gowid.RunFunction) {
	t.Helper()
	timer := time.NewTimer(tsharkTestTimeout)
	defer timer.Stop()
	for {
		readyOps := ops
		if h.LoadingAnything() {
			readyOps = nil
		}
		select {
		case <-done:
			return
		case fn := <-h.runner:
			fn(nil)
		case fn := <-readyOps:
			fn(nil)
		case <-timer.C:
			t.Fatalf("timed out waiting for %s", action)
		}
	}
}

type tsharkCallbacks struct {
	t    *testing.T
	code HandlerCode
	done chan struct{}
}

func newTSharkCallbacks(t *testing.T, code HandlerCode) tsharkCallbacks {
	return tsharkCallbacks{t: t, code: code, done: make(chan struct{})}
}

func (c tsharkCallbacks) AfterEnd(code HandlerCode, _ gowid.IApp) {
	if code == c.code {
		close(c.done)
	}
}

func (c tsharkCallbacks) OnClear(_ HandlerCode, _ gowid.IApp) {
	if c.code == NoneCode {
		close(c.done)
	}
}

func (c tsharkCallbacks) OnError(code HandlerCode, _ gowid.IApp, err error) {
	c.t.Errorf("pcap loader error (handler %v): %v", code, err)
}

func (h *tsharkTestLoader) startDetails(t *testing.T) tsharkCallbacks {
	t.Helper()
	details := newTSharkCallbacks(t, PdmlCode)
	remaining := ProcessPdmlRequests([]LoadPcapSlice{{Row: 0}}, h.ParentLoader, h.PdmlLoader, details, nil)
	require.Empty(t, remaining)
	return details
}

func (h *tsharkTestLoader) loadDetails(t *testing.T) CacheEntry {
	t.Helper()
	details := h.startDetails(t)
	h.pump(t, "PDML and captured bytes", details.done, OpsChan)
	require.False(t, h.LoadingAnything())
	cache, ok := h.CacheAt(0)
	require.True(t, ok)
	require.True(t, cache.Complete())
	return cache
}

func (h *tsharkTestLoader) requireNoPackets(t *testing.T) {
	t.Helper()
	require.Empty(t, h.PsmlData())
	require.Empty(t, h.PacketNumberMap)
	require.Empty(t, h.PacketNumberOrder)
	_, cached := h.CacheAt(0)
	require.False(t, cached)
}

func requireTSharkSummary(t *testing.T, row []string, number, src, dst, length string) {
	t.Helper()
	require.Len(t, row, 7)
	require.Equal(t, []string{number, src, dst, length}, []string{row[0], row[2], row[3], row[5]})
}

// Compare the parsed frame identity and the SHA-256 of the entire captured
// record from 1.pcap, without depending on TShark's PDML formatting.
func requireTSharkFrame(t *testing.T, cache CacheEntry, row int, number, length, digest string) {
	t.Helper()
	var packet struct {
		Protocols []struct {
			Name   string `xml:"name,attr"`
			Fields []struct {
				Name string `xml:"name,attr"`
				Show string `xml:"show,attr"`
			} `xml:"field"`
		} `xml:"proto"`
	}
	content := cache.Pdml[row].Packet().Content
	require.NoError(t, xml.Unmarshal([]byte("<packet>"+string(content)+"</packet>"), &packet))
	fields := make(map[string]string)
	for _, protocol := range packet.Protocols {
		if protocol.Name == "frame" {
			for _, field := range protocol.Fields {
				fields[field.Name] = field.Show
			}
		}
	}
	require.Equal(t, number, fields["frame.number"], "PDML frame for row %d", row)
	require.Equal(t, length, fields["frame.len"], "PDML length for frame %s", number)
	checksum := sha256.Sum256(cache.Pcap[row])
	require.Equal(t, digest, hex.EncodeToString(checksum[:]), "captured bytes for frame %s", number)
}

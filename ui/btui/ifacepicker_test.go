// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/stretchr/testify/require"
)

//======================================================================

func sampleCaptureInterfaces() []termshark.CaptureInterface {
	return []termshark.CaptureInterface{
		{Index: 1, Name: "wlan0", Description: "Intel Wi-Fi 6"},
		{Index: 2, Name: "eth0", Description: "Realtek Ethernet"},
		{Index: 3, Name: "lo", Description: "Loopback"},
		{Index: 4, Name: "docker0", Description: "Bridge interface"},
		{Index: 5, Name: "randpkt", Description: "Random packet generator"},
	}
}

func TestIfacePickerNavigationFilterAndConfirm(t *testing.T) {
	setupIsolatedXDG(t)
	require.NoError(t, profiles.SetConfErr("main.theme-truecolor", "catppuccin"))

	m := NewIfacePickerModel(sampleCaptureInterfaces(), true)
	m.Update(tea.WindowSizeMsg{Width: 96, Height: 26})
	require.Equal(t, "catppuccin", m.Theme.Name)

	// Render fits terminal dimensions cleanly across every row.
	view := m.View().Content
	require.Contains(t, view, "Live Capture Interface Picker")
	require.Contains(t, view, "wlan0")
	require.Contains(t, view, "Wi-Fi")
	require.Contains(t, view, "Selected Interface Details")
	vLines := strings.Split(view, "\n")
	require.Equal(t, 26, len(vLines))
	for i, line := range vLines {
		require.Equal(t, 96, lipgloss.Width(line), "picker line %d width mismatch", i)
	}

	// Navigation wraps around top & bottom and supports quick-jump digits.
	m.Update(tea.KeyPressMsg{Code: tea.KeyUp})
	require.Equal(t, 4, m.Selected)
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	require.Equal(t, 0, m.Selected)
	m.Update(tea.KeyPressMsg{Code: '3', Text: "3"})
	require.Equal(t, 2, m.Selected)
	require.Equal(t, "lo", m.Filtered[m.Selected].Name)

	// Search with `/` filters by name/type/description; Enter confirms highlighted match.
	m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	require.True(t, m.Filtering)
	for _, r := range "ether" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	require.Len(t, m.Filtered, 1)
	require.Equal(t, "eth0", m.Filtered[0].Name)

	_, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.NotNil(t, cmd)
	_, isQuit := cmd().(tea.QuitMsg)
	require.True(t, isQuit)
	require.True(t, m.confirmed)
	require.Equal(t, "eth0", m.chosen.Name)
}

func TestIfacePickerMouseAndCancel(t *testing.T) {
	setupIsolatedXDG(t)

	m := NewIfacePickerModel(sampleCaptureInterfaces(), false)
	m.Update(tea.WindowSizeMsg{Width: 90, Height: 24})
	require.False(t, m.Theme.DarkMode)

	listRect, detailRect := m.paneRects()
	require.Greater(t, detailRect.H, 0)

	// Clicking row 1 (`eth0`) selects it; clicking the same row again confirms capture.
	rowY := listRect.Y + 2 + 1 // border(1) + table header(1) + row index 1
	_, cmd := m.Update(tea.MouseClickMsg{Button: tea.MouseLeft, X: 10, Y: rowY})
	require.Nil(t, cmd)
	require.Equal(t, 1, m.Selected)

	_, cmd = m.Update(tea.MouseClickMsg{Button: tea.MouseLeft, X: 10, Y: rowY})
	require.NotNil(t, cmd)
	_, isQuit := cmd().(tea.QuitMsg)
	require.True(t, isQuit)
	require.True(t, m.confirmed)
	require.Equal(t, "eth0", m.chosen.Name)

	// Cancel on q / Esc / Ctrl+C without confirming.
	for _, msg := range []tea.KeyPressMsg{
		{Code: 'q', Text: "q"},
		{Code: tea.KeyEsc},
		{Code: 'c', Mod: tea.ModCtrl},
	} {
		m2 := NewIfacePickerModel(sampleCaptureInterfaces(), true)
		_, c := m2.Update(msg)
		require.NotNil(t, c)
		_, quit := c().(tea.QuitMsg)
		require.True(t, quit)
		require.True(t, m2.canceled)
		require.False(t, m2.confirmed)
	}
}

func TestModelSeamlessTransitionFromIfacePickerToWorkspace(t *testing.T) {
	setupIsolatedXDG(t)

	var workers sync.WaitGroup
	oldWG, oldOps := pcap.Goroutinewg, pcap.OpsChan
	opsCh := make(chan func(), 16)
	pcap.Goroutinewg, pcap.OpsChan = &workers, opsCh
	t.Cleanup(func() {
		workers.Wait()
		pcap.Goroutinewg, pcap.OpsChan = oldWG, oldOps
	})

	chosenCh := make(chan string, 1)
	tmpOut := filepath.Join(t.TempDir(), "chosen.pcap")
	m := NewModel(context.Background(), RunOptions{
		PickerInterfaces: sampleCaptureInterfaces(),
		DarkMode:         true,
		AutoScroll:       true,
		Cmds:             &liveMockLoaderCmds{},
		OpsChan:          opsCh,
		OnInterfaceChosen: func(iface termshark.CaptureInterface) string {
			chosenCh <- iface.Name
			return tmpOut
		},
	})
	defer m.Close()

	require.True(t, m.PickingInterface)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	require.Contains(t, m.View().Content, "Live Capture Interface Picker")

	// Move down to `eth0` and press Enter -> transitions immediately to workspace and starts capture!
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	_, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.False(t, m.PickingInterface)
	require.Equal(t, "eth0", m.SourceLabel)
	require.Equal(t, tmpOut, m.opts.IfaceTmpFile)
	require.Len(t, m.opts.IfaceSources, 1)
	require.Equal(t, "eth0", <-chosenCh)
	view := m.View().Content
	require.Contains(t, view, "[1] Packet List")
	require.Contains(t, view, "eth0")

	// Canceling at picker screen emits tea.Quit cleanly without invoking OnInterfaceChosen.
	called := false
	mCancel := NewModel(context.Background(), RunOptions{
		PickerInterfaces: sampleCaptureInterfaces(),
		DarkMode:         true,
		OnInterfaceChosen: func(iface termshark.CaptureInterface) string {
			called = true
			return ""
		},
	})
	defer mCancel.Close()
	_, quitCmd := mCancel.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	require.NotNil(t, quitCmd)
	_, isQuit := quitCmd().(tea.QuitMsg)
	require.True(t, isQuit)
	require.False(t, called)
}

// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package system

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResolveDefaultCopyCommand(t *testing.T) {
	hasOnly := func(bins ...string) func(string) (string, error) {
		set := map[string]bool{}
		for _, b := range bins {
			set[b] = true
		}
		return func(bin string) (string, error) {
			if set[bin] {
				return "/usr/bin/" + bin, nil
			}
			return "", errors.New("not found")
		}
	}
	envMap := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	// Wayland session prefers wl-copy when available.
	cmd := resolveDefaultCopyCommand("linux", envMap(map[string]string{
		"WAYLAND_DISPLAY": "wayland-0",
		"DISPLAY":         ":0",
	}), hasOnly("wl-copy", "xclip", "xsel"))
	require.Equal(t, []string{"wl-copy"}, cmd)

	// X11 session picks xclip when xsel is absent.
	cmd = resolveDefaultCopyCommand("linux", envMap(map[string]string{
		"DISPLAY": ":0",
	}), hasOnly("xclip"))
	require.Equal(t, []string{"xclip", "-selection", "clipboard"}, cmd)

	// Without display env vars, fallback still finds wl-copy before legacy xsel.
	cmd = resolveDefaultCopyCommand("linux", envMap(map[string]string{}), hasOnly("wl-copy"))
	require.Equal(t, []string{"wl-copy"}, cmd)

	// Explicit override always wins.
	require.Equal(t, []string{"my-clip", "--raw"}, ResolveCopyCommand([]string{"my-clip", "--raw"}))

	// Presets resolve cleanly.
	p, ok := CopyCommandPreset("wl-copy")
	require.True(t, ok)
	require.Equal(t, []string{"wl-copy"}, p)
	p, ok = CopyCommandPreset("auto")
	require.True(t, ok)
	require.Nil(t, p)
}

// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package system

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// ResolveCopyCommand returns configured when non-empty, otherwise picks the best
// clipboard command for the active OS and display server (Wayland -> X11 -> default).
func ResolveCopyCommand(configured []string) []string {
	if len(configured) > 0 {
		return configured
	}
	return resolveDefaultCopyCommand(runtime.GOOS, os.Getenv, exec.LookPath)
}

func resolveDefaultCopyCommand(goos string, getenv func(string) string, lookPath func(string) (string, error)) []string {
	if goos == "darwin" || goos == "windows" || goos == "android" {
		return append([]string(nil), CopyToClipboard...)
	}

	has := func(bin string) bool {
		_, err := lookPath(bin)
		return err == nil
	}

	if getenv("WAYLAND_DISPLAY") != "" && has("wl-copy") {
		return []string{"wl-copy"}
	}
	if getenv("DISPLAY") != "" {
		if has("xclip") {
			return []string{"xclip", "-selection", "clipboard"}
		}
		if has("xsel") {
			return []string{"xsel", "-i", "-b"}
		}
	}
	if has("wl-copy") {
		return []string{"wl-copy"}
	}
	if has("xclip") {
		return []string{"xclip", "-selection", "clipboard"}
	}
	if has("xsel") {
		return []string{"xsel", "-i", "-b"}
	}
	return append([]string(nil), CopyToClipboard...)
}

// CopyCommandPreset maps well-known clipboard backend names to command slices.
// Returns (nil, true) for "auto"/"default" (clear explicit override).
func CopyCommandPreset(name string) ([]string, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "auto", "default":
		return nil, true
	case "wl-copy", "wayland":
		return []string{"wl-copy"}, true
	case "xclip", "x11":
		return []string{"xclip", "-selection", "clipboard"}, true
	case "xsel":
		return []string{"xsel", "-i", "-b"}, true
	case "osc52":
		return []string{"osc52"}, true
	case "pbcopy", "macos":
		return []string{"pbcopy"}, true
	case "clip", "windows":
		return []string{"clip"}, true
	default:
		return nil, false
	}
}

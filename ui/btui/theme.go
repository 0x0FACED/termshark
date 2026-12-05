// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"image/color"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/rakyll/statik/fs"
	"github.com/shibukawa/configdir"
	"github.com/spf13/viper"

	_ "github.com/0x0FACED/termshark/v2/assets/statik"
)

//======================================================================

// ColorPair stores foreground and background color strings resolved for lipgloss.
type ColorPair struct {
	FG string
	BG string
}

// ThemePalette holds resolved terminal styles for btui panes, bars, and overlays.
type ThemePalette struct {
	Name     string
	DarkMode bool

	Header      lipgloss.Style
	Footer      lipgloss.Style
	ErrorFooter lipgloss.Style

	Border          color.Color
	BorderFocus     color.Color
	Title           lipgloss.Style
	TitleFocus      lipgloss.Style
	CopyBorder      color.Color
	CopyLabel       lipgloss.Style
	CopyHighlight   lipgloss.Style
	CopyHighlight2  lipgloss.Style
	Dialog          lipgloss.Style
	DialogButton    lipgloss.Style
	DialogButtonSel lipgloss.Style

	Cmdline       lipgloss.Style
	CmdlineBorder color.Color

	FilterEmpty    lipgloss.Style
	FilterValid    lipgloss.Style
	FilterInvalid  lipgloss.Style
	FilterChecking lipgloss.Style
	FilterMenu     lipgloss.Style

	ListHeader      lipgloss.Style
	ListRowFocus    lipgloss.Style
	ListRowSelected lipgloss.Style

	TreeFocus    lipgloss.Style
	TreeSelected lipgloss.Style
	TreeMarker   lipgloss.Style

	HexByteSelected    lipgloss.Style
	HexByteUnselected  lipgloss.Style
	HexFieldSelected   lipgloss.Style
	HexFieldUnselected lipgloss.Style
	HexLayerSelected   lipgloss.Style
	HexLayerUnselected lipgloss.Style
	HexAddr            lipgloss.Style

	StreamClient lipgloss.Style
	StreamServer lipgloss.Style
	StreamMatch  lipgloss.Style
	StreamSearch lipgloss.Style
}

// DefaultTheme returns the built-in dark or light palette without external TOML overrides.
func DefaultTheme(darkMode bool) ThemePalette {
	if !darkMode {
		return ThemePalette{
			Name:               "default",
			DarkMode:           false,
			Header:             lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("24")),
			Footer:             lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("252")),
			ErrorFooter:        lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("160")),
			Border:             lipgloss.Color("245"),
			BorderFocus:        lipgloss.Color("27"),
			Title:              lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("240")),
			TitleFocus:         lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("27")),
			CopyBorder:         lipgloss.Color("220"),
			CopyLabel:          lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("160")),
			CopyHighlight:      lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("220")),
			CopyHighlight2:     lipgloss.NewStyle().Foreground(lipgloss.Color("220")).Background(lipgloss.Color("0")),
			Dialog:             lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("254")),
			DialogButton:       lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("250")),
			DialogButtonSel:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("27")),
			Cmdline:            lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("220")),
			CmdlineBorder:      lipgloss.Color("220"),
			FilterEmpty:        lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("45")),
			FilterValid:        lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("42")),
			FilterInvalid:      lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("160")),
			FilterChecking:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("214")),
			FilterMenu:         lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("254")),
			ListHeader:         lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("251")),
			ListRowFocus:       lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("27")),
			ListRowSelected:    lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("252")),
			TreeFocus:          lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("27")),
			TreeSelected:       lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("252")),
			TreeMarker:         lipgloss.NewStyle().Foreground(lipgloss.Color("242")),
			HexByteSelected:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("93")),
			HexByteUnselected:  lipgloss.NewStyle().Foreground(lipgloss.Color("0")),
			HexFieldSelected:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("45")),
			HexFieldUnselected: lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("252")),
			HexLayerSelected:   lipgloss.NewStyle().Foreground(lipgloss.Color("15")).Background(lipgloss.Color("242")),
			HexLayerUnselected: lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("253")),
			HexAddr:            lipgloss.NewStyle().Foreground(lipgloss.Color("242")),
			StreamClient:       lipgloss.NewStyle().Foreground(lipgloss.Color("15")).Background(lipgloss.Color("160")),
			StreamServer:       lipgloss.NewStyle().Foreground(lipgloss.Color("15")).Background(lipgloss.Color("27")),
			StreamMatch:        lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("220")),
			StreamSearch:       lipgloss.NewStyle().Foreground(lipgloss.Color("15")).Background(lipgloss.Color("0")),
		}
	}

	return ThemePalette{
		Name:               "default",
		DarkMode:           true,
		Header:             lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("24")),
		Footer:             lipgloss.NewStyle().Foreground(lipgloss.Color("250")).Background(lipgloss.Color("235")),
		ErrorFooter:        lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("160")),
		Border:             lipgloss.Color("240"),
		BorderFocus:        lipgloss.Color("39"),
		Title:              lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("248")),
		TitleFocus:         lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39")),
		CopyBorder:         lipgloss.Color("220"),
		CopyLabel:          lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("160")),
		CopyHighlight:      lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("220")),
		CopyHighlight2:     lipgloss.NewStyle().Foreground(lipgloss.Color("220")).Background(lipgloss.Color("0")),
		Dialog:             lipgloss.NewStyle().Foreground(lipgloss.Color("252")).Background(lipgloss.Color("236")),
		DialogButton:       lipgloss.NewStyle().Foreground(lipgloss.Color("252")).Background(lipgloss.Color("238")),
		DialogButtonSel:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("27")),
		Cmdline:            lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("220")),
		CmdlineBorder:      lipgloss.Color("220"),
		FilterEmpty:        lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("45")),
		FilterValid:        lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("42")),
		FilterInvalid:      lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("160")),
		FilterChecking:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("214")),
		FilterMenu:         lipgloss.NewStyle().Foreground(lipgloss.Color("252")).Background(lipgloss.Color("236")),
		ListHeader:         lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("252")).Background(lipgloss.Color("236")),
		ListRowFocus:       lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("27")),
		ListRowSelected:    lipgloss.NewStyle().Foreground(lipgloss.Color("252")).Background(lipgloss.Color("238")),
		TreeFocus:          lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("27")),
		TreeSelected:       lipgloss.NewStyle().Foreground(lipgloss.Color("252")).Background(lipgloss.Color("238")),
		TreeMarker:         lipgloss.NewStyle().Foreground(lipgloss.Color("244")),
		HexByteSelected:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("93")),
		HexByteUnselected:  lipgloss.NewStyle().Foreground(lipgloss.Color("252")),
		HexFieldSelected:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("45")),
		HexFieldUnselected: lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("252")),
		HexLayerSelected:   lipgloss.NewStyle().Foreground(lipgloss.Color("15")).Background(lipgloss.Color("240")),
		HexLayerUnselected: lipgloss.NewStyle().Foreground(lipgloss.Color("252")).Background(lipgloss.Color("236")),
		HexAddr:            lipgloss.NewStyle().Foreground(lipgloss.Color("244")),
		StreamClient:       lipgloss.NewStyle().Foreground(lipgloss.Color("15")).Background(lipgloss.Color("160")),
		StreamServer:       lipgloss.NewStyle().Foreground(lipgloss.Color("15")).Background(lipgloss.Color("27")),
		StreamMatch:        lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("220")),
		StreamSearch:       lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("255")),
	}
}

// LoadActiveThemePalette resolves overrideName or configured main.theme-* against darkMode,
// falling back cleanly to DefaultTheme(darkMode) when none is set or loading fails.
func LoadActiveThemePalette(overrideName string, darkMode bool) ThemePalette {
	name := overrideName
	if name == "" {
		name = profiles.ConfString("main.theme-truecolor", profiles.ConfString("main.theme-256", profiles.ConfString("main.theme-16", "")))
	}
	if name != "" {
		if pal, err := LoadTheme(name, darkMode, "truecolor"); err == nil {
			return pal
		}
	}
	return DefaultTheme(darkMode)
}

// AvailableThemes returns unique theme names from built-in statik assets and the user's themes dir.
func AvailableThemes(modes []string) []string {
	if len(modes) == 0 {
		modes = []string{"truecolor", "256", "16"}
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(name string) {
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}

	if statikFS, err := fs.New(); err == nil {
		if dir, err := statikFS.Open("/themes"); err == nil {
			defer dir.Close()
			if infos, err := dir.Readdir(-1); err == nil {
				for _, info := range infos {
					for _, mode := range modes {
						suff := fmt.Sprintf("-%s.toml", mode)
						if strings.HasSuffix(info.Name(), suff) {
							add(strings.TrimSuffix(info.Name(), suff))
						}
					}
				}
			}
		}
	}

	stdConf := configdir.New("", "termshark")
	if conf := stdConf.QueryFolderContainsFile("themes"); conf != nil {
		if entries, err := os.ReadDir(filepath.Join(conf.Path, "themes")); err == nil {
			for _, ent := range entries {
				for _, mode := range modes {
					suff := fmt.Sprintf("-%s.toml", mode)
					if strings.HasSuffix(ent.Name(), suff) {
						add(strings.TrimSuffix(ent.Name(), suff))
					}
				}
			}
		}
	}

	sort.Strings(out)
	return out
}

// LoadTheme reads a termshark TOML theme (disk override first, then built-in statik)
// and resolves colors for the requested darkMode and terminal colorMode.
func LoadTheme(name string, darkMode bool, colorMode string) (ThemePalette, error) {
	pal := DefaultTheme(darkMode)
	if name == "" {
		return pal, nil
	}

	v, err := openThemeViper(name, colorMode)
	if err != nil {
		return pal, err
	}

	pal.Name = name
	hue := "light"
	if darkMode {
		hue = "dark"
	}

	styleFor := func(key string, fallback lipgloss.Style, bold bool) lipgloss.Style {
		fg, bg, ok := resolveThemePair(v, fmt.Sprintf("%s.%s", hue, key))
		if !ok {
			return fallback
		}
		st := lipgloss.NewStyle()
		if bold {
			st = st.Bold(true)
		}
		if fg != "" {
			st = st.Foreground(lipgloss.Color(fg))
		}
		if bg != "" {
			st = st.Background(lipgloss.Color(bg))
		}
		return st
	}

	fgColor := func(key string, fallback color.Color) color.Color {
		fg, bg, ok := resolveThemePair(v, fmt.Sprintf("%s.%s", hue, key))
		if !ok {
			return fallback
		}
		if bg != "" {
			return lipgloss.Color(bg)
		}
		if fg != "" {
			return lipgloss.Color(fg)
		}
		return fallback
	}

	fgOnlyStyle := func(key string, fallback lipgloss.Style, bold bool) lipgloss.Style {
		fg, _, ok := resolveThemePair(v, fmt.Sprintf("%s.%s", hue, key))
		if !ok || fg == "" {
			return fallback
		}
		st := lipgloss.NewStyle().Foreground(lipgloss.Color(fg))
		if bold {
			st = st.Bold(true)
		}
		return st
	}

	pal.Header = styleFor("header", pal.Header, true)
	pal.Footer = styleFor("footer", pal.Footer, false)
	pal.ErrorFooter = styleFor("error-footer", pal.ErrorFooter, true)

	pal.FilterEmpty = styleFor("filter-empty", pal.FilterEmpty, true)
	pal.FilterValid = styleFor("filter-valid", pal.FilterValid, true)
	pal.FilterInvalid = styleFor("filter-invalid", pal.FilterInvalid, true)
	pal.FilterChecking = styleFor("filter-intermediate", pal.FilterChecking, true)
	pal.FilterMenu = styleFor("filter-menu", pal.FilterMenu, false)

	pal.ListHeader = styleFor("list-header", pal.ListHeader, true)
	pal.ListRowFocus = styleFor("packet-list-row-focus", pal.ListRowFocus, true)
	pal.ListRowSelected = styleFor("packet-list-row-selected", pal.ListRowSelected, false)
	pal.TreeFocus = styleFor("packet-struct-focus", pal.TreeFocus, true)
	pal.TreeSelected = styleFor("packet-struct-selected", pal.TreeSelected, false)
	pal.TreeMarker = fgOnlyStyle("tree-marker", pal.TreeMarker, false)

	pal.HexByteSelected = styleFor("hex-byte-selected", pal.HexByteSelected, true)
	pal.HexByteUnselected = styleFor("hex-byte-unselected", pal.HexByteUnselected, false)
	pal.HexFieldSelected = styleFor("hex-field-selected", pal.HexFieldSelected, true)
	pal.HexFieldUnselected = styleFor("hex-field-unselected", pal.HexFieldUnselected, false)
	pal.HexLayerSelected = styleFor("hex-layer-selected", pal.HexLayerSelected, false)
	pal.HexLayerUnselected = styleFor("hex-layer-unselected", pal.HexLayerUnselected, false)
	pal.HexAddr = fgOnlyStyle("hex-addr", pal.HexAddr, false)

	pal.StreamClient = styleFor("stream-client", pal.StreamClient, false)
	pal.StreamServer = styleFor("stream-server", pal.StreamServer, false)
	pal.StreamMatch = styleFor("stream-match", pal.StreamMatch, false)
	pal.StreamSearch = styleFor("stream-search", pal.StreamSearch, false)

	pal.CopyHighlight = styleFor("copy-mode", pal.CopyHighlight, false)
	pal.CopyHighlight2 = styleFor("copy-mode-alt", pal.CopyHighlight2, false)
	pal.CopyLabel = styleFor("copy-mode-label", pal.CopyLabel, true)
	pal.CopyBorder = fgColor("copy-mode", pal.CopyBorder)

	pal.Dialog = styleFor("dialog", pal.Dialog, false)
	pal.DialogButton = styleFor("dialog-button", pal.DialogButton, false)
	pal.DialogButtonSel = styleFor("dialog-button-selected", styleFor("button-focus", pal.DialogButtonSel, true), true)
	pal.Cmdline = styleFor("cmdline", pal.Cmdline, false)
	pal.CmdlineBorder = fgColor("cmdline-border", pal.CmdlineBorder)

	if fg, _, ok := resolveThemePair(v, fmt.Sprintf("%s.border", hue)); ok && fg != "" {
		pal.Border = lipgloss.Color(fg)
		pal.Title = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(fg))
	}
	if _, bg, ok := resolveThemePair(v, fmt.Sprintf("%s.packet-list-row-focus", hue)); ok && bg != "" {
		pal.BorderFocus = lipgloss.Color(bg)
		pal.TitleFocus = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(bg))
	}
	if fg, bg, ok := resolveThemePair(v, fmt.Sprintf("%s.border-focus", hue)); ok {
		c := fg
		if c == "" {
			c = bg
		}
		if c != "" {
			pal.BorderFocus = lipgloss.Color(c)
			pal.TitleFocus = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(c))
		}
	}

	return pal, nil
}

func openThemeViper(name, colorMode string) (*viper.Viper, error) {
	modes := []string{colorMode}
	if colorMode == "" || colorMode == "truecolor" {
		modes = []string{"truecolor", "256", "16"}
	} else if colorMode == "256" {
		modes = []string{"256", "16"}
	}

	v := viper.New()
	v.SetConfigType("toml")

	stdConf := configdir.New("", "termshark")
	dirs := stdConf.QueryFolders(configdir.Global)
	for _, m := range modes {
		if len(dirs) == 0 {
			break
		}
		themeFileName := filepath.Join(dirs[0].Path, "themes", fmt.Sprintf("%s-%s.toml", name, m))
		if file, err := os.Open(themeFileName); err == nil {
			err = v.ReadConfig(file)
			file.Close()
			if err == nil {
				return v, nil
			}
		}
	}

	statikFS, err := fs.New()
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, m := range modes {
		themeFileName := path.Join("/themes", fmt.Sprintf("%s-%s.toml", name, m))
		file, err := statikFS.Open(themeFileName)
		if err == nil {
			err = v.ReadConfig(io.Reader(file))
			file.Close()
			if err == nil {
				return v, nil
			}
			lastErr = err
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("theme %q not found", name)
	}
	return nil, lastErr
}

func resolveThemePair(v *viper.Viper, key string) (string, string, bool) {
	pair := v.GetStringSlice(key)
	if len(pair) != 2 {
		return "", "", false
	}
	fg := resolveThemeColorToken(v, pair[0])
	bg := resolveThemeColorToken(v, pair[1])
	return fg, bg, fg != "" || bg != ""
}

func resolveThemeColorToken(v *viper.Viper, token string) string {
	cur := strings.TrimSpace(token)
	for i := 0; i < 10; i++ {
		if cur == "" {
			return ""
		}
		if next := v.GetString(cur); next != "" {
			cur = next
			continue
		}
		break
	}
	return normalizeColorToken(cur)
}

func normalizeColorToken(tok string) string {
	s := strings.TrimSpace(tok)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "#") && len(s) == 7 {
		return s
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "color") {
		if n, err := strconv.ParseInt(strings.TrimPrefix(low, "color"), 16, 32); err == nil && n >= 0 && n <= 255 {
			return strconv.FormatInt(n, 10)
		}
	}
	if strings.HasPrefix(low, "g") && len(low) > 1 {
		if n, err := strconv.Atoi(low[1:]); err == nil && n >= 0 && n <= 255 {
			return strconv.Itoa(n)
		}
	}
	if _, err := strconv.Atoi(s); err == nil {
		return s
	}
	switch low {
	case "black":
		return "0"
	case "dark red", "maroon":
		return "1"
	case "dark green", "green":
		return "2"
	case "brown", "olive", "dark yellow":
		return "3"
	case "dark blue", "navy":
		return "4"
	case "dark magenta", "purple":
		return "5"
	case "dark cyan", "teal":
		return "6"
	case "light gray", "silver":
		return "7"
	case "dark gray", "gray":
		return "8"
	case "light red", "red":
		return "9"
	case "light green", "lime":
		return "10"
	case "yellow":
		return "11"
	case "light blue", "blue":
		return "12"
	case "light magenta", "fuchsia", "magenta":
		return "13"
	case "light cyan", "cyan", "aqua":
		return "14"
	case "white":
		return "15"
	case "default", "unused":
		return ""
	}
	return s
}

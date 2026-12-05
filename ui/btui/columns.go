// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package btui

import (
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/0x0FACED/termshark/v2/pkg/shark"
	"github.com/0x0FACED/termshark/v2/pkg/shark/wiresharkcfg"
)

//======================================================================

// ColumnsModal implements an interactive PSML column editor overlay for btui.
type ColumnsModal struct {
	Specs        []shark.PsmlColumnSpec
	Selected     int
	Offset       int
	Editing      bool
	EditFieldIdx int // 0: Name, 1: Token, 2: CustomFilter, 3: Occurrence
	EditBuf      string
	Status       string
}

func NewColumnsModal() ColumnsModal {
	spec := shark.GetPsmlColumnFormat()
	cp := make([]shark.PsmlColumnSpec, len(spec))
	copy(cp, spec)
	return ColumnsModal{Specs: cp}
}

func (c *ColumnsModal) ToConfigList() []string {
	res := make([]string, 0, len(c.Specs)*3)
	for _, s := range c.Specs {
		field := s.Field.Token
		if field == "%Cus" {
			field = fmt.Sprintf("%s:%s:%d:R", field, s.Field.Filter, s.Field.Occurrence)
		}
		res = append(res, field, s.Name, fmt.Sprintf("%v", !s.Hidden))
	}
	return res
}

func (c *ColumnsModal) ImportWireshark() error {
	wcfg, err := wiresharkcfg.NewDefault()
	if err != nil {
		return err
	}
	cols := wcfg.ColumnFormat()
	if len(cols) == 0 {
		return fmt.Errorf("no column preferences found in Wireshark config")
	}
	var specs []shark.PsmlColumnSpec
	for i := 0; i+1 < len(cols); i += 2 {
		name := strings.Trim(cols[i], "\"")
		tok := strings.Trim(cols[i+1], "\"")
		var fld shark.PsmlField
		if err := fld.FromString(tok); err != nil {
			continue
		}
		specs = append(specs, shark.PsmlColumnSpec{
			Name:  name,
			Field: fld,
		})
	}
	if len(specs) == 0 {
		return fmt.Errorf("no valid Wireshark columns imported")
	}
	c.Specs = specs
	c.Selected = 0
	c.Offset = 0
	c.Status = "Imported columns from Wireshark"
	return nil
}

func (c *ColumnsModal) RestoreDefault() {
	cp := make([]shark.PsmlColumnSpec, len(shark.DefaultPsmlColumnSpec))
	copy(cp, shark.DefaultPsmlColumnSpec)
	c.Specs = cp
	c.Selected = 0
	c.Offset = 0
	c.Status = "Restored default columns"
}

func (c *ColumnsModal) RestoreBackup() error {
	bak := profiles.ConfStringSlice("main.column-format-bak", []string{})
	if len(bak) == 0 {
		return fmt.Errorf("backup column-format is empty")
	}
	spec := shark.GetPsmlColumnFormatFrom("main.column-format-bak")
	if len(spec) == 0 {
		return fmt.Errorf("backup column-format is invalid")
	}
	c.Specs = spec
	c.Selected = 0
	c.Offset = 0
	c.Status = "Restored previous columns"
	return nil
}

// Save persists column configuration and returns true if columns actually changed.
func (c *ColumnsModal) Save() (changed bool, err error) {
	for i, s := range c.Specs {
		if s.Field.Token == "%Cus" && strings.TrimSpace(s.Field.Filter) == "" {
			return false, fmt.Errorf("custom column %d has empty filter", i+1)
		}
	}
	newCols := c.ToConfigList()
	curCols := profiles.ConfStringSlice("main.column-format", []string{})
	if reflect.DeepEqual(newCols, curCols) {
		return false, nil
	}
	if err := profiles.SetConfErr("main.column-format-bak", curCols); err != nil {
		return false, err
	}
	if err := profiles.SetConfErr("main.column-format", newCols); err != nil {
		return false, err
	}
	return true, nil
}

type columnsKeyAction struct {
	Close  bool
	Save   bool
	ErrMsg string
}

func (c *ColumnsModal) HandleKey(msg tea.KeyPressMsg, viewHeight int) columnsKeyAction {
	if c.Editing {
		return c.handleEditKey(msg)
	}

	switch msg.String() {
	case "esc", "q":
		return columnsKeyAction{Close: true}
	case "enter":
		return columnsKeyAction{Save: true}
	case "up", "k":
		if c.Selected > 0 {
			c.Selected--
		}
	case "down", "j":
		if c.Selected < len(c.Specs)-1 {
			c.Selected++
		}
	case "K":
		if c.Selected > 0 && c.Selected < len(c.Specs) {
			c.Specs[c.Selected], c.Specs[c.Selected-1] = c.Specs[c.Selected-1], c.Specs[c.Selected]
			c.Selected--
		}
	case "J":
		if c.Selected >= 0 && c.Selected < len(c.Specs)-1 {
			c.Specs[c.Selected], c.Specs[c.Selected+1] = c.Specs[c.Selected+1], c.Specs[c.Selected]
			c.Selected++
		}
	case "space":
		if c.Selected >= 0 && c.Selected < len(c.Specs) {
			c.Specs[c.Selected].Hidden = !c.Specs[c.Selected].Hidden
		}
	case "a":
		c.Specs = append(c.Specs, shark.PsmlColumnSpec{
			Name:  "No.",
			Field: shark.PsmlField{Token: "%m"},
		})
		c.Selected = len(c.Specs) - 1
		c.Status = "Added column"
	case "x", "delete", "d":
		if len(c.Specs) > 1 && c.Selected >= 0 && c.Selected < len(c.Specs) {
			c.Specs = append(c.Specs[:c.Selected], c.Specs[c.Selected+1:]...)
			if c.Selected >= len(c.Specs) {
				c.Selected = len(c.Specs) - 1
			}
			c.Status = "Removed column"
		}
	case "e":
		if c.Selected >= 0 && c.Selected < len(c.Specs) {
			c.Editing = true
			c.EditFieldIdx = 0
			c.EditBuf = c.Specs[c.Selected].Name
		}
	case "w":
		if err := c.ImportWireshark(); err != nil {
			return columnsKeyAction{ErrMsg: err.Error()}
		}
	case "b":
		if err := c.RestoreBackup(); err != nil {
			return columnsKeyAction{ErrMsg: err.Error()}
		}
	case "r":
		c.RestoreDefault()
	}

	c.clamp(viewHeight)
	return columnsKeyAction{}
}

func (c *ColumnsModal) handleEditKey(msg tea.KeyPressMsg) columnsKeyAction {
	if c.Selected < 0 || c.Selected >= len(c.Specs) {
		c.Editing = false
		return columnsKeyAction{}
	}
	spec := &c.Specs[c.Selected]

	switch msg.String() {
	case "esc":
		c.Editing = false
	case "tab":
		c.commitEditField(spec)
		maxField := 1
		if spec.Field.Token == "%Cus" {
			maxField = 3
		}
		c.EditFieldIdx = (c.EditFieldIdx + 1) % (maxField + 1)
		c.loadEditField(spec)
	case "enter":
		c.commitEditField(spec)
		c.Editing = false
	case "backspace":
		if len(c.EditBuf) > 0 {
			runes := []rune(c.EditBuf)
			c.EditBuf = string(runes[:len(runes)-1])
		}
	case "left", "right":
		if c.EditFieldIdx == 1 {
			tokens := sortedColumnTokens()
			if len(tokens) > 0 {
				idx := 0
				for i, tk := range tokens {
					if tk == c.EditBuf {
						idx = i
						break
					}
				}
				if msg.String() == "right" {
					idx = (idx + 1) % len(tokens)
				} else {
					idx = (idx - 1 + len(tokens)) % len(tokens)
				}
				c.EditBuf = tokens[idx]
			}
		}
	default:
		if msg.Text != "" {
			c.EditBuf += msg.Text
		}
	}
	return columnsKeyAction{}
}

func (c *ColumnsModal) commitEditField(spec *shark.PsmlColumnSpec) {
	switch c.EditFieldIdx {
	case 0:
		spec.Name = c.EditBuf
	case 1:
		spec.Field.Token = strings.TrimSpace(c.EditBuf)
	case 2:
		spec.Field.Filter = strings.TrimSpace(c.EditBuf)
	case 3:
		if n, err := strconv.Atoi(strings.TrimSpace(c.EditBuf)); err == nil && n >= 0 {
			spec.Field.Occurrence = n
		}
	}
}

func (c *ColumnsModal) loadEditField(spec *shark.PsmlColumnSpec) {
	switch c.EditFieldIdx {
	case 0:
		c.EditBuf = spec.Name
	case 1:
		c.EditBuf = spec.Field.Token
	case 2:
		c.EditBuf = spec.Field.Filter
	case 3:
		c.EditBuf = strconv.Itoa(spec.Field.Occurrence)
	}
}

func sortedColumnTokens() []string {
	src := shark.AllowedColumnFormats
	if len(src) == 0 {
		src = shark.BuiltInColumnFormats
	}
	out := make([]string, 0, len(src))
	for k := range src {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (c *ColumnsModal) clamp(viewHeight int) {
	bodyH := viewHeight - 3
	if bodyH < 2 {
		bodyH = 2
	}
	if c.Selected < c.Offset {
		c.Offset = c.Selected
	}
	if c.Selected >= c.Offset+bodyH {
		c.Offset = c.Selected - bodyH + 1
	}
	if c.Offset < 0 {
		c.Offset = 0
	}
}

func (c *ColumnsModal) Render(width, height int, pal ThemePalette) string {
	c.clamp(height)
	var lines []string
	hdr := fmt.Sprintf("%-4s %-12s %-18s %-20s", "Vis", "Token", "Name", "Info/Filter")
	lines = append(lines, pal.ListHeader.Render(padRightPlain(hdr, width)))

	bodyH := height - 3
	if bodyH < 1 {
		bodyH = 1
	}
	end := c.Offset + bodyH
	if end > len(c.Specs) {
		end = len(c.Specs)
	}

	for i := c.Offset; i < end; i++ {
		s := c.Specs[i]
		vis := "[x]"
		if s.Hidden {
			vis = "[ ]"
		}
		extra := ""
		if s.Field.Token == "%Cus" {
			extra = fmt.Sprintf("%s (#%d)", s.Field.Filter, s.Field.Occurrence)
		} else if info, ok := shark.AllowedColumnFormats[s.Field.Token]; ok {
			extra = info.Long
		} else if info, ok := shark.BuiltInColumnFormats[s.Field.Token]; ok {
			extra = info.Long
		}
		row := fmt.Sprintf("%-4s %-12s %-18s %s", vis, truncatePlain(s.Field.Token, 12), truncatePlain(s.Name, 18), extra)
		row = padRightPlain(truncatePlain(row, width), width)
		if i == c.Selected {
			lines = append(lines, pal.ListRowFocus.Render(row))
		} else {
			lines = append(lines, row)
		}
	}

	for len(lines) < height-2 {
		lines = append(lines, "")
	}

	if c.Editing {
		fieldNames := []string{"Name", "Token (Left/Right cycle)", "Custom Filter", "Occurrence"}
		lbl := fieldNames[c.EditFieldIdx]
		lines = append(lines, pal.Cmdline.Render(padRightPlain(fmt.Sprintf("Edit %s: %s_  (Tab next, Enter done, Esc cancel)", lbl, c.EditBuf), width)))
	} else if c.Status != "" {
		lines = append(lines, truncatePlain(c.Status, width))
	} else {
		lines = append(lines, truncatePlain("K/J: reorder | Space: toggle | e: edit | a/d: add/del | w/b/r: ws/bak/def", width))
	}
	lines = append(lines, truncatePlain("Enter: save & reload | Esc: cancel", width))
	return strings.Join(lines, "\n")
}

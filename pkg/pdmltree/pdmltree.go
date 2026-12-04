// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

// Package pdmltree contains a type used as the model for a PDML document for a
// packet, and associated functions.
package pdmltree

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/antchfx/xmlquery"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
)

//======================================================================

type ExpandedPaths [][]string

// OptionalInt holds an optional integer value parsed from PDML metadata.
type OptionalInt struct {
	Value int
	Valid bool
}

// SomeInt constructs a present OptionalInt.
func SomeInt(v int) OptionalInt {
	return OptionalInt{Value: v, Valid: true}
}

// NoneInt constructs an absent OptionalInt.
func NoneInt() OptionalInt {
	return OptionalInt{}
}

// IsNone reports whether no integer value is present.
func (o OptionalInt) IsNone() bool {
	return !o.Valid
}

// Val returns the stored integer value when Valid is true.
func (o OptionalInt) Val() int {
	return o.Value
}

// HexLayerKind classifies whether a hex highlight range belongs to a top-level
// protocol node or a nested field node.
type HexLayerKind int

const (
	HexLayerProto HexLayerKind = iota
	HexLayerField
)

// HexLayer describes a [Start, End) byte range in the packet hexdump.
type HexLayer struct {
	Start int
	End   int
	Kind  HexLayerKind
}

//======================================================================

// Model is a struct model of the PDML proto or field element.
type Model struct {
	UiName         string            `xml:"-"`
	Name           string            `xml:"-"` // needed for stripping geninfo from UI
	Expanded       bool              `xml:"-"`
	Pos            int               `xml:"-"`
	Size           int               `xml:"-"`
	Show           string            `xml:"-"`
	Hide           bool              `xml:"-"`
	Children_      []*Model          `xml:",any"`
	Content        []byte            `xml:",innerxml"` // needed for copying PDML to clipboard
	NodeName       string            `xml:"-"`
	Attrs          map[string]string `xml:"-"`
	QueryModel     *xmlquery.Node    `xml:"-"`
	Parent         *Model            `xml:"-"`
	ExpandedFields *ExpandedPaths    `xml:"-"`
}

// HexLayers returns the matching protocol and field byte ranges covering pos.
// This ignores the first child, "Frame 15", unless includeFirst is true, because
// its range covers the whole packet which results in always highlighting the
// entire packet for any cursor position.
func (n *Model) HexLayers(pos int, includeFirst bool) []HexLayer {
	res := make([]HexLayer, 0)
	if n == nil || len(n.Children_) == 0 {
		return res
	}
	sidx := 1
	if includeFirst {
		sidx = 0
	}
	if sidx >= len(n.Children_) {
		return res
	}
	for _, c := range n.Children_[sidx:] {
		if c.Pos <= pos && pos < c.Pos+c.Size {
			res = append(res, HexLayer{
				Start: c.Pos,
				End:   c.Pos + c.Size,
				Kind:  HexLayerProto,
			})
			for _, c2 := range c.Children_ {
				if c2.Pos <= pos && pos < c2.Pos+c2.Size {
					res = append(res, HexLayer{
						Start: c2.Pos,
						End:   c2.Pos + c2.Size,
						Kind:  HexLayerField,
					})
				}
			}
		}
	}
	return res
}

// Implement xml.Unmarshaler. Create a Model struct by unmarshaling the
// provided XML. Takes special action before deferring to DecodeElement.
func (n *Model) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var err error
	n.Attrs = map[string]string{}
	for _, a := range start.Attr {
		n.Attrs[a.Name.Local] = a.Value
		switch a.Name.Local {
		case "pos":
			n.Pos, err = strconv.Atoi(a.Value)
			if err != nil {
				return errors.WithStack(err)
			}
		case "size":
			n.Size, err = strconv.Atoi(a.Value)
			if err != nil {
				return errors.WithStack(err)
			}
		case "showname":
			n.UiName = a.Value
		case "show":
			if n.UiName == "" {
				n.UiName = a.Value
			}
			n.Show = a.Value
		case "hide":
			n.Hide = (a.Value == "yes")
		case "name":
			n.Name = a.Value
		}
	}

	n.NodeName = start.Name.Local

	type pt Model
	res := d.DecodeElement((*pt)(n), &start)

	return res
}

// Make a *Model from the slice of bytes, and expand nodes according
// to the map parameter.
func DecodePacket(data []byte) *Model { // nil if failure
	d := xml.NewDecoder(bytes.NewReader(data))

	var n Model
	err := d.Decode(&n)
	if err != nil {
		log.Error(err)
		return nil
	}

	tr := n.removeUnneeded()

	// Have to make this here because this is when I have access to the data...
	n.QueryModel, err = xmlquery.Parse(strings.NewReader(string(data)))
	if err != nil {
		log.Error(err)
	}

	return tr
}

func (p *Model) TCPStreamIndex() OptionalInt {
	return p.streamIndex("tcp")
}

func (p *Model) UDPStreamIndex() OptionalInt {
	return p.streamIndex("udp")
}

// Return NoneInt if not present.
func (p *Model) streamIndex(proto string) OptionalInt {
	if p == nil || p.QueryModel == nil {
		return NoneInt()
	}
	if showNode := xmlquery.FindOne(p.QueryModel, fmt.Sprintf("//field[@name='%s.stream']/@show", proto)); showNode != nil {
		idx, err := strconv.Atoi(showNode.InnerText())
		if err != nil {
			log.Warnf("Unexpected %s node innertext value %s", proto, showNode.InnerText())
		} else {
			return SomeInt(idx)
		}
	}
	return NoneInt()
}

func (p *Model) ApplyExpandedPaths(exp *ExpandedPaths) {
	if exp != nil {
		p.MakeParentLinks(exp) // TODO - fixup
		p.expandAllPaths(*exp)
	}
}

func (p *Model) expandAllPaths(exp ExpandedPaths) {
	for _, path := range exp {
		// path is [udp, udp.srcport,...]
		p.expandByPath(path)
	}
}

func (p *Model) expandByPath(path []string) {
	if len(path) == 0 {
		return
	}
	p2 := path[0]
	if p.Name == p2 {
		subpath := path[1:]
		if len(subpath) == 0 {
			// Only explicitly expand the leaf - the paths must include
			// a path ending at each node along the way for a complete path
			// expansion. This lets us collapse root nodes and preserve the
			// state of inner nodes
			p.Expanded = true
		} else {
			for _, ch := range p.Children_ {
				ch.expandByPath(subpath)
			}
		}
	}
}

func (p *Model) MakeParentLinks(exp *ExpandedPaths) {
	if p != nil {
		p.ExpandedFields = exp
		for _, ch := range p.Children_ {
			ch.Parent = p
			ch.MakeParentLinks(exp)
		}
	}
}

// SubtreeAtIndices walks Children_ by index sequence and returns the matching
// node, or nil if any index is out of bounds.
func (p *Model) SubtreeAtIndices(pos []int) *Model {
	cur := p
	for _, idx := range pos {
		if cur == nil || idx < 0 || idx >= len(cur.Children_) {
			return nil
		}
		cur = cur.Children_[idx]
	}
	return cur
}

// ExpandByIndices expands every node along the child index path pos.
// Unlike expandByPath, which only expands the leaf node, this opens all nodes in pos.
func (m *Model) ExpandByIndices(pos []int) {
	if m == nil {
		return
	}
	m.Expanded = true
	if len(pos) == 0 {
		return
	}
	if pos[0] < 0 || pos[0] >= len(m.Children_) {
		return
	}
	m.Children_[pos[0]].ExpandByIndices(pos[1:])
}

// ExpandForByte finds and expands the deepest PDML subtree covering byte offset pos
// (skipping the top-level frame child on the first hop, matching HexLayers) and
// returns its child index path along with the chosen leaf node.
func (m *Model) ExpandForByte(pos int) ([]int, *Model) {
	if m == nil {
		return nil, nil
	}
	cur := m
	finalPos := make([]int, 0)
	// Account for skipping the first top-level child ("frame") which spans the whole packet.
	hack := 1
	var leaf *Model
	for {
		chosenIdx := -1
		var chosenTree *Model
		if hack < len(cur.Children_) {
			for i, ch := range cur.Children_[hack:] {
				if ch.Pos <= pos && pos < ch.Pos+ch.Size {
					chosenTree = ch
					chosenIdx = i
				}
			}
		}
		if chosenTree == nil {
			break
		}
		chosenTree.SetCollapsed(false)
		finalPos = append(finalPos, chosenIdx+hack)
		cur = chosenTree
		leaf = chosenTree
		hack = 0
	}
	return finalPos, leaf
}

func (p *Model) removeUnneeded() *Model {
	if p.Hide {
		return nil
	}
	if p.Name == "geninfo" {
		return nil
	}
	if p.Name == "fake-field-wrapper" { // for now...
		return nil
	}
	ch := make([]*Model, 0, len(p.Children_))
	for _, c := range p.Children_ {
		nc := c.removeUnneeded()
		if nc != nil {
			ch = append(ch, nc)
		}
	}
	p.Children_ = ch
	return p
}

func (p *Model) HasChildren() bool {
	return len(p.Children_) > 0
}

func (p *Model) Leaf() string {
	return p.UiName
}

func (p *Model) String() string {
	return p.stringAt(1)
}

func (p *Model) stringAt(level int) string {
	x := make([]string, len(p.Children_))
	for i, t := range p.Children_ {
		x[i] = t.stringAt(level + 1)
	}
	for i := range x {
		x[i] = strings.Repeat(" ", 2*level) + x[i]
	}
	if len(x) == 0 {
		return fmt.Sprintf("[%s]", p.UiName)
	}
	return fmt.Sprintf("[%s]\n%s", p.UiName, strings.Join(x, "\n"))
}

func (p *Model) PathToRoot() []string {
	if p == nil {
		return []string{}
	}
	return append(p.Parent.PathToRoot(), p.Name)
}

func (p *Model) IsCollapsed() bool {
	return !p.Expanded
}

func (p *Model) SetCollapsed(isCollapsed bool) {
	if p == nil {
		return
	}
	p.Expanded = !isCollapsed
	if p.ExpandedFields == nil {
		return
	}
	path := p.PathToRoot()
	if p.Expanded {
		// We need to add an expanded entry for [/], [/, tcp], [/, tcp, tcp.srcport] - because
		// expanding a node implicitly expands all parent nodes. But contracting an outer node
		// should leave the expanded state of inner nodes alone.
		for i := 0; i < len(path); i++ {
			p.ExpandedFields.addExpanded(path[0 : i+1])
		}
	} else {
		p.ExpandedFields.removeExpanded(path)
	}
}

func (m *ExpandedPaths) addExpanded(path []string) bool {
	for _, p := range *m {
		if reflect.DeepEqual(p, path) {
			return false
		}
	}
	*m = append(*m, path)
	return true
}

func (m *ExpandedPaths) removeExpanded(path []string) bool {
	for i, p := range *m {
		if reflect.DeepEqual(p, path) {
			*m = append((*m)[:i], (*m)[i+1:]...)
			return true
		}
	}
	return false
}

//======================================================================
// Local Variables:
// mode: Go
// fill-column: 110
// End:

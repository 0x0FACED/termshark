// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package ui

import (
	"github.com/gcla/gowid"
	"github.com/gcla/gowid/widgets/tree"
	"github.com/0x0FACED/termshark/v2/pkg/pdmltree"
	"github.com/0x0FACED/termshark/v2/widgets/hexdumper2"
)

//======================================================================

type emptyPdmlIterator struct{}

var _ tree.IIterator = emptyPdmlIterator{}

func (emptyPdmlIterator) Next() bool {
	return false
}

func (emptyPdmlIterator) Value() tree.IModel {
	panic("Should not call")
}

type pdmlIterator struct {
	tree *pdmltree.Model
	pos  int
}

var _ tree.IIterator = (*pdmlIterator)(nil)

func (p *pdmlIterator) Next() bool {
	p.pos++
	return (p.pos - 1) < len(p.tree.Children_)
}

func (p *pdmlIterator) Value() tree.IModel {
	return (*gowidPdmlModel)(p.tree.Children_[p.pos-1])
}

type pdmlExpandedIterator struct {
	tree *gowidPdmlExpandedModel
	pos  int
}

var _ tree.IIterator = (*pdmlExpandedIterator)(nil)

func (p *pdmlExpandedIterator) Next() bool {
	p.pos++
	return (p.pos - 1) < len(p.tree.Children_)
}

func (p *pdmlExpandedIterator) Value() tree.IModel {
	return (*gowidPdmlExpandedModel)(p.tree.Children_[p.pos-1])
}

//======================================================================

// gowidPdmlModel adapts *pdmltree.Model to Gowid's tree.IModel and tree.ICollapsible.
type gowidPdmlModel pdmltree.Model

var _ tree.IModel = (*gowidPdmlModel)(nil)
var _ tree.ICollapsible = (*gowidPdmlModel)(nil)

func wrapGowidPdml(m *pdmltree.Model) *gowidPdmlModel {
	return (*gowidPdmlModel)(m)
}

func (p *gowidPdmlModel) PDMLModel() *pdmltree.Model {
	return (*pdmltree.Model)(p)
}

func (p *gowidPdmlModel) Children() tree.IIterator {
	if p.Expanded {
		return &pdmlIterator{tree: p.PDMLModel()}
	}
	return emptyPdmlIterator{}
}

func (p *gowidPdmlModel) Leaf() string {
	return p.PDMLModel().Leaf()
}

func (p *gowidPdmlModel) HasChildren() bool {
	return p.PDMLModel().HasChildren()
}

func (p *gowidPdmlModel) String() string {
	return p.PDMLModel().String()
}

func (p *gowidPdmlModel) IsCollapsed() bool {
	return p.PDMLModel().IsCollapsed()
}

func (p *gowidPdmlModel) SetCollapsed(app gowid.IApp, isCollapsed bool) {
	p.PDMLModel().SetCollapsed(isCollapsed)
}

// gowidPdmlExpandedModel traverses all PDML nodes regardless of Expanded state.
type gowidPdmlExpandedModel pdmltree.Model

var _ tree.IModel = (*gowidPdmlExpandedModel)(nil)

func (p *gowidPdmlExpandedModel) PDMLModel() *pdmltree.Model {
	return (*pdmltree.Model)(p)
}

func (p *gowidPdmlExpandedModel) Children() tree.IIterator {
	return &pdmlExpandedIterator{tree: p}
}

func (p *gowidPdmlExpandedModel) Leaf() string {
	return p.PDMLModel().Leaf()
}

func (p *gowidPdmlExpandedModel) String() string {
	return p.PDMLModel().String()
}

// pdmlHexLayers converts UI-free pdmltree.HexLayer ranges into hexdumper2 stylers.
func pdmlHexLayers(m *pdmltree.Model, pos int, includeFirst bool) []hexdumper2.LayerStyler {
	if m == nil {
		return nil
	}
	raw := m.HexLayers(pos, includeFirst)
	res := make([]hexdumper2.LayerStyler, 0, len(raw))
	for _, layer := range raw {
		unselected := "hex-layer-unselected"
		selected := "hex-layer-selected"
		if layer.Kind == pdmltree.HexLayerField {
			unselected = "hex-field-unselected"
			selected = "hex-field-selected"
		}
		res = append(res, hexdumper2.LayerStyler{
			Start:         layer.Start,
			End:           layer.End,
			ColUnselected: unselected,
			ColSelected:   selected,
		})
	}
	return res
}

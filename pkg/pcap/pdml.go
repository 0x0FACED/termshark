// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package pcap

import (
	"bytes"
	"encoding/xml"
	"io"

	"github.com/mreiferson/go-snappystream"
	log "github.com/sirupsen/logrus"
)

//======================================================================

type PdmlEntry interface {
	Packet() PdmlPacket
}

type PdmlPacket struct {
	XMLName xml.Name `xml:"packet"`
	Content []byte   `xml:",innerxml"`
}

var _ PdmlEntry = PdmlPacket{}

func (p PdmlPacket) Packet() PdmlPacket {
	return p
}

//======================================================================

type SnappiedPdmlPacket struct {
	Data bytes.Buffer
}

var _ PdmlEntry = SnappiedPdmlPacket{}

func (p SnappiedPdmlPacket) Packet() PdmlPacket {
	return p.Uncompress()
}

func (p SnappiedPdmlPacket) Uncompress() PdmlPacket {
	r := snappystream.NewReader(bytes.NewReader(p.Data.Bytes()), false)
	content, err := io.ReadAll(r)
	if err != nil {
		log.Errorf("Could not decode snappy PDML packet: %v", err)
		return PdmlPacket{}
	}
	return PdmlPacket{
		XMLName: xml.Name{Local: "packet"},
		Content: content,
	}
}

func SnappyPdmlPacket(p PdmlPacket) PdmlEntry {
	res := SnappiedPdmlPacket{}
	w := snappystream.NewBufferedWriter(&res.Data)
	if _, err := w.Write(p.Content); err != nil {
		log.Errorf("Could not encode snappy PDML packet: %v", err)
		return p
	}
	if err := w.Close(); err != nil {
		log.Errorf("Could not finalize snappy PDML packet: %v", err)
		return p
	}
	return res
}

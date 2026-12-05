// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package pcap

import (
	"bytes"
	"compress/gzip"
	"encoding/gob"
	"encoding/xml"
	"io"

	"github.com/mreiferson/go-snappystream"
	log "github.com/sirupsen/logrus"
)

//======================================================================

type IPdmlPacket interface {
	Packet() PdmlPacket
}

type PdmlPacket struct {
	XMLName xml.Name `xml:"packet"`
	Content []byte   `xml:",innerxml"`
}

var _ IPdmlPacket = PdmlPacket{}

func (p PdmlPacket) Packet() PdmlPacket {
	return p
}

//======================================================================

type GzippedPdmlPacket struct {
	Data bytes.Buffer
}

var _ IPdmlPacket = GzippedPdmlPacket{}

func (p GzippedPdmlPacket) Packet() PdmlPacket {
	return p.Uncompress()
}

func (p GzippedPdmlPacket) Uncompress() PdmlPacket {
	greader, err := gzip.NewReader(&p.Data)
	if err != nil {
		log.Errorf("Could not open gzipped PDML packet: %v", err)
		return PdmlPacket{}
	}
	defer greader.Close()
	decoder := gob.NewDecoder(greader)
	var res PdmlPacket
	err = decoder.Decode(&res)
	if err != nil {
		log.Errorf("Could not decode gzipped PDML packet: %v", err)
		return PdmlPacket{}
	}

	return res
}

func GzipPdmlPacket(p PdmlPacket) IPdmlPacket {
	res := GzippedPdmlPacket{}
	gwriter := gzip.NewWriter(&res.Data)
	encoder := gob.NewEncoder(gwriter)
	if err := encoder.Encode(p); err != nil {
		log.Errorf("Could not encode gzipped PDML packet: %v", err)
		return p
	}
	if err := gwriter.Close(); err != nil {
		log.Errorf("Could not finalize gzipped PDML packet: %v", err)
		return p
	}
	return res
}

//======================================================================

type SnappiedPdmlPacket struct {
	Data bytes.Buffer
}

var _ IPdmlPacket = SnappiedPdmlPacket{}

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

func SnappyPdmlPacket(p PdmlPacket) IPdmlPacket {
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

func snappy(p interface{}, w io.Writer) error {
	gwriter := snappystream.NewBufferedWriter(w)
	encoder := gob.NewEncoder(gwriter)
	if err := encoder.Encode(p); err != nil {
		return err
	}
	return gwriter.Close()
}

func unsnappy(res interface{}, r io.Reader) error {
	greader := snappystream.NewReader(r, false)
	decoder := gob.NewDecoder(greader)
	return decoder.Decode(res)
}

// SnappyMe compresses the object within interface p to the
// writer w.
func SnappyMe(p interface{}, w io.Writer) {
	if err := snappy(p, w); err != nil {
		log.Errorf("Could not snappy-encode payload: %v", err)
	}
}

// UnsnappyMe decompresses from reader r into res. Afterwards,
// res will be an interface whose type is a pointer to whatever
// was serialized in the first place.
func UnsnappyMe(res interface{}, r io.Reader) {
	if err := unsnappy(res, r); err != nil {
		log.Errorf("Could not snappy-decode payload: %v", err)
	}
}

//======================================================================
// Local Variables:
// mode: Go
// fill-column: 78
// End:

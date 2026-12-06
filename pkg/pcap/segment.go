// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package pcap

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	log "github.com/sirupsen/logrus"
)

type captureFormat int

const (
	captureFormatUnknown captureFormat = iota
	captureFormatPcapNG
	captureFormatPcapLE
	captureFormatPcapBE
)

const (
	pcapngSHBType        uint32 = 0x0A0D0D0A
	pcapngByteOrderMagic uint32 = 0x1A2B3C4D
	maxSegmentBlockSize         = 32 * 1024 * 1024
)

func detectCaptureFormat(path string) (captureFormat, error) {
	f, err := os.Open(path)
	if err != nil {
		return captureFormatUnknown, err
	}
	defer f.Close()

	var hdr [4]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return captureFormatUnknown, err
	}
	return detectCaptureFormatBytes(hdr[:]), nil
}

func detectCaptureFormatBytes(hdr []byte) captureFormat {
	if len(hdr) < 4 {
		return captureFormatUnknown
	}
	switch {
	case bytes.Equal(hdr, []byte{0x0a, 0x0d, 0x0d, 0x0a}):
		return captureFormatPcapNG
	case bytes.Equal(hdr, []byte{0xd4, 0xc3, 0xb2, 0xa1}),
		bytes.Equal(hdr, []byte{0x4d, 0x3c, 0xb2, 0xa1}):
		return captureFormatPcapLE
	case bytes.Equal(hdr, []byte{0xa1, 0xb2, 0xc3, 0xd4}),
		bytes.Equal(hdr, []byte{0xa1, 0xb2, 0x3c, 0x4d}):
		return captureFormatPcapBE
	default:
		return captureFormatUnknown
	}
}

// extractCompleteChunk splits complete, aligned capture blocks/records from buf
// so partial writes from a live capture child are never appended mid-record.
func extractCompleteChunk(buf []byte, dstFmt captureFormat, srcHeaderSkipped *bool, ngBigEndian *bool) (consumed int, forward []byte, ok bool) {
	switch dstFmt {
	case captureFormatPcapNG:
		for len(buf) >= 12 {
			// SHB type is palindromic (0x0A0D0D0A), so check it before reading lengths.
			if bytes.Equal(buf[0:4], []byte{0x0a, 0x0d, 0x0d, 0x0a}) {
				if binary.LittleEndian.Uint32(buf[8:12]) == pcapngByteOrderMagic {
					*ngBigEndian = false
				} else if binary.BigEndian.Uint32(buf[8:12]) == pcapngByteOrderMagic {
					*ngBigEndian = true
				} else {
					return consumed, forward, false
				}
			}

			var order binary.ByteOrder = binary.LittleEndian
			if *ngBigEndian {
				order = binary.BigEndian
			}

			totalLen := order.Uint32(buf[4:8])
			if totalLen < 12 || totalLen > maxSegmentBlockSize || totalLen%4 != 0 {
				return consumed, forward, false
			}
			if len(buf) < int(totalLen) {
				break
			}
			trailerLen := order.Uint32(buf[totalLen-4 : totalLen])
			if trailerLen != totalLen {
				// Partial write or inconsistent block; wait for remaining bytes.
				break
			}

			forward = append(forward, buf[:totalLen]...)
			buf = buf[totalLen:]
			consumed += int(totalLen)
		}
		return consumed, forward, true

	case captureFormatPcapLE, captureFormatPcapBE:
		if !*srcHeaderSkipped {
			if len(buf) < 24 {
				return 0, nil, true
			}
			srcFmt := detectCaptureFormatBytes(buf[:4])
			if srcFmt != dstFmt {
				return 0, nil, false
			}
			*srcHeaderSkipped = true
			buf = buf[24:]
			consumed += 24
		}

		var order binary.ByteOrder = binary.LittleEndian
		if dstFmt == captureFormatPcapBE {
			order = binary.BigEndian
		}

		for len(buf) >= 16 {
			inclLen := order.Uint32(buf[8:12])
			if inclLen > maxSegmentBlockSize {
				return consumed, forward, false
			}
			recLen := 16 + int(inclLen)
			if len(buf) < recLen {
				break
			}
			forward = append(forward, buf[:recLen]...)
			buf = buf[recLen:]
			consumed += recLen
		}
		return consumed, forward, true

	default:
		return 0, nil, false
	}
}

// segmentForwarder tails complete capture blocks/records from srcPath (written by
// a resumed capture process) and appends them to dstPath (tailed by PSML/PDML).
type segmentForwarder struct {
	dstPath string
	srcPath string
	dstFmt  captureFormat

	mu               sync.Mutex
	dstFile          *os.File
	srcOffset        int64
	pending          []byte
	srcHeaderSkipped bool
	ngBigEndian      bool
	forwardedBytes   int64
	closed           bool

	cancel context.CancelFunc
	doneCh chan struct{}
}

func startSegmentForwarder(parentCtx context.Context, dstPath, srcPath string) (*segmentForwarder, error) {
	dstFmt, err := detectCaptureFormat(dstPath)
	if err != nil {
		return nil, err
	}
	if dstFmt == captureFormatUnknown {
		return nil, fmt.Errorf("unsupported capture format in %s", dstPath)
	}

	dstFile, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(parentCtx)
	f := &segmentForwarder{
		dstPath: dstPath,
		srcPath: srcPath,
		dstFmt:  dstFmt,
		dstFile: dstFile,
		cancel:  cancel,
		doneCh:  make(chan struct{}),
	}

	go f.loop(ctx)
	return f, nil
}

func (f *segmentForwarder) loop(ctx context.Context) {
	defer close(f.doneCh)

	var watcher *fsnotify.Watcher
	var watchEvents <-chan fsnotify.Event
	var watchErrors <-chan error
	watchingSrc := false

	if w, err := fsnotify.NewWatcher(); err == nil {
		watcher = w
		watchEvents = w.Events
		watchErrors = w.Errors
		defer watcher.Close()
	}

	ensureWatch := func() {
		if watcher == nil || watchingSrc {
			return
		}
		if err := watcher.Add(f.srcPath); err == nil {
			watchingSrc = true
		}
	}

	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()

	for {
		ensureWatch()
		f.drainOnce()

		select {
		case <-ctx.Done():
			return
		case ev, ok := <-watchEvents:
			if !ok {
				watchEvents = nil
				continue
			}
			if ev.Name == f.srcPath && ev.Has(fsnotify.Remove) {
				// dumpcap fallback removed srcPath before tshark recreated it.
				f.resetSourceState()
				watchingSrc = false
			}
		case _, ok := <-watchErrors:
			if !ok {
				watchErrors = nil
			}
		case <-ticker.C:
		}
	}
}

func (f *segmentForwarder) resetSourceState() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.srcOffset = 0
	f.pending = nil
	f.srcHeaderSkipped = false
	f.ngBigEndian = false
}

func (f *segmentForwarder) drainOnce() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.dstFile == nil {
		return
	}

	fi, err := os.Stat(f.srcPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && f.srcOffset > 0 {
			f.srcOffset = 0
			f.pending = nil
			f.srcHeaderSkipped = false
			f.ngBigEndian = false
		}
		return
	}

	if fi.Size() < f.srcOffset {
		// Truncated / recreated file.
		f.srcOffset = 0
		f.pending = nil
		f.srcHeaderSkipped = false
		f.ngBigEndian = false
	}

	if fi.Size() == f.srcOffset && len(f.pending) == 0 {
		return
	}

	src, err := os.Open(f.srcPath)
	if err != nil {
		return
	}
	defer src.Close()

	if f.srcOffset > 0 {
		if _, err := src.Seek(f.srcOffset, io.SeekStart); err != nil {
			return
		}
	}

	chunk, err := io.ReadAll(src)
	if err != nil {
		return
	}
	if len(chunk) > 0 {
		f.srcOffset += int64(len(chunk))
		f.pending = append(f.pending, chunk...)
	}

	if len(f.pending) == 0 {
		return
	}

	consumed, forward, ok := extractCompleteChunk(f.pending, f.dstFmt, &f.srcHeaderSkipped, &f.ngBigEndian)
	if !ok {
		log.Warnf("Stopping segment forwarding from %s due to incompatible/corrupt framing", f.srcPath)
		return
	}
	if consumed > 0 {
		f.pending = append(f.pending[:0], f.pending[consumed:]...)
	}
	if len(forward) > 0 {
		n, writeErr := f.dstFile.Write(forward)
		f.forwardedBytes += int64(n)
		if writeErr != nil {
			log.Warnf("Failed appending resumed capture data to %s: %v", f.dstPath, writeErr)
		}
	}
}

func (f *segmentForwarder) StopAndFlush() int64 {
	if f == nil {
		return 0
	}
	if f.cancel != nil {
		f.cancel()
	}
	<-f.doneCh
	f.drainOnce()

	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		if f.dstFile != nil {
			_ = f.dstFile.Sync()
			_ = f.dstFile.Close()
			f.dstFile = nil
		}
	}
	_ = os.Remove(f.srcPath)
	return f.forwardedBytes
}

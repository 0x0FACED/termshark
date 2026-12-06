// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

// Package lifecycle provides centralized goroutine lifecycle tracking for
// coordinating clean shutdown without package-global WaitGroups.
package lifecycle

import (
	"sync"
	"sync/atomic"
)

// Tracker tracks active background goroutines so callers can wait for clean
// shutdown without sharing package-level WaitGroups. A nil *Tracker is safe
// to use and runs goroutines without tracking.
type Tracker struct {
	wg     sync.WaitGroup
	active atomic.Int64
}

// New creates a new Tracker.
func New() *Tracker {
	return &Tracker{}
}

// First returns the first non-nil Tracker in trackers, or nil if none is set.
func First(trackers ...*Tracker) *Tracker {
	for _, t := range trackers {
		if t != nil {
			return t
		}
	}
	return nil
}

// Go spawns fn in a background goroutine tracked by t and any non-nil extra
// trackers. Passing a nil fn is a no-op.
func (t *Tracker) Go(fn func(), extra ...*Tracker) {
	if fn == nil {
		return
	}
	t.Add(1)
	for _, tr := range extra {
		tr.Add(1)
	}
	go func() {
		defer t.Done()
		for _, tr := range extra {
			defer tr.Done()
		}
		fn()
	}()
}

// Add increments the tracked goroutine count by delta.
func (t *Tracker) Add(delta int) {
	if t == nil {
		return
	}
	t.active.Add(int64(delta))
	t.wg.Add(delta)
}

// Done decrements the tracked goroutine count by one.
func (t *Tracker) Done() {
	if t == nil {
		return
	}
	t.active.Add(-1)
	t.wg.Done()
}

// Wait blocks until all tracked goroutines have finished.
func (t *Tracker) Wait() {
	if t == nil {
		return
	}
	t.wg.Wait()
}

// Active returns the current number of tracked goroutines.
func (t *Tracker) Active() int {
	if t == nil {
		return 0
	}
	return int(t.active.Load())
}

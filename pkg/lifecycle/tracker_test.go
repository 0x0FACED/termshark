// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package lifecycle

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTrackerGoAndWait(t *testing.T) {
	tr := New()
	secondary := New()

	var count atomic.Int32
	for i := 0; i < 10; i++ {
		tr.Go(func() {
			count.Add(1)
		}, secondary)
	}

	tr.Wait()
	secondary.Wait()
	require.Equal(t, int32(10), count.Load())
	require.Equal(t, 0, tr.Active())
	require.Equal(t, 0, secondary.Active())
}

func TestNilTrackerSafe(t *testing.T) {
	var tr *Tracker
	done := make(chan struct{})
	tr.Go(func() {
		close(done)
	})
	<-done
	tr.Wait()
	require.Equal(t, 0, tr.Active())
}

func TestTrackerNilFnNoOp(t *testing.T) {
	tr := New()
	tr.Go(nil)
	require.Equal(t, 0, tr.Active())
	tr.Wait()
}

func TestTrackerWaitTimeout(t *testing.T) {
	var nilTr *Tracker
	require.True(t, nilTr.WaitTimeout(10*time.Millisecond))

	tr := New()
	release := make(chan struct{})
	tr.Go(func() {
		<-release
	})

	require.False(t, tr.WaitTimeout(25*time.Millisecond))
	require.Equal(t, 1, tr.Active())

	close(release)
	require.True(t, tr.WaitTimeout(time.Second))
	require.Equal(t, 0, tr.Active())
}

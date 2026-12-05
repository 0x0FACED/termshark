// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package confwatcher

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConfigWatcherDetectsChangesAndClosesCleanly(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "termshark.toml")
	require.NoError(t, os.WriteFile(cfgFile, []byte("[main]\n"), 0644))

	var wg sync.WaitGroup
	oldWG := Goroutinewg
	Goroutinewg = &wg
	t.Cleanup(func() {
		wg.Wait()
		Goroutinewg = oldWG
	})

	cw, err := newForPath(cfgFile)
	require.NoError(t, err)
	require.NotNil(t, cw)
	t.Cleanup(func() {
		cw.Close()
	})

	require.NoError(t, os.WriteFile(cfgFile, []byte("[main]\ndark-mode = true\n"), 0644))

	select {
	case <-cw.ConfigChanged():
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ConfigChanged notification")
	}
}

func TestConfigWatcherMissingFileDoesNotPanic(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.toml")

	var wg sync.WaitGroup
	oldWG := Goroutinewg
	Goroutinewg = &wg
	t.Cleanup(func() {
		wg.Wait()
		Goroutinewg = oldWG
	})

	cw, err := newForPath(missing)
	require.NoError(t, err)
	require.NotNil(t, cw)
	cw.Close()
	wg.Wait()
}

func TestConfigWatcherClosesWithoutDeadlockWhenUnreadEventsExist(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "termshark.toml")
	require.NoError(t, os.WriteFile(cfgFile, []byte("[main]\n"), 0644))

	var wg sync.WaitGroup
	oldWG := Goroutinewg
	Goroutinewg = &wg
	t.Cleanup(func() {
		wg.Wait()
		Goroutinewg = oldWG
	})

	cw, err := newForPath(cfgFile)
	require.NoError(t, err)
	require.NotNil(t, cw)

	for i := 0; i < 3; i++ {
		require.NoError(t, os.WriteFile(cfgFile, []byte("[main]\ntest = true\n"), 0644))
		time.Sleep(15 * time.Millisecond)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		cw.Close()
		cw.Close()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ConfigWatcher.Close deadlocked with unread events")
	}
}

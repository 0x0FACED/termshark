// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package profiles

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestProfilesInheritanceAndUnsetSemantics(t *testing.T) {
	vd := viper.New()
	vd.Set("main.str", "def-val")
	vd.Set("main.flag", true)
	vd.Set("main.num", 42)

	vp := viper.New()
	vp.Set("main.str", "")     // empty string counts as unset and falls back to default
	vp.Set("main.flag", false) // explicit false overrides default true
	vp.Set("main.num", 0)      // explicit 0 overrides default 42

	require.Equal(t, "def-val", ConfStringFrom(vp, vd, "main.str", "fallback"))
	require.False(t, confBoolLocked(vp, vd, "main.flag", true))
	require.Equal(t, 0, confIntLocked(vp, vd, "main.num", 99))

	vp.Set("main.str", "prof-val")
	require.Equal(t, "prof-val", ConfStringFrom(vp, vd, "main.str", "fallback"))
	require.Equal(t, "fallback", ConfStringFrom(vp, vd, "main.missing", "fallback"))
}

func TestReadDefaultConfigAndPersistError(t *testing.T) {
	dir := t.TempDir()
	oldDefault, oldProfile, oldName := vDefault, vProfile, currentName
	vDefault, vProfile, currentName = viper.New(), nil, ""
	t.Cleanup(func() {
		vDefault, vProfile, currentName = oldDefault, oldProfile, oldName
	})

	require.NoError(t, ReadDefaultConfig(dir))
	require.NoError(t, SetConfErr("main.test-key", "hello"))
	require.Equal(t, "hello", ConfString("main.test-key", ""))

	// Reload from disk to verify persistence.
	vDefault = viper.New()
	require.NoError(t, ReadDefaultConfig(dir))
	require.Equal(t, "hello", ConfString("main.test-key", ""))

	// Make config file read-only (and verify SetConfErr / DeleteConfErr return errors unless running as root).
	if os.Geteuid() != 0 {
		cfgPath := filepath.Join(dir, "termshark.toml")
		require.NoError(t, os.Chmod(cfgPath, 0444))
		t.Cleanup(func() { _ = os.Chmod(cfgPath, 0644) })
		require.Error(t, SetConfErr("main.test-key", "blocked"))
		require.Error(t, DeleteConfErr("main.test-key"))
	}
}

func TestProfileCopyToUseAndDeleteInIsolatedDir(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "profiles"), 0o755))
	oldDefault, oldProfile, oldName, oldDefDir := vDefault, vProfile, currentName, defaultConfigDir
	vDefault, vProfile, currentName, defaultConfigDir = viper.New(), nil, "", ""
	t.Cleanup(func() {
		vDefault, vProfile, currentName, defaultConfigDir = oldDefault, oldProfile, oldName, oldDefDir
	})

	require.NoError(t, ReadDefaultConfig(dir))
	require.NoError(t, CopyToAndUse("staging"))
	require.Equal(t, "staging", CurrentName())
	require.Contains(t, AllNonDefaultNames(), "staging")

	require.NoError(t, SetConfErr("main.custom-flag", "yes"))
	require.Equal(t, "yes", ConfString("main.custom-flag", ""))

	require.NoError(t, Use("default"))
	require.Equal(t, "default", CurrentName())
	require.Equal(t, "", ConfString("main.custom-flag", ""))

	require.NoError(t, Delete("staging"))
	require.NotContains(t, AllNonDefaultNames(), "staging")
}

func TestProfilesConcurrentAccessNoDeadlockOrRace(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "profiles"), 0o755))
	oldDefault, oldProfile, oldName, oldDefDir := vDefault, vProfile, currentName, defaultConfigDir
	vDefault, vProfile, currentName, defaultConfigDir = viper.New(), nil, "", ""
	t.Cleanup(func() {
		vDefault, vProfile, currentName, defaultConfigDir = oldDefault, oldProfile, oldName, oldDefDir
	})

	require.NoError(t, ReadDefaultConfig(dir))
	require.NoError(t, CopyToAndUse("worker"))

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				_ = Current()
				_ = CurrentName()
				_ = Default()
				_ = ConfKeyExists("main.dark-mode")
				_ = ConfString("main.theme", "default")
				_ = ConfBool("main.dark-mode", true)
				_ = ConfInt("main.disk-cache-size-mb", 10)
				_ = ConfStringSlice("main.recent-filters", nil)
				if id == 0 {
					_ = SetConfErr("main.theme", "nord")
					if i%2 == 0 {
						_ = Use("default")
					} else {
						_ = Use("worker")
					}
				}
			}
		}(g)
	}
	wg.Wait()
}

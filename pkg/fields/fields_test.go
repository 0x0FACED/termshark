// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source code is governed by the MIT license
// that can be found in the LICENSE file.

package fields

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

//======================================================================

func TestFields1(t *testing.T) {

	fields := New()
	err := fields.InitNoCache()
	assert.NoError(t, err)

	m1, ok := fields.ser.Fields.(map[string]interface{})["tcp"]
	assert.Equal(t, true, ok)

	m2, ok := m1.(map[string]interface{})["port"]
	assert.Equal(t, true, ok)

	assert.IsType(t, Field{}, m2)
	assert.Equal(t, m2.(Field).Type, FT_UINT16)
}

func TestFieldsErrorsAndMalformedLines(t *testing.T) {
	t.Run("missing tshark returns error without panic", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
		t.Setenv("PATH", t.TempDir())

		f := New()
		err := f.Init()
		require.Error(t, err)
		require.Nil(t, f.ser)
	})

	t.Run("non-zero exit returns error", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "tshark"), []byte("#!/bin/sh\nexit 2\n"), 0755))
		t.Setenv("PATH", dir)

		f := New()
		err := f.InitNoCache()
		require.Error(t, err)
		require.Nil(t, f.ser)
	})

	t.Run("short lines and field/map collisions do not panic", func(t *testing.T) {
		dir := t.TempDir()
		script := "#!/bin/sh\nprintf 'P\\tShort\\nF\\tBad\\nF\\tFoo\\tfoo.bar\\tFT_STRING\\nF\\tFooSub\\tfoo.bar.baz\\tFT_UINT8\\nP\\tTCP\\ttcp\\n'\n"
		require.NoError(t, os.WriteFile(filepath.Join(dir, "tshark"), []byte(script), 0755))
		t.Setenv("PATH", dir)

		f := New()
		err := f.InitNoCache()
		require.NoError(t, err)
		ok, fld := f.LookupField("foo.bar")
		require.True(t, ok)
		require.Equal(t, FT_STRING, fld.Type)
		ok, fld = f.LookupField("foo.bar.baz")
		require.True(t, ok)
		require.Equal(t, FT_UINT8, fld.Type)
		require.Equal(t, "UINT8", f.LookupTypeLabel("foo.bar.baz"))
		_, hasTCP := f.ser.Protocols["tcp"]
		require.True(t, hasTCP)
	})
}

//======================================================================
// Local Variables:
// mode: Go
// fill-column: 78
// End:

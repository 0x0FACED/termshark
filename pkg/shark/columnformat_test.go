// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source code is governed by the MIT license
// that can be found in the LICENSE file.

package shark

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

//======================================================================

func TestCF1(t *testing.T) {

	fields := &ColumnsFromTshark{}
	require.NoError(t, fields.InitNoCache())

	cfmap := make(map[string]PsmlColumnSpec)
	for _, f := range fields.fields {
		cfmap[f.Field.Token] = f
	}

	m1, ok := cfmap["%At"]
	assert.Equal(t, true, ok)
	assert.Equal(t, "Absolute time", m1.Name)

	m2, ok := cfmap["%rs"]
	assert.Equal(t, true, ok)
	assert.Equal(t, "Src addr (resolved)", m2.Name)
}

func TestParseTsharkColumnFormats(t *testing.T) {
	tests := []struct {
		name string
		out  string
	}{
		{"legacy", "%At\tAbsolute time\n%B    Cumulative Bytes\n%rs\tSrc addr (resolved)"},
		{"registered fields", "%At\tAbsolute time     \t_ws.col.abs_time\r\n%B\tCumulative Bytes  \t\r\n%rs\tSrc addr (resolved)\t_ws.col.res_src"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, []PsmlColumnSpec{
				{Field: PsmlField{Token: "%At"}, Name: "Absolute time"},
				{Field: PsmlField{Token: "%B"}, Name: "Cumulative Bytes"},
				{Field: PsmlField{Token: "%rs"}, Name: "Src addr (resolved)"},
			}, parseTsharkColumnFormats([]byte(tt.out)))
		})
	}
}

func TestInitFromCacheMissingTSharkNoPanic(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("PATH", t.TempDir())

	fields := &ColumnsFromTshark{}
	err := fields.InitFromCache()
	require.Error(t, err)
}

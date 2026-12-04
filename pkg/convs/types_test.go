// Copyright 2026 Termshark Contributors. All rights reserved. Use of this source
// code is governed by the MIT license that can be found in the LICENSE file.

package convs

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTransportConversationFiltersIPv4AndIPv6(t *testing.T) {
	tests := []struct {
		name     string
		builder  addrFilterBuilder
		addr     string
		port     string
		wantTo   string
		wantFrom string
		wantAny  string
	}{
		{
			name:     "tcp ipv4",
			builder:  TCP{},
			addr:     "192.0.2.1",
			port:     "443",
			wantTo:   "ip.dst == 192.0.2.1 && tcp.dstport == 443",
			wantFrom: "ip.src == 192.0.2.1 && tcp.srcport == 443",
			wantAny:  "ip.addr == 192.0.2.1 && tcp.port == 443",
		},
		{
			name:     "tcp ipv6",
			builder:  TCP{},
			addr:     "2001:db8::1",
			port:     "443",
			wantTo:   "ipv6.dst == 2001:db8::1 && tcp.dstport == 443",
			wantFrom: "ipv6.src == 2001:db8::1 && tcp.srcport == 443",
			wantAny:  "ipv6.addr == 2001:db8::1 && tcp.port == 443",
		},
		{
			name:     "udp ipv6 bracketed",
			builder:  UDP{},
			addr:     "[2001:db8::2]",
			port:     "53",
			wantTo:   "ipv6.dst == 2001:db8::2 && udp.dstport == 53",
			wantFrom: "ipv6.src == 2001:db8::2 && udp.srcport == 53",
			wantAny:  "ipv6.addr == 2001:db8::2 && udp.port == 53",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.wantTo, tt.builder.FilterTo(tt.addr, tt.port))
			require.Equal(t, tt.wantFrom, tt.builder.FilterFrom(tt.addr, tt.port))
			require.Equal(t, tt.wantAny, tt.builder.FilterAny(tt.addr, tt.port))
		})
	}
}

func TestTransportConversationFiltersAcceptedByTShark(t *testing.T) {
	if _, err := exec.LookPath("tshark"); err != nil {
		t.Skip("tshark not found on PATH")
	}

	emptyPcap := filepath.Join(t.TempDir(), "empty.pcap")
	ghdr := []byte{
		0xd4, 0xc3, 0xb2, 0xa1,
		0x02, 0x00, 0x04, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0xff, 0xff, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
	}
	require.NoError(t, os.WriteFile(emptyPcap, ghdr, 0644))

	filters := []string{
		TCP{}.FilterAny("2001:db8::1", "443"),
		TCP{}.FilterTo("2001:db8::1", "443"),
		TCP{}.FilterFrom("2001:db8::1", "443"),
		UDP{}.FilterAny("2001:db8::1", "53"),
		UDP{}.FilterTo("2001:db8::1", "53"),
		UDP{}.FilterFrom("2001:db8::1", "53"),
	}

	for _, expr := range filters {
		cmd := exec.Command("tshark", "-n", "-r", emptyPcap, "-Y", expr)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "tshark rejected filter %q: %s", expr, string(out))
	}
}

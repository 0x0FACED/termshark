// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package convs

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseConversationsAndBuildFilter(t *testing.T) {
	raw := `================================================================================
TCP Conversations
Filter:<No Filter>
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
[2001:db8::1]:443     <-> [2001:db8::2]:51234       2 200 bytes      3 300 bytes       5 500 bytes     0.000000000         0.1234
10.0.0.1:80           <-> 10.0.0.2:1234             1 100            2 200             3 300           0.500000000         0.0100
================================================================================
IPv4 Conversations
Filter:<No Filter>
10.0.0.1              <-> 10.0.0.2                  1 100            2 200             3 300           0.500000000         0.0100
================================================================================
`
	secs := ParseConversations(raw)
	require.Len(t, secs, 2)

	tcp := secs[0]
	require.Equal(t, "tcp", tcp.Short)
	require.True(t, tcp.HasPorts)
	require.Len(t, tcp.Rows, 2)
	require.Equal(t, "2001:db8::1", tcp.Rows[0][0])
	require.Equal(t, "443", tcp.Rows[0][1])
	require.Equal(t, "2001:db8::2", tcp.Rows[0][2])
	require.Equal(t, "51234", tcp.Rows[0][3])

	require.Equal(t, "ipv6.addr == 2001:db8::1 && tcp.port == 443 && ipv6.addr == 2001:db8::2 && tcp.port == 51234",
		tcp.BuildFilter(0, ConvBothAny))
	require.Equal(t, "ip.src == 10.0.0.1 && tcp.srcport == 80 && ip.dst == 10.0.0.2 && tcp.dstport == 1234",
		tcp.BuildFilter(1, ConvAtoB))
	require.Equal(t, "ip.src == 10.0.0.2 && tcp.srcport == 1234 && ip.dst == 10.0.0.1 && tcp.dstport == 80",
		tcp.BuildFilter(1, ConvBtoA))

	ipv4 := secs[1]
	require.Equal(t, "ip", ipv4.Short)
	require.False(t, ipv4.HasPorts)
	require.Equal(t, "ip.addr == 10.0.0.1 && ip.addr == 10.0.0.2", ipv4.BuildFilter(0, ConvBothAny))
}

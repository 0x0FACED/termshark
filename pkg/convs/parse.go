// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package convs

import (
	"bufio"
	"fmt"
	"strings"
)

//======================================================================

// ProtocolSection holds parsed conversation statistics for a single protocol tab
// returned by `tshark -z conv,...`.
type ProtocolSection struct {
	Name     string // Official section title e.g. "TCP", "IPv6"
	Short    string // Short protocol token e.g. "tcp", "ipv6"
	HasPorts bool
	Headers  []string
	Rows     [][]string
}

// ParseConversations parses stdout from `tshark -z conv,...` into per-protocol tables.
func ParseConversations(data string) []ProtocolSection {
	data = strings.ReplaceAll(data, "\r\n", "\n")

	sections := make([]ProtocolSection, 0, 5)
	var cur string
	var ports bool
	var hdrs []string
	var rows [][]string

	save := func() {
		if cur == "" {
			return
		}
		short := OfficialNameToType[cur]
		if short == "" {
			return
		}
		sections = append(sections, ProtocolSection{
			Name:     cur,
			Short:    short,
			HasPorts: ports,
			Headers:  hdrs,
			Rows:     rows,
		})
	}

	scanner := bufio.NewScanner(strings.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		var next string
		if n, err := fmt.Fscanf(strings.NewReader(line), "%s Conversations", &next); err == nil && n == 1 {
			save()
			cur = next
			rows = make([][]string, 0)
			ports = cur == "UDP" || cur == "TCP"
			if ports {
				hdrs = []string{
					"Addr A", "Port A", "Addr B", "Port B",
					"Pkts", "Bytes", "Pkts A→B", "Bytes A→B",
					"Pkts B→A", "Bytes B→A", "Start", "Durn",
				}
			} else {
				hdrs = []string{
					"Addr A", "Addr B",
					"Pkts", "Bytes", "Pkts A→B", "Bytes A→B",
					"Pkts B→A", "Bytes B→A", "Start", "Durn",
				}
			}
			continue
		}

		if cur == "" {
			continue
		}

		line = strings.ReplaceAll(line, " bytes", "")
		line = strings.ReplaceAll(line, "bytes", "")
		line = strings.ReplaceAll(line, " kB", "kB")
		line = strings.ReplaceAll(line, " MB", "MB")

		var addra, addrb, framesto, bytesto, framesfrom, bytesfrom, frames, bytes, start, durn string
		n, err := fmt.Fscanf(strings.NewReader(line), "%s <-> %s %s %s %s %s %s %s %s %s",
			&addra, &addrb,
			&framesto, &bytesto,
			&framesfrom, &bytesfrom,
			&frames, &bytes,
			&start, &durn,
		)
		if err != nil || n != 10 {
			continue
		}

		bytesto = restoreUnitSpaces(bytesto)
		bytesfrom = restoreUnitSpaces(bytesfrom)
		bytes = restoreUnitSpaces(bytes)

		if ports {
			hostA, portA, okA := splitHostPort(addra)
			hostB, portB, okB := splitHostPort(addrb)
			if okA && okB {
				rows = append(rows, []string{
					hostA, portA, hostB, portB,
					framesto, bytesto, framesfrom, bytesfrom,
					frames, bytes, start, durn,
				})
			}
		} else {
			rows = append(rows, []string{
				addra, addrb,
				framesto, bytesto, framesfrom, bytesfrom,
				frames, bytes, start, durn,
			})
		}
	}

	save()
	return sections
}

func restoreUnitSpaces(s string) string {
	s = strings.ReplaceAll(s, "kB", " kB")
	s = strings.ReplaceAll(s, "MB", " MB")
	return s
}

func splitHostPort(addr string) (host, port string, ok bool) {
	idx := strings.LastIndexByte(addr, ':')
	if idx <= 0 || idx == len(addr)-1 {
		return "", "", false
	}
	host = normalizeConvAddr(addr[:idx])
	port = addr[idx+1:]
	if host == "" {
		return "", "", false
	}
	return host, port, true
}

// ConvFilterMode selects which endpoints and directions to include in a conversation display filter.
type ConvFilterMode int

const (
	ConvBothAny ConvFilterMode = iota
	ConvAtoB
	ConvBtoA
	ConvOnlyA
	ConvOnlyB
)

// BuildFilter builds a Wireshark display filter for rowIdx inside sec.
func (sec ProtocolSection) BuildFilter(rowIdx int, mode ConvFilterMode) string {
	if rowIdx < 0 || rowIdx >= len(sec.Rows) {
		return ""
	}
	row := sec.Rows[rowIdx]

	var b addrFilterBuilder
	var aVals, bVals []string
	switch sec.Short {
	case "eth":
		b = Ethernet{}
		aVals, bVals = row[0:1], row[1:2]
	case "ip":
		b = IPv4{}
		aVals, bVals = row[0:1], row[1:2]
	case "ipv6":
		b = IPv6{}
		aVals, bVals = row[0:1], row[1:2]
	case "udp":
		b = UDP{}
		aVals, bVals = row[0:2], row[2:4]
	case "tcp":
		b = TCP{}
		aVals, bVals = row[0:2], row[2:4]
	default:
		return ""
	}

	switch mode {
	case ConvAtoB:
		return fmt.Sprintf("%s && %s", b.FilterFrom(aVals...), b.FilterTo(bVals...))
	case ConvBtoA:
		return fmt.Sprintf("%s && %s", b.FilterFrom(bVals...), b.FilterTo(aVals...))
	case ConvOnlyA:
		return b.FilterAny(aVals...)
	case ConvOnlyB:
		return b.FilterAny(bVals...)
	default:
		return fmt.Sprintf("%s && %s", b.FilterAny(aVals...), b.FilterAny(bVals...))
	}
}

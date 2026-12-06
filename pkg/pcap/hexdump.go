// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package pcap

func hexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func isBlankHexLine(line []byte) bool {
	for _, b := range line {
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			return false
		}
	}
	return true
}

// appendHexdumpLineBytes parses one `tshark -x` hex dump line (offset + space(s) + hex bytes + optional ASCII)
// without regex or string allocations. Returns false on blank/non-hex separator lines.
func appendHexdumpLineBytes(line []byte, dst *[]byte) bool {
	n := len(line)
	for n > 0 && (line[n-1] == '\n' || line[n-1] == '\r') {
		n--
	}
	if n == 0 {
		return false
	}

	// Offset field: >= 2 hex digits followed by at least one space.
	i := 0
	for i < n {
		if _, ok := hexNibble(line[i]); !ok {
			break
		}
		i++
	}
	if i < 2 || i >= n || line[i] != ' ' {
		return false
	}
	i++
	if i < n && line[i] == ' ' {
		i++
	}

	// Hex bytes section: up to 16 bytes per line with an optional midpoint extra space
	// after byte 8; 3+ spaces (two consecutive spaces after separator) starts ASCII.
	bytesOnLine := 0
	for i+1 < n && bytesOnLine < 16 {
		if line[i] == ' ' {
			if line[i+1] == ' ' {
				break
			}
			i++
			if i+1 >= n {
				break
			}
		}
		hi, ok1 := hexNibble(line[i])
		lo, ok2 := hexNibble(line[i+1])
		if !ok1 || !ok2 {
			break
		}
		if i+2 < n && line[i+2] != ' ' {
			break
		}
		*dst = append(*dst, (hi<<4)|lo)
		bytesOnLine++
		if i+2 >= n {
			break
		}
		i += 3
	}
	return bytesOnLine > 0
}

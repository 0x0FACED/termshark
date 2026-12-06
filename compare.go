// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package termshark

import (
	"net"
)

// IPCompare numerically compares IP addresses.
type IPCompare struct{}

func (s IPCompare) Less(i, j string) bool {
	x := net.ParseIP(i)
	y := net.ParseIP(j)
	if x != nil && y != nil {
		if len(x) != len(y) {
			return len(x) < len(y)
		}
		for k := 0; k < len(x); k++ {
			switch {
			case x[k] < y[k]:
				return true
			case y[k] < x[k]:
				return false
			}
		}
		return false
	} else if x != nil {
		return true
	} else if y != nil {
		return false
	}
	return i < j
}

// MACCompare numerically compares MAC addresses.
type MACCompare struct{}

func (s MACCompare) Less(i, j string) bool {
	x, errx := net.ParseMAC(i)
	y, erry := net.ParseMAC(j)
	if errx == nil && erry == nil {
		for k := 0; k < len(x); k++ {
			switch {
			case x[k] < y[k]:
				return true
			case y[k] < x[k]:
				return false
			}
		}
		return false
	} else if errx == nil {
		return true
	} else if erry == nil {
		return false
	}
	return i < j
}

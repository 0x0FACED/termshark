// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package fields

import (
	"os/exec"
	"sync"
	"syscall"
	"unicode"

	"github.com/0x0FACED/termshark/v2"
)

//======================================================================

// Validator validates Wireshark display filter expressions asynchronously or synchronously.
type Validator interface {
	SetValid(cb ValidateCallback)
	SetInvalid(cb ValidateCallback)
	SetKilled(cb ValidateCallback)
	SetEmpty(cv ValidateCallback)
	Kill() (bool, error)
	Validate(filter string)
}

// ValidateCallback receives the validated display filter string.
type ValidateCallback interface {
	Call(filter string)
}

// ValidateCallbackFunc adapts a plain function to ValidateCallback.
type ValidateCallbackFunc func(filter string)

func (f ValidateCallbackFunc) Call(filter string) {
	if f != nil {
		f(filter)
	}
}

// PrefixCompleterCallbackFunc adapts a plain function to PrefixCompleterCallback.
type PrefixCompleterCallbackFunc func(completions []string)

func (f PrefixCompleterCallbackFunc) Call(completions []string) {
	if f != nil {
		f(completions)
	}
}

// DisplayFilterValidator runs tshark against an empty pcap to check display filter syntax.
type DisplayFilterValidator struct {
	Valid     ValidateCallback
	Invalid   ValidateCallback
	KilledCB  ValidateCallback
	EmptyCB   ValidateCallback
	EmptyPcap string
	Cmd       *exec.Cmd

	mu     sync.Mutex
	killed bool
}

var _ Validator = (*DisplayFilterValidator)(nil)

func (f *DisplayFilterValidator) SetValid(cb ValidateCallback) {
	f.Valid = cb
}

func (f *DisplayFilterValidator) SetInvalid(cb ValidateCallback) {
	f.Invalid = cb
}

func (f *DisplayFilterValidator) SetKilled(cb ValidateCallback) {
	f.KilledCB = cb
}

func (f *DisplayFilterValidator) SetEmpty(cb ValidateCallback) {
	f.EmptyCB = cb
}

func (f *DisplayFilterValidator) Kill() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Cmd != nil {
		proc := f.Cmd.Process
		if proc != nil {
			f.killed = true
			return true, proc.Kill()
		}
	}
	return false, nil
}

func (f *DisplayFilterValidator) Validate(filter string) {
	if filter == "" {
		if f.EmptyCB != nil {
			f.EmptyCB.Call(filter)
		}
		return
	}

	emptyPcap := f.EmptyPcap
	if emptyPcap == "" {
		emptyPcap = termshark.CacheFile("empty.pcap")
	}

	cmd := exec.Command(termshark.TSharkBin(), []string{"-Y", filter, "-r", emptyPcap}...)
	f.mu.Lock()
	f.Cmd = cmd
	f.killed = false
	err := cmd.Start()
	f.mu.Unlock()

	if err == nil {
		err = cmd.Wait()
	}

	f.mu.Lock()
	wasKilled := f.killed
	f.Cmd = nil
	f.mu.Unlock()

	if err == nil {
		if f.Valid != nil {
			f.Valid.Call(filter)
		}
		return
	}

	isInvalid := false
	if exiterr, ok := err.(*exec.ExitError); ok {
		if status, ok := exiterr.Sys().(syscall.WaitStatus); ok {
			if status.Signaled() {
				wasKilled = true
			} else if !wasKilled && (status.ExitStatus() == 2 || status.ExitStatus() == 4) {
				// TShark 2/3 returns exit code 2 for invalid filters; TShark 4+ returns 4.
				isInvalid = true
			}
		}
	}

	switch {
	case wasKilled:
		if f.KilledCB != nil {
			f.KilledCB.Call(filter)
		}
	case isInvalid:
		if f.Invalid != nil {
			f.Invalid.Call(filter)
		}
	default:
		if f.KilledCB != nil {
			f.KilledCB.Call(filter)
		}
	}
}

// IsValidFilterRune reports whether r can be part of a display filter field token.
func IsValidFilterRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) || r == '-' || r == '_' || r == '.'
}

// FilterTokenBounds returns the byte [start, end) bounds of the filter field token
// surrounding byte offset cursor inside txt.
func FilterTokenBounds(txt string, cursor int) (start, end int) {
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(txt) {
		cursor = len(txt)
	}
	start = cursor
	for start > 0 && IsValidFilterRune(rune(txt[start-1])) {
		start--
	}
	end = cursor
	for end < len(txt) && IsValidFilterRune(rune(txt[end])) {
		end++
	}
	return start, end
}

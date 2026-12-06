// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"

	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/0x0FACED/termshark/v2/pkg/cli"
	"github.com/0x0FACED/termshark/v2/pkg/fields"
	"github.com/blang/semver"
	flags "github.com/jessevdk/go-flags"
	"github.com/mattn/go-isatty"
)

func execTSharkPassthru() int {
	tsharkBin, err := termshark.TSharkPath()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	args := make([]string, 0, len(os.Args))
	for _, arg := range os.Args[1:] {
		if !termshark.StringInSlice(arg, cli.TermsharkOnly) && !termshark.StringIsArgPrefixOf(arg, cli.TermsharkOnly) {
			args = append(args, arg)
		}
	}
	args = append([]string{tsharkBin}, args...)

	if runtime.GOOS != "windows" {
		if err := syscall.Exec(tsharkBin, args, os.Environ()); err != nil {
			fmt.Fprintf(os.Stderr, "Error execing tshark binary: %v\n", err)
			return 1
		}
		return 0
	}

	c := exec.Command(args[0], args[1:]...)
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	if err := c.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "Error starting tshark: %v\n", err)
		return 1
	}
	if err := c.Wait(); err != nil {
		fmt.Fprintf(os.Stderr, "Error waiting for tshark: %v\n", err)
		return 1
	}
	return 0
}

func handleCLIInfoFlags(opts cli.Termshark, tmFlags *flags.Parser) (handled bool, exitCode int) {
	if opts.Help {
		writeHelp(tmFlags, os.Stdout)
		return true, 0
	}
	if len(opts.Version) == 0 {
		return false, 0
	}

	res := 0
	writeVersion(os.Stdout)
	if len(opts.Version) > 1 {
		tsharkBin, err := termshark.TSharkPath()
		if err != nil {
			fmt.Fprint(os.Stderr, err.Error())
			return true, 1
		}
		ver, err := termshark.TSharkVersion(tsharkBin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Could not determine version of tshark from binary %s\n", tsharkBin)
			res = 1
		} else {
			writeTsharkVersion(tsharkBin, ver, os.Stdout)
		}
	}
	return true, res
}

func resolveTTY(opts cli.Termshark) (string, error) {
	usetty := opts.TtyValue()
	if usetty == "" {
		usetty = "/dev/tty"
	} else {
		ttyf, err := os.Open(usetty)
		if err != nil {
			return "", fmt.Errorf("Could not open terminal %s: %v.", usetty, err)
		}
		isTerm := isatty.IsTerminal(ttyf.Fd())
		ttyf.Close()
		if !isTerm {
			return "", fmt.Errorf("%s is not a terminal.", usetty)
		}
	}

	// Allow overriding TERM from config (e.g. under screen/tmux).
	if termVar := profiles.ConfString("main.term", ""); termVar != "" {
		fmt.Fprintf(os.Stderr, "Configuration file overrides TERM setting, using TERM=%s\n", termVar)
		os.Setenv("TERM", termVar)
	}
	return usetty, nil
}

func writeHelp(p *flags.Parser, w io.Writer) {
	fmt.Fprintf(w, "termshark %s\n\n", termshark.Version)
	fmt.Fprintln(w, "A wireshark-inspired terminal user interface for tshark. Analyze network traffic interactively from your terminal.")
	fmt.Fprintln(w, "See https://termshark.io for more information.")
	fmt.Fprintln(w)
	p.WriteHelp(w)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "If --pass-thru is true (or auto, and stdout is not a tty), tshark will be")
	fmt.Fprintln(w, "executed with the supplied command-line flags. You can provide")
	fmt.Fprintln(w, "tshark-specific flags and they will be passed through to tshark (-n, -d, -T,")
	fmt.Fprintln(w, "etc). For example:")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "$ termshark -r file.pcap -T psml -n | less")
	fmt.Fprintln(w)
}

func writeVersion(w io.Writer) {
	fmt.Fprintf(w, "termshark %s\n", termshark.Version)
}

func writeTsharkVersion(bin string, ver semver.Version, w io.Writer) {
	fmt.Fprintf(w, "using tshark %s (from %s)\n", ver.String(), bin)
}

type syncValidateCB struct {
	fn func()
}

func (s syncValidateCB) Call(string) {
	if s.fn != nil {
		s.fn()
	}
}

func validateDisplayFilterSync(expr string) error {
	var validErr error
	v := fields.DisplayFilterValidator{
		Valid:   syncValidateCB{},
		EmptyCB: syncValidateCB{},
		Invalid: syncValidateCB{fn: func() {
			validErr = fmt.Errorf("Invalid filter: %s", expr)
		}},
		KilledCB: syncValidateCB{fn: func() {
			validErr = fmt.Errorf("Could not validate filter: %s", expr)
		}},
	}
	v.Validate(expr)
	return validErr
}

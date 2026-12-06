// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/pkg/cli"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/system"
)

type resolvedSources struct {
	psrcs           []pcap.PacketSource
	fileSrcs        []pcap.PacketSource
	chooseInterface bool
	captureFilter   string
	displayFilter   string
}

func (r *resolvedSources) cleanup() {
	for _, psrc := range r.psrcs {
		if psrc == nil {
			continue
		}
		if remover, ok := psrc.(pcap.SourceRemover); ok {
			remover.Remove()
		}
	}
}

func resolvePacketSources(opts cli.Termshark, filterArgs []string) (*resolvedSources, error) {
	res := &resolvedSources{}

	pcapf := string(opts.Pcap)
	if pcapf == "" && len(opts.Ifaces) == 0 {
		pcapf = string(opts.Args.FilterOrPcap)
		if pcapf == "" {
			if termshark.IsTerminal(os.Stdin.Fd()) {
				pfile, err := system.PickFile()
				switch err {
				case nil:
					res.psrcs = append(res.psrcs, pcap.TemporaryFileSource{
						FileSource: pcap.FileSource{Filename: pfile},
					})
				case system.NoPicker:
					res.chooseInterface = true
				default:
					if toastErr := system.PickFileError(err.Error()); toastErr != nil {
						return res, fmt.Errorf("%s", toastErr.Error())
					}
					return res, fmt.Errorf("")
				}
			} else {
				res.psrcs = append(res.psrcs, pcap.FileSource{Filename: "-"})
			}
		}
	} else {
		filterArgs = append(filterArgs, opts.Args.FilterOrPcap)
	}

	if pcapf != "" && len(opts.Ifaces) > 0 {
		return res, fmt.Errorf("Please supply either a pcap or one or more live captures.")
	}

	if len(res.psrcs) == 0 {
		switch {
		case pcapf != "":
			res.psrcs = append(res.psrcs, pcap.FileSource{Filename: pcapf})
		case len(opts.Ifaces) > 0:
			for _, iface := range opts.Ifaces {
				res.psrcs = append(res.psrcs, pcap.InterfaceSource{Iface: iface})
			}
		}
	}

	if err := classifyPacketSources(res.psrcs); err != nil {
		return res, err
	}

	res.fileSrcs = pcap.FileSystemSources(res.psrcs)
	if len(res.fileSrcs) == 1 && len(res.psrcs) > 1 {
		return res, fmt.Errorf("You can't specify both a pcap and a live capture.")
	} else if len(res.fileSrcs) > 1 {
		return res, fmt.Errorf("You can't specify more than one pcap.")
	}

	if err := resolveFilters(opts, filterArgs, pcapf, res); err != nil {
		return res, err
	}

	return res, nil
}

func classifyPacketSources(psrcs []pcap.PacketSource) error {
	haveStdin := false
	for pi, psrc := range psrcs {
		if psrc.Name() == "-" {
			if haveStdin {
				return fmt.Errorf("Requested live capture %v (\"stdin\") cannot be supplied more than once.", psrc.Name())
			}
			if termshark.IsTerminal(os.Stdin.Fd()) {
				return fmt.Errorf("Requested live capture is %v (\"stdin\") but stdin is a tty.\nPerhaps you intended to pipe packet input to termshark?", psrc.Name())
			}
			if runtime.GOOS == "windows" {
				return fmt.Errorf("Sorry, termshark does not yet support piped input on Windows.")
			}
			psrcs[pi] = pcap.PipeSource{Descriptor: "/dev/fd/0", Fd: int(os.Stdin.Fd())}
			haveStdin = true
			continue
		}

		stat, err := os.Stat(psrc.Name())
		if err != nil {
			if psrc.IsFile() || psrc.IsFifo() {
				return fmt.Errorf("Error reading file %s: %v.", psrc.Name(), err)
			}
			continue
		}
		if stat.Mode()&os.ModeNamedPipe != 0 {
			psrcs[pi] = pcap.FifoSource{Filename: psrc.Name()}
			continue
		}
		pcapffile, err := os.Open(psrc.Name())
		if err != nil {
			return fmt.Errorf("Error reading file %s: %v.", psrc.Name(), err)
		}
		pcapffile.Close()
	}
	return nil
}

func resolveFilters(opts cli.Termshark, filterArgs []string, pcapf string, res *resolvedSources) error {
	termshark.ReverseStringSlice(filterArgs)
	argsFilter := strings.Join(filterArgs, " ")

	captureFilter := opts.CaptureFilter
	if len(res.fileSrcs) == 0 && argsFilter != "" {
		if opts.CaptureFilter != "" {
			return fmt.Errorf("Two capture filters provided - '%s' and '%s' - please supply one only.", opts.CaptureFilter, argsFilter)
		}
		captureFilter = argsFilter
	}

	if opts.WriteTo != "" {
		if len(res.fileSrcs) > 0 {
			return fmt.Errorf("The -w flag is incompatible with regular capture sources %v", res.fileSrcs)
		}
		if opts.WriteTo == "-" {
			return fmt.Errorf("Cannot set -w to stdout. Target file must be regular or a symlink.")
		}
		if _, err := os.Stat(string(opts.WriteTo)); err == nil || !os.IsNotExist(err) {
			if !system.FileRegularOrLink(string(opts.WriteTo)) {
				return fmt.Errorf("Cannot set -w to %s. Target file must be regular or a symlink.", opts.WriteTo)
			}
		}
	}

	displayFilter := opts.DisplayFilter
	if len(res.fileSrcs) > 0 {
		if captureFilter != "" {
			return fmt.Errorf("Cannot use a capture filter when reading from a pcap file - '%s' and '%s'.", captureFilter, pcapf)
		}
		if argsFilter != "" {
			if opts.DisplayFilter != "" {
				return fmt.Errorf("Two display filters provided - '%s' and '%s' - please supply one only.", opts.DisplayFilter, argsFilter)
			}
			displayFilter = argsFilter
		}
	}

	res.captureFilter = captureFilter
	res.displayFilter = displayFilter
	return nil
}

func resolveInterfaceNamesAndPicker(psrcs []pcap.PacketSource, chooseInterface bool) ([]termshark.CaptureInterface, error) {
	var systemInterfaces []termshark.CaptureInterface
	var err error

	for pi, psrc := range psrcs {
		checkInterfaceName := false
		ifaceIdx := -1
		if psrc.IsInterface() {
			if i, convErr := strconv.Atoi(psrc.Name()); convErr == nil {
				ifaceIdx = i
				checkInterfaceName = true
			} else if runtime.GOOS == "windows" {
				checkInterfaceName = true
			}
		}
		if !checkInterfaceName {
			continue
		}

		if systemInterfaces == nil {
			systemInterfaces, err = termshark.Interfaces()
			if err != nil {
				return nil, fmt.Errorf("Could not enumerate network interfaces: %v", err)
			}
		}

		canonicalName := ""
		for _, iface := range systemInterfaces {
			if (ifaceIdx != -1 && iface.Index == ifaceIdx) ||
				(ifaceIdx == -1 && (iface.Name == psrc.Name() || iface.Description == psrc.Name())) {
				canonicalName = iface.Name
				break
			}
		}
		if canonicalName == "" {
			return nil, fmt.Errorf("Could not find network interface %s", psrc.Name())
		}
		psrcs[pi] = pcap.InterfaceSource{Iface: canonicalName}
	}

	if !chooseInterface {
		return nil, nil
	}

	interfaces, err := termshark.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("Could not enumerate network interfaces: %v", err)
	}
	if len(interfaces) == 0 {
		return nil, fmt.Errorf("TShark reported no capture interfaces.")
	}
	return interfaces, nil
}

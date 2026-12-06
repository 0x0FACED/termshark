// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/0x0FACED/termshark/v2/pkg/cli"
	"github.com/0x0FACED/termshark/v2/pkg/lifecycle"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/0x0FACED/termshark/v2/pkg/shark"
	"github.com/0x0FACED/termshark/v2/pkg/system"
	"github.com/0x0FACED/termshark/v2/pkg/tailfile"
	"github.com/0x0FACED/termshark/v2/ui/btui"
	flags "github.com/jessevdk/go-flags"
	"github.com/mattn/go-isatty"
	log "github.com/sirupsen/logrus"
)

//======================================================================

func debugListenAddr() string {
	return profiles.ConfString("main.debug-addr", "127.0.0.1:6060")
}

const shutdownWaitTimeout = 2 * time.Second

func main() {
	tracker := lifecycle.New()
	res := cmain(tracker)
	if !tracker.WaitTimeout(shutdownWaitTimeout) {
		log.Warnf("Timed out waiting for %d background worker(s) during shutdown", tracker.Active())
	}
	os.Exit(res)
}

func cmain(tracker *lifecycle.Tracker) int {
	startedSuccessfully := false

	cacheDir := termshark.CacheDir()
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not create cache dir: %v\n", err)
	}
	confDir := termshark.ConfigDir()
	if err := os.MkdirAll(filepath.Join(confDir, "profiles"), 0755); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not create config dir: %v\n", err)
	}
	if err := profiles.ReadDefaultConfig(confDir); err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", err.Error())
	}

	var tsopts cli.Tshark
	tsFlags := flags.NewParser(&tsopts, flags.IgnoreUnknown|flags.HelpFlag)
	_, err := tsFlags.ParseArgs(os.Args)
	passthru := true
	if err != nil {
		if ferr, ok := err.(*flags.Error); ok && ferr.Type == flags.ErrHelp {
			passthru = false
		} else {
			return 1
		}
	}

	if tsopts.TailFileValue() != "" {
		if err := tailfile.Tail(tsopts.TailFileValue()); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v", err)
			return 1
		}
		return 0
	}

	if tsopts.Profile != "" {
		if err := profiles.Use(tsopts.Profile); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
	}

	if os.Getenv("TERMSHARK_CAPTURE_MODE") == "1" {
		if err := system.DumpcapExt(termshark.DumpcapBin(), termshark.TSharkBin(), os.Args[1:]...); err != nil {
			return 1
		}
		return 0
	}

	if passthru &&
		(cli.FlagIsTrue(tsopts.PassThru) ||
			(tsopts.PassThru == "auto" && !isatty.IsTerminal(os.Stdout.Fd())) ||
			tsopts.PrintIfaces) {
		return execTSharkPassthru()
	}

	var opts cli.Termshark
	tmFlags := flags.NewParser(&opts, flags.PassDoubleDash)
	filterArgs, err := tmFlags.Parse()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Command-line error: %v\n\n", err)
		writeHelp(tmFlags, os.Stderr)
		return 1
	}

	if handled, code := handleCLIInfoFlags(opts, tmFlags); handled {
		return code
	}

	// Register signals only for the interactive UI process, after passthru/capture-mode/tail.
	sigChan := make(chan os.Signal, 100)
	system.RegisterForSignals(sigChan)

	usetty, err := resolveTTY(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}

	sources, err := resolvePacketSources(opts, filterArgs)
	if sources != nil {
		defer sources.cleanup()
	}
	if err != nil {
		if err.Error() != "" {
			fmt.Fprintf(os.Stderr, "%s\n", err.Error())
		}
		return 1
	}

	if err := initLoggingAndDebug(opts); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}
	if err := ensureCacheDirsAndEmptyPcap(); err != nil {
		fmt.Fprint(os.Stderr, err.Error())
		return 1
	}

	tsharkBin, packetColorsSupported, err := validateTSharkBinary()
	if err != nil {
		fmt.Fprint(os.Stderr, err.Error())
		return 1
	}

	pickerInterfaces, err := resolveInterfaceNamesAndPicker(sources.psrcs, sources.chooseInterface)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}

	watcher, err := startConfigWatcher(confDir, tracker)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Problem constructing config file watcher: %v", err)
		return 1
	}
	defer watcher.Close()

	ifacePcapFilename := ""
	writeToSelected := false
	writeToDeleted := false

	defer func() {
		if len(sources.psrcs) > 0 && len(sources.fileSrcs) == 0 && startedSuccessfully && !writeToSelected && !writeToDeleted {
			fmt.Fprintf(os.Stderr, "Packets read from %s have been saved in %s\n", pcap.SourcesString(sources.psrcs), ifacePcapFilename)
		}
	}()

	btOpts, ifaceTmpFile, writeSel, err := buildUIOptions(opts, sources, sigChan, pickerInterfaces, tsharkBin, packetColorsSupported, tracker, &ifacePcapFilename, &writeToDeleted)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}
	writeToSelected = writeSel

	if runtime.GOOS != "windows" && (opts.TtyValue() != "" || !termshark.IsTerminal(os.Stdin.Fd()) || !termshark.IsTerminal(os.Stdout.Fd())) {
		btOpts.TTY = usetty
	}

	if len(sources.fileSrcs) == 0 && len(pickerInterfaces) == 0 {
		exitCode, stderrBuf, ifaceErr := probeInterfaces(sources.psrcs)
		if exitCode != 0 {
			reportInterfaceError(sources.psrcs, exitCode, ifaceErr, stderrBuf)
			return 1
		}
		ifacePcapFilename = ifaceTmpFile
		btOpts.IfaceSources = sources.psrcs
		btOpts.IfaceTmpFile = ifaceTmpFile
	}

	if sources.displayFilter != "" {
		if err := validateDisplayFilterSync(sources.displayFilter); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return 1
		}
	}

	defer func() {
		if profiles.ConfBool("main.disk-cache-size-mb", false) || profiles.ConfInt("main.disk-cache-size-mb", -1) != -1 {
			if !profiles.ConfBool("main.use-tshark-temp-for-pcap-cache", false) {
				_ = termshark.PrunePcapCache()
			}
		}
	}()

	if err := btui.Run(btOpts); err != nil {
		fmt.Fprintf(os.Stderr, "Error running Bubble Tea UI: %v\n", err)
		return 1
	}
	startedSuccessfully = true
	return 0
}

func buildUIOptions(
	opts cli.Termshark,
	sources *resolvedSources,
	sigChan chan os.Signal,
	pickerInterfaces []termshark.CaptureInterface,
	tsharkBin string,
	packetColorsSupported bool,
	tracker *lifecycle.Tracker,
	ifacePcapFilename *string,
	writeToDeleted *bool,
) (btOpts btui.RunOptions, ifaceTmpFile string, writeToSelected bool, err error) {
	darkMode := profiles.ConfBool("main.dark-mode", true)
	autoScroll := profiles.ConfBool("main.auto-scroll", true)
	packetColors := profiles.ConfBool("main.packet-colors", true)
	if packetColors && !packetColorsSupported {
		log.Warnf("Packet coloring is enabled, but %s does not support --color", tsharkBin)
		packetColors = false
	}

	pdmlArgs := profiles.ConfStringSlice("main.pdml-args", []string{})
	psmlArgs := profiles.ConfStringSlice("main.psml-args", []string{})
	if opts.TimestampFormat != "" {
		psmlArgs = append(psmlArgs, "-t", opts.TimestampFormat)
	}
	tsharkArgs := profiles.ConfStringSlice("main.tshark-args", []string{})

	cacheSize := profiles.ConfInt("main.pcap-cache-size", 64)
	defaultBundle := 1000
	if len(sources.fileSrcs) == 0 {
		// Smaller stage-2 slices on live/pipe captures avoid repeatedly re-parsing
		// up to 1000 packets while auto-scroll follows fast traffic.
		defaultBundle = 100
	}
	bundleSize := profiles.ConfInt("main.pcap-bundle-size", defaultBundle)
	if bundleSize <= 0 {
		const maxBundleSize = 100000
		log.Infof("Config specifies pcap-bundle-size as %d - setting to max (%d)", bundleSize, maxBundleSize)
		bundleSize = maxBundleSize
	}

	if len(sources.fileSrcs) == 0 {
		if opts.WriteTo != "" {
			ifaceTmpFile = string(opts.WriteTo)
			writeToSelected = true
		} else {
			srcNames := make([]string, 0, len(sources.psrcs))
			for _, psrc := range sources.psrcs {
				srcNames = append(srcNames, psrc.Name())
			}
			ifaceTmpFile = pcap.TempPcapFile(srcNames...)
		}
	}

	cmds := pcap.MakeCommands(opts.DecodeAs, tsharkArgs, pdmlArgs, psmlArgs, packetColors)
	pcapOpts := pcap.Options{
		CacheSize:      cacheSize,
		PacketsPerLoad: bundleSize,
		Tracker:        tracker,
	}

	if err := shark.InitValidColumns(); err != nil {
		log.Warnf("Could not initialize PSML column metadata: %v", err)
	}

	btOpts = btui.RunOptions{
		Signals:          sigChan,
		PickerInterfaces: pickerInterfaces,
		DisplayFilter:    sources.displayFilter,
		CaptureFilter:    sources.captureFilter,
		AutoScroll:       autoScroll && len(sources.fileSrcs) == 0,
		UseColors:        packetColors,
		DarkMode:         darkMode,
		LayoutName:       profiles.ConfString("main.layout", "mainview"),
		WriteToSelected:  writeToSelected,
		OnCaptureDelete: func() {
			*writeToDeleted = true
		},
		UsePagerExec: true,
		WarmFields:   true,
		Cmds:         cmds,
		Opts:         pcapOpts,
	}

	if len(sources.fileSrcs) > 0 {
		absfile, err := filepath.Abs(sources.fileSrcs[0].Name())
		if err != nil {
			return btui.RunOptions{}, "", false, fmt.Errorf("Could not determine working directory: %v", err)
		}
		termshark.AddToRecentFiles(absfile)
		btOpts.PcapFile = absfile
		btOpts.SourceLabel = sources.fileSrcs[0].Name()
	} else if len(pickerInterfaces) > 0 {
		btOpts.OnInterfaceChosen = func(iface termshark.CaptureInterface) string {
			tmp := pcap.TempPcapFile(iface.Name)
			if writeToSelected {
				tmp = string(opts.WriteTo)
			}
			*ifacePcapFilename = tmp
			sources.psrcs = []pcap.PacketSource{pcap.InterfaceSource{Iface: iface.Name}}
			return tmp
		}
	}

	return btOpts, ifaceTmpFile, writeToSelected, nil
}

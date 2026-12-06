// Copyright 2019-2026 Graham Clark and Termshark contributors.
// Use of this source code is governed by the MIT license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"fmt"
	"net/http"
	_ "net/http/pprof"
	"os"
	"path/filepath"
	"runtime"

	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/0x0FACED/termshark/v2/pkg/cli"
	"github.com/0x0FACED/termshark/v2/pkg/confwatcher"
	"github.com/0x0FACED/termshark/v2/pkg/fields"
	"github.com/0x0FACED/termshark/v2/pkg/lifecycle"
	"github.com/0x0FACED/termshark/v2/pkg/pcap"
	"github.com/blang/semver"
	log "github.com/sirupsen/logrus"
)

func initLoggingAndDebug(opts cli.Termshark) error {
	if !opts.LogTty {
		logfile := termshark.CacheFile("termshark.log")
		logfd, err := os.OpenFile(logfile, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0666)
		if err != nil {
			return fmt.Errorf("Could not create log file %s: %v", logfile, err)
		}
		// Keep logfd open until process exit so logrus calls across packages never race on close.
		log.SetOutput(logfd)
	}

	debug := (opts.Debug.Set && opts.Debug.Val) || (!opts.Debug.Set && profiles.ConfBool("main.debug", false))
	if debug {
		debugAddr := debugListenAddr()
		log.Infof("Starting debug web server at http://%s/debug/pprof/", debugAddr)
		go func() {
			log.Println(http.ListenAndServe(debugAddr, nil))
		}()
	}
	return nil
}

func ensureCacheDirsAndEmptyPcap() error {
	for _, dir := range []string{termshark.CacheDir(), termshark.DefaultPcapDir(), termshark.PcapDir()} {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			if err := os.Mkdir(dir, 0777); err != nil {
				return fmt.Errorf("Unexpected error making dir %s: %v", dir, err)
			}
		}
	}

	emptyPcap := termshark.CacheFile("empty.pcap")
	if _, err := os.Stat(emptyPcap); os.IsNotExist(err) {
		if err := termshark.WriteEmptyPcap(emptyPcap); err != nil {
			return fmt.Errorf("Could not create dummy pcap %s: %v", emptyPcap, err)
		}
	}
	return nil
}

func validateTSharkBinary() (tsharkBin string, packetColorsSupported bool, err error) {
	tsharkBin, err = termshark.TSharkPath()
	if err != nil {
		return "", false, err
	}

	valids := profiles.ConfStrings("main.validated-tsharks")
	if !termshark.StringInSlice(tsharkBin, valids) {
		tver, err := termshark.TSharkVersion(tsharkBin)
		if err != nil {
			return "", false, fmt.Errorf("Could not determine tshark version: %v", err)
		}
		mver, _ := semver.Make("1.10.2")
		if tver.LT(mver) {
			return "", false, fmt.Errorf("termshark will not operate correctly with a tshark older than %v (found %v)", mver, tver)
		}
		valids = append(valids, tsharkBin)
		profiles.SetConf("main.validated-tsharks", valids)
	}

	if tsharkBin != profiles.ConfString("main.last-used-tshark", "") {
		fields.DeleteCachedFields()
	}
	profiles.SetConf("main.last-used-tshark", tsharkBin)

	packetColorsSupported = true
	colorTsharks := profiles.ConfStrings("main.color-tsharks")
	if !termshark.StringInSlice(tsharkBin, colorTsharks) {
		packetColorsSupported, err = termshark.TSharkSupportsColor(tsharkBin)
		if err != nil {
			packetColorsSupported = false
		} else {
			colorTsharks = append(colorTsharks, tsharkBin)
			profiles.SetConf("main.color-tsharks", colorTsharks)
		}
	}
	return tsharkBin, packetColorsSupported, nil
}

func startConfigWatcher(confDir string, tracker *lifecycle.Tracker) (*confwatcher.ConfigWatcher, error) {
	watcher, err := confwatcher.New(tracker)
	if err != nil {
		return nil, err
	}
	tracker.Go(func() {
		for range watcher.ConfigChanged() {
			if err := profiles.ReadDefaultConfig(confDir); err != nil {
				log.Warnf("Unexpected error re-reading toml config: %v", err)
			}
		}
	})
	return watcher, nil
}

func probeInterfaces(psrcs []pcap.PacketSource) (exitCode int, stderrBuf *bytes.Buffer, ifaceErr error) {
	stderrBuf = &bytes.Buffer{}
	for _, psrc := range psrcs {
		if !psrc.IsInterface() {
			break
		}
		exitCode, ifaceErr = termshark.RunForStderr(
			termshark.CaptureBin(),
			[]string{"-i", psrc.Name(), "-a", "duration:1"},
			append(os.Environ(), "TERMSHARK_CAPTURE_MODE=1"),
			stderrBuf,
		)
		if exitCode != 0 {
			return exitCode, stderrBuf, ifaceErr
		}
	}
	return 0, stderrBuf, nil
}

func reportInterfaceError(psrcs []pcap.PacketSource, exitCode int, ifaceErr error, stderr *bytes.Buffer) {
	if exitCode == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "Cannot capture on device %s", pcap.SourcesString(psrcs))
	if ifaceErr != nil {
		fmt.Fprintf(os.Stderr, ": %v", ifaceErr)
	}
	fmt.Fprintf(os.Stderr, " (exit code %d)\n", exitCode)
	if stderr != nil && stderr.Len() != 0 {
		cbin, err1 := filepath.Abs(filepath.FromSlash(termshark.CaptureBin()))
		def, err2 := filepath.Abs("termshark")
		if err1 == nil && err2 == nil && cbin == def {
			cbin = "the capture process"
		}
		fmt.Fprintf(os.Stderr, "Standard error stream from %s:\n", cbin)
		fmt.Fprintf(os.Stderr, "------\n%s\n------\n", stderr.String())
	}
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		fmt.Fprintf(os.Stderr, "You might need: sudo setcap cap_net_raw,cap_net_admin+eip %s\n", termshark.PrivilegedBin())
		fmt.Fprintf(os.Stderr, "Or try running with sudo or as root.\n")
	}
	fmt.Fprintf(os.Stderr, "See https://termshark.io/no-root for more info.\n")
}

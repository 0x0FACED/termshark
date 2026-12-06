// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package termshark

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/0x0FACED/termshark/v2/configs/profiles"
	"github.com/blang/semver"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
)

var TSharkVersionUnknown = fmt.Errorf("Could not determine version of tshark")

func TSharkVersionFromOutput(output string) (semver.Version, error) {
	var ver = regexp.MustCompile(`^TShark .*?(\d+\.\d+\.\d+)`)
	res := ver.FindStringSubmatch(output)

	if len(res) > 0 {
		if v, err := semver.Make(res[1]); err == nil {
			return v, nil
		} else {
			return semver.Version{}, err
		}
	}

	return semver.Version{}, errors.WithStack(TSharkVersionUnknown)
}

func TSharkVersion(tshark string) (semver.Version, error) {
	cmd := exec.Command(tshark, "--version")
	cmdOutput := &bytes.Buffer{}
	cmd.Stdout = cmdOutput
	cmd.Run() // don't check error - older versions return error code 1. Just search output.
	output := cmdOutput.Bytes()

	return TSharkVersionFromOutput(string(output))
}

// Depends on empty.pcap being present
func TSharkSupportsColor(tshark string) (bool, error) {
	exitCode, err := RunForExitCode(
		tshark,
		[]string{"-r", CacheFile("empty.pcap"), "-T", "psml", "--color"},
		nil,
	)
	return exitCode == 0, err
}

// TSharkPath will return the full path of the tshark binary, if it's found in the path, otherwise an error.
func TSharkPath() (string, error) {
	tsharkBin := profiles.ConfString("main.tshark", "")
	if tsharkBin != "" {
		confirmedTshark := false
		if _, err := os.Stat(tsharkBin); err == nil {
			confirmedTshark = true
		} else if IsCommandInPath(tsharkBin) {
			confirmedTshark = true
		}
		if !confirmedTshark {
			return "", fmt.Errorf("Could not run tshark binary '%s'. The tshark binary is required to run termshark.\nCheck your config file %s\n", tsharkBin, ConfFile("toml"))
		}
	} else {
		tsharkBin = "tshark"
		if !IsCommandInPath(tsharkBin) {
			errstr := "Could not find tshark in your PATH. The tshark binary is required to run termshark.\n"
			if strings.Contains(os.Getenv("PREFIX"), "com.termux") {
				errstr += "Try installing with: pkg install root-repo && pkg install tshark"
			} else if IsCommandInPath("apt") {
				errstr += "Try installing with: apt install tshark"
			} else if IsCommandInPath("apt-get") {
				errstr += "Try installing with: apt-get install tshark"
			} else if IsCommandInPath("yum") {
				errstr += "Try installing with: yum install wireshark"
			} else if IsCommandInPath("brew") {
				errstr += "Try installing with: brew install wireshark"
			}
			errstr += "\n"
			return "", errors.New(errstr)
		}
	}
	tsharkBin = DirOfPathCommandUnsafe(tsharkBin)
	return tsharkBin, nil
}

func TSharkBin() string {
	return profiles.ConfString("main.tshark", "tshark")
}

func DumpcapBin() string {
	return profiles.ConfString("main.dumpcap", "dumpcap")
}

func CapinfosBin() string {
	return profiles.ConfString("main.capinfos", "capinfos")
}

// CaptureBin returns the binary intended to capture packets (dumpcap or tshark fallback).
func CaptureBin() string {
	if runtime.GOOS == "windows" {
		return profiles.ConfString("main.capture-command", DumpcapBin())
	}
	return profiles.ConfString("main.capture-command", os.Args[0])
}

// PrivilegedBin returns the capture binary that may require setcap privileges on Linux.
func PrivilegedBin() string {
	capBin := CaptureBin()
	if capBin == "termshark" {
		return DumpcapBin()
	}
	return capBin
}

func TailCommand() []string {
	def := []string{"tail", "-f", "-c", "+0"}
	if runtime.GOOS == "windows" {
		def = []string{os.Args[0], "--tail"}
	}
	return profiles.ConfStringSlice("main.tail-command", def)
}

const (
	magicMicroseconds = 0xA1B2C3D4
	versionMajor      = 2
	versionMinor      = 4
	dltEn10Mb         = 1
)

func WriteEmptyPcap(filename string) error {
	var buf [24]byte
	binary.LittleEndian.PutUint32(buf[0:4], magicMicroseconds)
	binary.LittleEndian.PutUint16(buf[4:6], versionMajor)
	binary.LittleEndian.PutUint16(buf[6:8], versionMinor)
	binary.LittleEndian.PutUint32(buf[16:20], 10000)
	binary.LittleEndian.PutUint32(buf[20:24], uint32(dltEn10Mb))

	return os.WriteFile(filename, buf[:], 0644)
}

// CaptureInterface describes a source reported by tshark -D.
type CaptureInterface struct {
	Index       int
	Name        string
	Description string
}

// Interfaces lists sources in TShark's order, including extcap sources.
// Name is the capture identifier, not the optional display description.
func Interfaces() ([]CaptureInterface, error) {
	cmd := exec.Command(TSharkBin(), "-D")
	out, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			if details := strings.TrimSpace(string(exit.Stderr)); details != "" {
				return nil, fmt.Errorf("%w: %s", err, details)
			}
		}
		return nil, err
	}
	return interfacesFrom(bytes.NewReader(out))
}

var captureInterfaceRE = regexp.MustCompile(`^([0-9]+)\.\s+(\S+?)(?:\s+\((.*)\))?$`)

func interfacesFrom(reader io.Reader) ([]CaptureInterface, error) {
	var res []CaptureInterface
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		match := captureInterfaceRE.FindStringSubmatch(line)
		if match == nil {
			return nil, fmt.Errorf("unexpected interface listing: %q", line)
		}
		index, err := strconv.Atoi(match[1])
		if err != nil {
			return nil, fmt.Errorf("invalid interface index %q: %w", match[1], err)
		}
		res = append(res, CaptureInterface{Index: index, Name: match[2], Description: match[3]})
	}
	return res, scanner.Err()
}

var foldersRE = regexp.MustCompile(`:\s*`)

func TsharkSetting(field string) (string, error) {
	res, err := TsharkSettings(field)
	if err != nil {
		return "", err
	}

	val, ok := res[field]
	if !ok {
		return "", fmt.Errorf("Field %s not found in output of tshark -G folders", field)
	}

	return val, nil
}

func TsharkSettings(fields ...string) (map[string]string, error) {
	out, err := exec.Command(TSharkBin(), []string{"-G", "folders"}...).Output()
	if err != nil {
		return nil, err
	}

	res := make(map[string]string)

	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := scanner.Text()
		pieces := foldersRE.Split(line, 2)
		for _, field := range fields {
			if len(pieces) == 2 && pieces[0] == field {
				res[field] = pieces[1]
			}
		}
	}

	return res, nil
}

func WiresharkProfileNames() []string {
	res := make([]string, 0, 8)
	folders, _ := TsharkSettings("Personal configuration", "Global configuration")
	for _, folder := range folders {
		profFolder := filepath.Join(folder, "profiles")

		files, err := os.ReadDir(profFolder)
		if err != nil {
			log.Warnf("Could not read wireshark config folder %s: %v", profFolder, err)
			continue
		}

		for _, file := range files {
			if file.IsDir() {
				res = append(res, file.Name())
			}
		}
	}
	return res
}

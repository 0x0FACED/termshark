// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package termshark

import (
	"compress/gzip"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0x0FACED/termshark/v2/configs/profiles"
	log "github.com/sirupsen/logrus"
)

func ConfigDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "termshark")
}

func ConfFile(file string) string {
	return path.Join(ConfigDir(), file)
}

func CacheFile(bin string) string {
	return filepath.Join(CacheDir(), bin)
}

func CacheDir() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "termshark")
}

// PcapDir returns the directory used to cache captured pcaps.
func PcapDir() string {
	var res string
	if profiles.ConfBool("main.use-tshark-temp-for-pcap-cache", false) {
		tmp, err := TsharkSetting("Temp")
		if err == nil {
			res = tmp
		}
	}
	if res == "" {
		res = profiles.ConfString("main.pcap-cache-dir", "")
	}
	if res == "" {
		res = DefaultPcapDir()
	}
	return res
}

// DefaultPcapDir returns ~/.cache/termshark/pcaps by default.
func DefaultPcapDir() string {
	return path.Join(CacheDir(), "pcaps")
}

func FileNewerThan(f1, f2 string) (bool, error) {
	file1, err := os.Open(f1)
	if err != nil {
		return false, err
	}
	defer file1.Close()
	file2, err := os.Open(f2)
	if err != nil {
		return false, err
	}
	defer file2.Close()
	f1s, err := file1.Stat()
	if err != nil {
		return false, err
	}
	f2s, err := file2.Stat()
	if err != nil {
		return false, err
	}
	return f1s.ModTime().After(f2s.ModTime()), nil
}

func ReadGob(filePath string, object interface{}) error {
	file, err := os.Open(filePath)
	if err == nil {
		defer file.Close()
		gr, err := gzip.NewReader(file)
		if err != nil {
			return err
		}
		defer gr.Close()
		decoder := gob.NewDecoder(gr)
		err = decoder.Decode(object)
	}
	return err
}

func WriteGob(filePath string, object interface{}) error {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return err
	}
	file, err := os.Create(filePath)
	if err == nil {
		defer file.Close()
		gzipper := gzip.NewWriter(file)
		defer gzipper.Close()
		encoder := gob.NewEncoder(gzipper)
		err = encoder.Encode(object)
	}
	return err
}

func AddToRecentFiles(pcap string) {
	comps := profiles.ConfStrings("main.recent-files")
	if len(comps) == 0 || comps[0] != pcap {
		comps = RemoveFromStringSlice(pcap, comps)
		if len(comps) > 16 {
			comps = comps[0 : 16-1]
		}
		profiles.SetConf("main.recent-files", comps)
	}
}

func AddToRecentFilters(val string) {
	addToRecent("main.recent-filters", val)
}

func addToRecent(field string, val string) {
	comps := profiles.ConfStrings(field)
	if (len(comps) == 0 || comps[0] != val) && strings.TrimSpace(val) != "" {
		comps = RemoveFromStringSlice(val, comps)
		if len(comps) > 64 {
			comps = comps[0 : 64-1]
		}
		profiles.SetConf(field, comps)
	}
}

type JumpPos struct {
	Summary string `json:"summary"`
	Pos     int    `json:"position"`
}

type GlobalJumpPos struct {
	JumpPos
	Filename string `json:"filename"`
}

func (g GlobalJumpPos) Base() string {
	return filepath.Base(g.Filename)
}

type globalJumpPosMapping struct {
	Key           rune `json:"key"`
	GlobalJumpPos      // embedding without a field name makes the json more concise
}

func LoadGlobalMarks(m map[rune]GlobalJumpPos) error {
	marksStr := profiles.ConfString("main.marks", "")
	if marksStr == "" {
		return nil
	}

	mappings := make([]globalJumpPosMapping, 0)
	err := json.Unmarshal([]byte(marksStr), &mappings)
	if err != nil {
		return fmt.Errorf("%w: marks: Could not unmarshal marks: %v", ConfigErr, err)
	}

	for _, mapping := range mappings {
		m[mapping.Key] = mapping.GlobalJumpPos
	}

	return nil
}

func SaveGlobalMarks(m map[rune]GlobalJumpPos) {
	marks := make([]globalJumpPosMapping, 0)
	for k, v := range m {
		marks = append(marks, globalJumpPosMapping{Key: k, GlobalJumpPos: v})
	}
	if len(marks) == 0 {
		profiles.DeleteConf("main.marks")
	} else {
		marksJ, err := json.Marshal(marks)
		if err != nil {
			log.Fatal(err)
		}
		profiles.SetConf("main.marks", string(marksJ))
	}
	// Hack to make viper save if I only deleted from the map
	profiles.SetConf("main.lastupdate", time.Now().String())
}

func PrunePcapCache() error {
	var diskCacheSize int64 = int64(profiles.ConfInt("main.disk-cache-size-mb", -1))

	if diskCacheSize == -1 {
		log.Infof("No pcap disk cache size set. Skipping cache pruning.")
		return nil
	}

	diskCacheSize = diskCacheSize * 1024 * 1024

	log.Infof("Pruning termshark's pcap disk cache at %s...", PcapDir())

	var totalSize int64
	var fileInfos []os.FileInfo
	err := filepath.Walk(PcapDir(),
		func(p string, info os.FileInfo, err error) error {
			if err == nil {
				totalSize += info.Size()
				fileInfos = append(fileInfos, info)
			}
			return nil
		},
	)
	if err != nil {
		return err
	}

	sort.Slice(fileInfos, func(i, j int) bool {
		return fileInfos[i].ModTime().Before(fileInfos[j].ModTime())
	})

	filesRemoved := 0
	curCacheSize := totalSize
	for len(fileInfos) > 0 && curCacheSize > diskCacheSize {
		err = os.Remove(filepath.Join(PcapDir(), fileInfos[0].Name()))
		if err != nil {
			log.Warnf("Could not remove pcap cache file %s while pruning - %v", fileInfos[0].Name(), err)
		} else {
			curCacheSize = curCacheSize - fileInfos[0].Size()
			filesRemoved++
		}
		fileInfos = fileInfos[1:]
	}

	if filesRemoved > 0 {
		log.Infof("Pruning complete. Removed %d old pcaps. Cache size is now %d MB",
			filesRemoved, curCacheSize/(1024*1024))
	} else {
		log.Infof("Pruning complete. No old pcaps removed. Cache size is %d MB",
			curCacheSize/(1024*1024))
	}

	return nil
}

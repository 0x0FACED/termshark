// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package profiles

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/viper"
)

//======================================================================

// The config is accessed by the main goroutine and pcap loading goroutines.
// All reads and writes to the package globals and viper instances are
// serialized via confMutex; exported functions acquire the lock and delegate
// to *Locked helpers to avoid re-entrant locking deadlocks.
var confMutex sync.Mutex

// If this is non-nil, then the user has a profile loaded
var currentName string
var defaultConfigDir string
var vProfile *viper.Viper
var vDefault *viper.Viper

//======================================================================

func init() {
	vDefault = viper.New()
}

//======================================================================

// ReadDefaultConfig loads the default termshark.toml from dir, creating it if needed.
func ReadDefaultConfig(dir string) error {
	confMutex.Lock()
	defer confMutex.Unlock()
	defaultConfigDir = dir
	return readConfigLocked(vDefault, dir, "termshark", true)
}

func readConfigLocked(v *viper.Viper, dir string, base string, createIfNecessary bool) error {
	var err error

	v.SetConfigName(base) // no need to include file extension - looks for file called termshark.ini for example
	v.AddConfigPath(dir)

	fp := filepath.Join(dir, fmt.Sprintf("%s.toml", base))
	if createIfNecessary {
		var f *os.File
		if f, err = os.OpenFile(fp, os.O_RDONLY|os.O_CREATE, 0666); err == nil {
			f.Close()
		}
	}

	// We managed anyway - so don't alarm the user
	if v.ReadInConfig() == nil {
		err = nil
	} else if err != nil {
		err = fmt.Errorf("Profile %s not found. (%w)", fp, err)
	} else {
		err = fmt.Errorf("Profile %s not found.", fp)
	}

	return err
}

func Default() *viper.Viper {
	confMutex.Lock()
	defer confMutex.Unlock()
	return vDefault
}

func currentLocked() *viper.Viper {
	if vProfile != nil {
		return vProfile
	}
	return vDefault
}

func Current() *viper.Viper {
	confMutex.Lock()
	defer confMutex.Unlock()
	return currentLocked()
}

func ConfKeyExists(name string) bool {
	confMutex.Lock()
	defer confMutex.Unlock()
	return confKeyExistsInLocked(currentLocked(), name) || confKeyExistsInLocked(vDefault, name)
}

func confKeyExistsInLocked(v *viper.Viper, name string) bool {
	if v == nil {
		return false
	}
	return v.Get(name) != nil
}

func ConfKeyExistsIn(v *viper.Viper, name string) bool {
	confMutex.Lock()
	defer confMutex.Unlock()
	return confKeyExistsInLocked(v, name)
}

func ConfString(name string, def string) string {
	confMutex.Lock()
	defer confMutex.Unlock()
	return confStringFromLocked(currentLocked(), vDefault, name, def)
}

func ConfStringFrom(v *viper.Viper, vd *viper.Viper, name string, def string) string {
	confMutex.Lock()
	defer confMutex.Unlock()
	return confStringFromLocked(v, vd, name, def)
}

func confStringFromLocked(v *viper.Viper, vd *viper.Viper, name string, def string) string {
	// Use GetString because viper will not allow deletion of keys; so I always
	// use the assumption that "" is the same as unset for a string key; then
	// I can fallback to the default map if the requested key's value is either ""
	// or missing
	if v != nil && v.GetString(name) != "" {
		return v.GetString(name)
	} else if vd != nil && vd.GetString(name) != "" {
		return vd.GetString(name)
	} else {
		return def
	}
}

func SetConf(name string, val interface{}) {
	if err := SetConfErr(name, val); err != nil {
		log.Warnf("Could not save config key %s: %v", name, err)
	}
}

func SetConfErr(name string, val interface{}) error {
	confMutex.Lock()
	defer confMutex.Unlock()
	return setConfInErrLocked(currentLocked(), name, val)
}

func SetConfIn(v *viper.Viper, name string, val interface{}) {
	if err := SetConfInErr(v, name, val); err != nil {
		log.Warnf("Could not save config key %s: %v", name, err)
	}
}

func SetConfInErr(v *viper.Viper, name string, val interface{}) error {
	confMutex.Lock()
	defer confMutex.Unlock()
	return setConfInErrLocked(v, name, val)
}

func setConfInErrLocked(v *viper.Viper, name string, val interface{}) error {
	if v == nil {
		return fmt.Errorf("no config loaded")
	}
	v.Set(name, val)
	return v.WriteConfig()
}

func ConfStrings(name string) []string {
	confMutex.Lock()
	defer confMutex.Unlock()
	return confStringsLocked(currentLocked(), vDefault, name)
}

func confStringsLocked(v *viper.Viper, vd *viper.Viper, name string) []string {
	if v != nil && confKeyExistsInLocked(v, name) {
		return v.GetStringSlice(name)
	} else if vd != nil {
		return vd.GetStringSlice(name)
	}
	return nil
}

func DeleteConf(name string) {
	if err := DeleteConfErr(name); err != nil {
		log.Warnf("Could not delete config key %s: %v", name, err)
	}
}

func DeleteConfErr(name string) error {
	confMutex.Lock()
	defer confMutex.Unlock()
	return deleteConfErrLocked(currentLocked(), name)
}

func deleteConfErrLocked(v *viper.Viper, name string) error {
	if v == nil {
		return fmt.Errorf("no config loaded")
	}
	v.Set(name, "")
	return v.WriteConfig()
}

func ConfInt(name string, def int) int {
	confMutex.Lock()
	defer confMutex.Unlock()
	return confIntLocked(currentLocked(), vDefault, name, def)
}

func confIntLocked(v *viper.Viper, vd *viper.Viper, name string, def int) int {
	if v != nil && v.Get(name) != nil {
		return v.GetInt(name)
	} else if vd != nil && vd.Get(name) != nil {
		return vd.GetInt(name)
	} else {
		return def
	}
}

func ConfBool(name string, def ...bool) bool {
	confMutex.Lock()
	defer confMutex.Unlock()
	return confBoolLocked(vProfile, vDefault, name, def...)
}

func confBoolLocked(v *viper.Viper, vd *viper.Viper, name string, def ...bool) bool {
	if v != nil && v.Get(name) != nil {
		return v.GetBool(name)
	} else if vd != nil && vd.Get(name) != nil {
		return vd.GetBool(name)
	} else {
		if len(def) > 0 {
			return def[0]
		} else {
			return false
		}
	}
}

func ConfStringSlice(name string, def []string) []string {
	confMutex.Lock()
	defer confMutex.Unlock()
	return confStringSliceFromLocked(vProfile, vDefault, name, def)
}

func ConfStringSliceFrom(v *viper.Viper, vd *viper.Viper, name string, def []string) []string {
	confMutex.Lock()
	defer confMutex.Unlock()
	return confStringSliceFromLocked(v, vd, name, def)
}

func confStringSliceFromLocked(v *viper.Viper, vd *viper.Viper, name string, def []string) []string {
	var res []string
	if v != nil {
		res = v.GetStringSlice(name)
	}
	if res == nil && vd != nil {
		res = vd.GetStringSlice(name)
	}
	if res == nil {
		res = def
	}
	return res
}

func WriteConfigAs(name string) error {
	confMutex.Lock()
	defer confMutex.Unlock()
	return writeConfigAsLocked(currentLocked(), name)
}

func writeConfigAsLocked(v *viper.Viper, name string) error {
	if v == nil {
		return fmt.Errorf("no config loaded")
	}
	return v.WriteConfigAs(name)
}

func profilesDir() (string, error) {
	confMutex.Lock()
	defer confMutex.Unlock()
	return profilesDirLocked()
}

func profilesDirLocked() (string, error) {
	if defaultConfigDir != "" {
		p := filepath.Join(defaultConfigDir, "profiles")
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			return p, nil
		}
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("Could not find profiles dir: %w", err)
	}
	p := filepath.Join(cfgDir, "termshark", "profiles")
	if info, err := os.Stat(p); err == nil && info.IsDir() {
		return p, nil
	}
	return "", fmt.Errorf("Could not find profiles dir.")
}

func CopyToAndUse(name string) error {
	confMutex.Lock()
	defer confMutex.Unlock()

	if vDefault == currentLocked() {
		vProfile = viper.New()
	}

	dir, err := profilesDirLocked()
	if err != nil {
		return err
	}
	dir = filepath.Join(dir, name)

	if _, err := os.Stat(dir); os.IsNotExist(err) {
		err = os.Mkdir(dir, 0777)
		if err != nil {
			return fmt.Errorf("Unexpected error making dir %s: %v", dir, err)
		}
	}

	cfgFile := filepath.Join(dir, "termshark.toml")
	vProfile.SetConfigFile(cfgFile)
	if err := vProfile.WriteConfigAs(cfgFile); err != nil {
		return err
	}

	return useLocked(name)
}

func CurrentName() string {
	confMutex.Lock()
	defer confMutex.Unlock()
	if currentName == "" {
		return "default"
	}
	return currentName
}

func AllNames() []string {
	res := AllNonDefaultNames()
	return append(res, "default")
}

func AllNonDefaultNames() []string {
	matches := make([]string, 0)

	profPath, err := profilesDir()
	if err != nil {
		return matches
	}

	files, err := os.ReadDir(profPath)
	if err == nil {
		for _, file := range files {
			if file.Name() != "default" {
				if _, err := os.Stat(filepath.Join(profPath, file.Name(), "termshark.toml")); err == nil {
					matches = append(matches, file.Name())
				}
			}
		}
	}

	return matches
}

func Delete(name string) error {
	dir, err := profilesDir()
	if err != nil {
		return err
	}
	dir = filepath.Join(dir, name)

	err = os.RemoveAll(dir)
	if err != nil {
		return fmt.Errorf("Unexpected error deleting profile dir %s: %v", dir, err)
	}

	return nil
}

func Use(name string) error {
	confMutex.Lock()
	defer confMutex.Unlock()
	return useLocked(name)
}

func useLocked(name string) error {
	// Go back to default - so no overriding profile
	if name == "" || name == "default" {
		vProfile = nil
		currentName = "default"
		return nil
	}

	vNew := viper.New()

	dir, err := profilesDirLocked()
	if err != nil {
		return err
	}
	dir = filepath.Join(dir, name)

	if _, err := os.Stat(dir); os.IsNotExist(err) {
		err = os.Mkdir(dir, 0777)
		if err != nil {
			return fmt.Errorf("Unexpected error making dir %s: %v", dir, err)
		}
	}

	if err := readConfigLocked(vNew, dir, "termshark", false); err != nil {
		return err
	}

	vProfile = vNew
	currentName = name
	return nil
}

//======================================================================
// Local Variables:
// mode: Go
// fill-column: 78
// End:

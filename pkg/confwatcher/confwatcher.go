// Copyright 2019-2022 Graham Clark. All rights reserved.  Use of this source
// code is governed by the MIT license that can be found in the LICENSE
// file.

package confwatcher

import (
	"os"
	"sync"

	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/pkg/lifecycle"
	"github.com/fsnotify/fsnotify"
	log "github.com/sirupsen/logrus"
)

//======================================================================

type ConfigWatcher struct {
	watcher   *fsnotify.Watcher
	change    chan struct{}
	closech   chan struct{}
	closeOnce sync.Once
	closeWait sync.WaitGroup
}

func New(trackers ...*lifecycle.Tracker) (*ConfigWatcher, error) {
	return newForPath(termshark.ConfFile("termshark.toml"), trackers...)
}

func newForPath(cfgPath string, trackers ...*lifecycle.Tracker) (*ConfigWatcher, error) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}

	if err := watcher.Add(cfgPath); err != nil && !os.IsNotExist(err) {
		watcher.Close()
		return nil, err
	}

	change := make(chan struct{})
	closech := make(chan struct{})

	res := &ConfigWatcher{
		watcher: watcher,
		change:  change,
		closech: closech,
	}

	res.closeWait.Add(1)

	lifecycle.First(trackers...).Go(func() {
		defer func() {
			res.watcher.Close()
			close(change)
			res.closeWait.Done()
		}()
	Loop:
		for {
			select {
			case _, ok := <-watcher.Events:
				if !ok {
					break Loop
				}
				select {
				case res.change <- struct{}{}:
				case <-closech:
					break Loop
				}

			case err := <-watcher.Errors:
				log.Debugf("Error from config watcher: %v", err)

			case <-closech:
				break Loop
			}
		}
	})

	return res, nil
}

func (c *ConfigWatcher) Close() {
	c.closeOnce.Do(func() {
		close(c.closech)
		c.closeWait.Wait()
	})
}

func (c *ConfigWatcher) ConfigChanged() <-chan struct{} {
	return c.change
}

//======================================================================
// Local Variables:
// mode: Go
// fill-column: 78
// End:

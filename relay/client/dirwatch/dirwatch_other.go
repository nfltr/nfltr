// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin

package dirwatch

import (
	"path/filepath"
	"strings"
	"sync"

	"github.com/fsnotify/fsnotify"
)

func newWatcher(dir string, files []string) (*Watcher, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	var dirs []string
	if dir != "" {
		dirs = append(dirs, dir)
	}
	for _, f := range files {
		dirs = append(dirs, filepath.Dir(f))
	}
	for _, d := range dirs {
		if err := w.Add(d); err != nil {
			_ = w.Close()
			return nil, err
		}
	}
	events, stop, done := make(chan string), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		defer close(events)
		for ev := range w.Events {
			name := filepath.Clean(ev.Name)
			swap := strings.HasPrefix(filepath.Base(name), "..") // a ConfigMap's ..data
			tell := func(p string) {
				select {
				case events <- p:
				case <-stop:
				}
			}
			if d := filepath.Clean(dir); dir != "" && (d == name || d == filepath.Dir(name)) {
				tell(dir)
			}
			for _, f := range files {
				if c := filepath.Clean(f); c == name || swap && filepath.Dir(c) == filepath.Dir(name) {
					tell(f)
				}
			}
		}
	}()
	return &Watcher{Events: events, Errors: w.Errors, close: sync.OnceFunc(func() {
		close(stop)
		_ = w.Close()
		<-done
	})}, nil
}

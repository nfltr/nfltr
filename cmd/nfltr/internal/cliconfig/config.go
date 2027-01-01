// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package cliconfig holds the nfltr CLI on-disk configuration type and its
// load/save/path helpers. It lives in its own package so sub-packages
// extracted from package main (e.g. internal/mcpadapters) can read the CLI
// config without importing package main. Keep it dependency-free beyond the
// standard library.
package cliconfig

import (
	"encoding/json"
	"fmt"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// NfltrConfig is the on-disk configuration file format.
type NfltrConfig struct {
	Server string `json:"server,omitempty"`
	Name   string `json:"name,omitempty"`
	// ProxyURL is the saved relay's HTTP base URL (`nfltr login --relay
	// --proxy-url`); it applies only with Server.
	ProxyURL string `json:"proxy_url,omitempty"`
	// RelayCertSHA256 pins a self-hosted relay's self-signed certificate
	// (relaytrust.PinEnv; `nfltr login --relay --cert-sha256`).
	RelayCertSHA256 string `json:"relay_cert_sha256,omitempty"`
	// OrgDirect is this machine's direct-path default for organisation
	// sessions and services that name none (on, public, off; unset off):
	// set in the config file.
	OrgDirect string `json:"org_direct,omitempty"`
	// Inbox is the directory nfltr up receives nfltr cp transfers into as
	// <machine>/inbox (nfltr inbox on), or a bucket of S3 storage
	// (s3://bucket/prefix?endpoint=URL, nfltr inbox on --store); "" is off,
	// the default.
	Inbox string `json:"inbox,omitempty"`
	// InboxWas is Inbox as it was when it was last switched off: nfltr inbox on
	// receives there again.
	InboxWas string `json:"inbox_was,omitempty"`
	// InboxLinks lets who may send to the inbox ask for a link to what it
	// just sent (nfltr inbox on --links); off by default.
	InboxLinks bool `json:"inbox_links,omitempty"`
	// InboxLinkFrom is where the links of an inbox in a bucket come from when
	// nobody says: "bucket", "machine" (nfltr inbox on --link-from); "": the
	// bucket where others can reach it, else the machine.
	InboxLinkFrom string `json:"inbox_link_from,omitempty"`
}

// InboxDir is the config's inbox directory ("" off), read without
// LoadConfig's warning: nfltr up polls it.
func InboxDir() string { return quietConfig().Inbox }

// InboxOff switches the inbox off, and keeps where it was for the next on.
func (c *NfltrConfig) InboxOff() { c.InboxWas, c.Inbox = c.Inbox, "" }

// InboxLinks is the config's InboxLinks, read the same way at each ask.
func InboxLinks() bool { return quietConfig().InboxLinks }

// InboxLinkFrom is the config's InboxLinkFrom, read the same way.
func InboxLinkFrom() string { return quietConfig().InboxLinkFrom }

func quietConfig() (cfg NfltrConfig) {
	if data, err := os.ReadFile(ConfigPath()); err == nil {
		_ = json.Unmarshal(data, &cfg)
	}
	return cfg
}

// ConfigPathOverride, when set, supplies the config file path without mutating
// process env. Primarily a test seam.
var ConfigPathOverride func() string

// ConfigPath returns the path to the nfltr config file.
func ConfigPath() string {
	if v := os.Getenv("NFLTR_CONFIG"); v != "" {
		return v
	}
	if ConfigPathOverride != nil {
		if v := strings.TrimSpace(ConfigPathOverride()); v != "" {
			return v
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "nfltr.json"
	}
	return filepath.Join(home, ".config", "nfltr", "nfltr.json")
}

// LoadConfig reads the config file. Returns empty config if the file doesn't
// exist. Warns when the file has more-permissive-than-0600 permissions.
func LoadConfig() NfltrConfig {
	path := ConfigPath()
	if info, err := os.Stat(path); err == nil {
		if w := configPermWarning(path, info.Mode(), runtime.GOOS); w != "" {
			fmt.Fprint(os.Stderr, w)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return NfltrConfig{}
	}
	var cfg NfltrConfig
	_ = json.Unmarshal(data, &cfg)
	return cfg
}

// configPermWarning is the warning for a config file of mode m that group
// or others can read, with the command that fixes it; none on Windows,
// where Go's mode is no permission (the file's ACL is, and the user
// profile's grants its owner only), as nfltr's other key file checks.
func configPermWarning(path string, m os.FileMode, goos string) string {
	if goos == "windows" || m&0o077 == 0 {
		return ""
	}
	return fmt.Sprintf("warning: config file %s has insecure permissions %o; run: chmod 600 %s\n", path, m&0o777, path)
}

// SaveConfig writes the config file, creating parent directories as needed.
// It is replaced whole (atomicfile.Write): every nfltr process reads it for
// its relay and API key, and one that read it half written got none.
func SaveConfig(cfg NfltrConfig) error {
	path := ConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, data, 0600)
}

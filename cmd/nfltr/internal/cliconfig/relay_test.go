// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliconfig

import (
	"maps"
	"path/filepath"
	"testing"
)

// The relay a command targets with no flag: env, else the saved config
// (or the machine certificate); nothing set is zero-setup local mode.
func TestResolveRelay(t *testing.T) {
	for name, tc := range map[string]struct {
		env        map[string]string
		saved      *NfltrConfig
		wantOK     bool
		wantServer string
		wantSource string
		wantProxy  string
	}{
		"nothing":      {},
		"env server":   {env: map[string]string{"NFLTR_SERVER": "relay:443"}, saved: &NfltrConfig{}, wantOK: true, wantServer: "relay:443", wantSource: "NFLTR_SERVER"},
		"env proxy":    {env: map[string]string{"NFLTR_PROXY_URL": "https://r"}, wantOK: true, wantSource: "NFLTR_PROXY_URL", wantProxy: "https://r"},
		"saved server": {saved: &NfltrConfig{Server: "own:443"}, wantOK: true, wantServer: "own:443", wantSource: "saved config"},
		// A saved HTTP URL belongs to the saved server: an env server never inherits it.
		"saved server + proxy": {saved: &NfltrConfig{Server: "own:8443", ProxyURL: "https://own:8444"}, wantOK: true, wantServer: "own:8443", wantSource: "saved config", wantProxy: "https://own:8444"},
		"env proxy wins":       {env: map[string]string{"NFLTR_PROXY_URL": "https://e"}, saved: &NfltrConfig{Server: "own:8443", ProxyURL: "https://own:8444"}, wantOK: true, wantSource: "NFLTR_PROXY_URL", wantProxy: "https://e"},
		// nfltr's main exports the saved relay (SavedRelayEnv): still the saved config.
		"exported saved relay":     {env: map[string]string{"NFLTR_SERVER": "own:8443", "NFLTR_PROXY_URL": "https://own:8444"}, saved: &NfltrConfig{Server: "own:8443", ProxyURL: "https://own:8444"}, wantOK: true, wantServer: "own:8443", wantSource: "saved config", wantProxy: "https://own:8444"},
		"env server, no saved url": {env: map[string]string{"NFLTR_SERVER": "other:443"}, saved: &NfltrConfig{Server: "own:8443", ProxyURL: "https://own:8444"}, wantOK: true, wantServer: "other:443", wantSource: "NFLTR_SERVER"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "nfltr.json")
			t.Setenv("NFLTR_CONFIG", path)
			if tc.saved != nil {
				if err := SaveConfig(*tc.saved); err != nil {
					t.Fatal(err)
				}
			}
			r, ok := ResolveRelay(func(k string) string { return tc.env[k] })
			if ok != tc.wantOK || r.Server != tc.wantServer || r.ProxyURL != tc.wantProxy {
				t.Fatalf("ResolveRelay = %+v, %v; want server %q ok %v", r, ok, tc.wantServer, tc.wantOK)
			}
			if tc.wantSource == "saved config" {
				tc.wantSource += " " + path
			}
			if r.Source != tc.wantSource {
				t.Fatalf("Source = %q, want %q", r.Source, tc.wantSource)
			}
		})
	}
}

// Every command must reach the saved relay: it becomes
// NFLTR_SERVER/NFLTR_PROXY_URL unless the environment names a relay, so no
// --server default dials nfltr.xyz.
func TestSavedRelayEnv(t *testing.T) {
	own := &NfltrConfig{Server: "own:8443", ProxyURL: "https://own:8444"}
	for name, tc := range map[string]struct {
		env   map[string]string
		saved *NfltrConfig
		want  map[string]string
	}{
		"nothing saved":        {},
		"saved server + url":   {saved: own, want: map[string]string{"NFLTR_SERVER": "own:8443", "NFLTR_PROXY_URL": "https://own:8444"}},
		"saved server, no url": {saved: &NfltrConfig{Server: "own:443"}, want: map[string]string{"NFLTR_SERVER": "own:443"}},
		"env server wins":      {env: map[string]string{"NFLTR_SERVER": "e:443"}, saved: own},
		"env url wins":         {env: map[string]string{"NFLTR_PROXY_URL": "https://e"}, saved: own},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
			if tc.saved != nil {
				if err := SaveConfig(*tc.saved); err != nil {
					t.Fatal(err)
				}
			}
			got := SavedRelayEnv(func(k string) string { return tc.env[k] })
			if !maps.Equal(got, tc.want) && len(got)+len(tc.want) > 0 {
				t.Fatalf("SavedRelayEnv = %v, want %v", got, tc.want)
			}
		})
	}
}

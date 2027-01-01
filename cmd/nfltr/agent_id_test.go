// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

func TestDefaultAgentIDUsesSavedConfigName(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	if err := cliconfig.SaveConfig(cliconfig.NfltrConfig{Name: "saved-agent"}); err != nil {
		t.Fatalf("SaveConfig() error = %v", err)
	}

	if got := cliutil.DefaultAgentID(); got != "saved-agent" {
		t.Fatalf("DefaultAgentID() = %q, want %q", got, "saved-agent")
	}
}

func TestResolveAgentIDPersistsDerivedDefault(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	t.Setenv("AGENT_ID", "")
	t.Setenv("AgentID", "")

	name := ""
	cliutil.ResolveAgentID(&name)
	if name == "" {
		t.Fatal("resolveAgentID() left name empty")
	}

	cfg := cliconfig.LoadConfig()
	if cfg.Name != name {
		t.Fatalf("LoadConfig().Name = %q, want %q", cfg.Name, name)
	}

	name2 := ""
	cliutil.ResolveAgentID(&name2)
	if name2 != name {
		t.Fatalf("second resolveAgentID() = %q, want %q", name2, name)
	}
}

func TestResolveAgentIDPrefersEnvWithoutPersisting(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	t.Setenv("AGENT_ID", "env-agent")
	t.Setenv("AgentID", "")

	name := ""
	cliutil.ResolveAgentID(&name)
	if name != "env-agent" {
		t.Fatalf("resolveAgentID() = %q, want %q", name, "env-agent")
	}

	if cfg := cliconfig.LoadConfig(); cfg.Name != "" {
		t.Fatalf("LoadConfig().Name = %q, want empty", cfg.Name)
	}
}

func TestResolveAgentIDKeepsExplicitValueWithoutPersisting(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	t.Setenv("AGENT_ID", "")
	t.Setenv("AgentID", "")

	name := "custom-agent"
	cliutil.ResolveAgentID(&name)
	if name != "custom-agent" {
		t.Fatalf("resolveAgentID() = %q, want %q", name, "custom-agent")
	}

	if cfg := cliconfig.LoadConfig(); cfg.Name != "" {
		t.Fatalf("LoadConfig().Name = %q, want empty", cfg.Name)
	}
}

func TestResolveAgentIDExplicitValueOverridesSavedConfig(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	t.Setenv("AGENT_ID", "")
	t.Setenv("AgentID", "")
	if err := cliconfig.SaveConfig(cliconfig.NfltrConfig{Name: "saved-agent"}); err != nil {
		t.Fatalf("SaveConfig() error = %v", err)
	}

	name := "managed-worker-1"
	cliutil.ResolveAgentID(&name)
	if name != "managed-worker-1" {
		t.Fatalf("resolveAgentID() = %q, want %q", name, "managed-worker-1")
	}

	if cfg := cliconfig.LoadConfig(); cfg.Name != "saved-agent" {
		t.Fatalf("LoadConfig().Name = %q, want %q", cfg.Name, "saved-agent")
	}
}

// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"github.com/nfltr/nfltr/relaycore/core/session/sessiontest/fake"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/broker"
	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/spf13/viper"
)

func TestNewDispatcher_NoConfig(t *testing.T) {
	//serial: the pod IP and relay config it sets are process-wide (directory.GetPodIP reads the environment; viper)
	viper.Set("rpc.connected_agents_threshold", 10)
	defer viper.Reset()

	ctx := context.Background()
	b := broker.NewInMemoryMessageBroker()
	d := NewDispatcher(ctx, fake.TestLogger(), b, &fake.TestProducer{}, directory.NewNoOpInventory(), directory.NewNoOpInventory(), 5*time.Second)
	if d == nil {
		t.Fatal("expected non-nil dispatcher")
	}
	if d.Config.ConnectedAgentsThreshold != 10 {
		t.Fatalf("expected threshold 10, got %d", d.Config.ConnectedAgentsThreshold)
	}
}

// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"github.com/nfltr/nfltr/relaycore/core/session/sessiontest/fake"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/broker"
	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/spf13/viper"
)

func TestConnectHTTP_UnsubscribeError(t *testing.T) {
	//serial: the pod IP and relay config it sets are process-wide (directory.GetPodIP reads the environment; viper)
	viper.Set("pod_ip.env_var", "TEST_POD_IP")
	t.Setenv("TEST_POD_IP", "10.0.0.1")
	defer viper.Reset()
	synctest.Test(t, func(t *testing.T) {

		b := broker.NewInMemoryMessageBroker()
		_ = b.SetTopicAutoCreation("ns", true)
		ctx := t.Context()

		d := NewDispatcher(ctx, fake.TestLogger(), b, &fake.TestProducer{}, directory.NewNoOpInventory(), directory.NewNoOpInventory(), 5*time.Second, DispatcherConfig{
			ConnectedAgentsThreshold: 100,
			HeartbeatRecvThreshold:   5 * time.Second,
			HeartbeatSendDuration:    2 * time.Second,
			HeartbeatEnabled:         false,
			RecvBufferSize:           10,
		})

		agentID := "oph-unsub-err"
		stream := &mockConnectHTTPServer{
			ctx:     makeGRPCContext(agentID),
			recvErr: io.EOF,
		}

		// Run ConnectHTTP. Close the broker after subscribe to make Unsubscribe fail.
		done := make(chan error, 1)
		go func() { done <- d.ConnectHTTP(stream) }()

		synctest.Wait()
		b.Close()

		synctest.Wait()
		select {
		case err := <-done:
			t.Logf("ConnectHTTP returned: %v", err)
		default:
			t.Fatal("ConnectHTTP didn't return")
		}
	})
}

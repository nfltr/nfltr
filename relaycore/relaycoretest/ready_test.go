// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaycoretest_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/nfltr/nfltr/relaycore/internal/platform/testcert"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
)

// noTransport refuses every request.
type noTransport struct{}

func (noTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("the shared transport was used")
}

// TestReadyProbeOwnTransport: New and NewTLS ask /ready on a transport of
// their own. http.DefaultTransport is the whole process's: any parallel
// test's httptest.Server.Close closes its idle connections, and one closed
// under the probe failed New with "CloseIdleConnections called".
func TestReadyProbeOwnTransport(t *testing.T) {
	//serial: replaces the process-global http.DefaultTransport
	shared := http.DefaultTransport
	http.DefaultTransport = noTransport{}
	t.Cleanup(func() { http.DefaultTransport = shared })
	t.Run("New", func(t *testing.T) { relaycoretest.New(t) })
	t.Run("NewTLS", func(t *testing.T) {
		relaycoretest.NewTLS(t, testcert.Generate(t))
	})
}

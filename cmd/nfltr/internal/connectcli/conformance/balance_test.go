// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/relaytrust/relaytrusttest"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// TestBalanceExhausted: an account whose prepaid balance is exhausted is
// refused typed, never as a bad credential: a data connection the relay answers
// 402, and a session the relay cuts with reason
// ERROR_REASON_BALANCE_EXHAUSTED, each end `nfltr pipe` with exit 9 and
// an error event of code balance_exhausted (docs/guides/connect-sidecar.md
// "Exit codes"). The relay is a stand-in answering as nfltr-relay does
// (billing.enforce on; the relay end to end: nfltr-relay's relaytest
// TestPrepaidSuspensionEnforcedOnBothReplicas).
func TestBalanceExhausted(t *testing.T) {
	t.Parallel()       // its own relay and ports
	r := startRelay(t) // the client's binary; the relay it talks to is the stand-in
	set := relaytrusttest.New(t)
	relayCert := set.Kinds[2].Cert
	var refuse atomic.Bool // the case's answer: 402 at the data connection, else a cut session
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if standInNames(w, req, `[{"agent_id":"m-home-db","services":[{"name":"db"}]}]`) { // online: a machine with no agent is waited for almost all the open timeout
			return
		}
		if refuse.Load() {
			w.WriteHeader(http.StatusPaymentRequired)
			_, _ = io.WriteString(w, `{"code":9,"message":"balance exhausted: top up on the dashboard to continue"}`)
			return
		}
		nc, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer nc.Close() //nolint:errcheck
		m, err := dataplane.Accept(req.Context(), nc, 4<<20, "allow")
		if err != nil {
			return
		}
		_ = m.Serve(func(_ *pb.TCPData, s *dataplane.Session) {
			_ = s.Accept()
			_, _ = s.Read(make([]byte, 1)) // the session is up, then the account is cut
			_ = s.AbortWith(&link.Abort{Code: dataplane.AbortCode(relayv1.ErrorReason_ERROR_REASON_BALANCE_EXHAUSTED), Msg: "balance exhausted: top up on the dashboard to continue"})
		})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{relayCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	for name, refused := range map[string]bool{"refused": true, "cut": false} {
		t.Run(name, func(t *testing.T) {
			refuse.Store(refused)
			cmd := r.nfltr("pipe", "--server", srv.Listener.Addr().String(), "--cert-sha256", relaytrust.Fingerprint(relayCert.Leaf.Raw), "home/db")
			cmd.Env = append(cmd.Env, foreignCert(t)) // a certificate the stand-in takes
			cmd.Stdin = strings.NewReader("x")
			p := startProc(t, "dial", cmd)
			if code := p.exitCode(t, 30*time.Second); code != 9 {
				t.Fatalf("exit %d, want 9 (balance_exhausted)\n%s", code, p.output())
			}
			errs := p.events("error")
			if len(errs) != 1 || errs[0].Code != "balance_exhausted" || !strings.Contains(errs[0].Message, "top up") {
				t.Fatalf("error events %+v, want one of code balance_exhausted saying to top up", errs)
			}
		})
	}
}

// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/tls"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// credSeen is what a data connection upgrade came with.
type credSeen struct {
	cert bool
	key  string
}

// credRelay answers each upgrade with answer(seen); hangUp closes the
// connection instead (a network error).
func credRelay(t *testing.T, answer func(credSeen) int, hangUp bool) (host, pin string, got func() []credSeen) {
	t.Helper()
	var mu sync.Mutex
	var seen []credSeen
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := credSeen{cert: len(r.TLS.PeerCertificates) > 0, key: r.Header.Get("X-Api-Key")}
		mu.Lock()
		seen = append(seen, s)
		mu.Unlock()
		if hangUp {
			c, _, _ := w.(http.Hijacker).Hijack()
			_ = c.Close()
			return
		}
		w.WriteHeader(answer(s))
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "https://"), relaytrust.Fingerprint(srv.Certificate().Raw), func() []credSeen {
		mu.Lock()
		defer mu.Unlock()
		return append([]credSeen(nil), seen...)
	}
}

// `nfltr pipe`, tcp-connect and `connect:` mappings present the machine
// certificate and send no key; a refusal (401/403) is the open's auth
// error; a network error is not a refusal.
func TestDialConfigPresentsTheMachineCertificate(t *testing.T) {
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	refuseCert := func(s credSeen) int {
		if s.cert {
			return http.StatusUnauthorized
		}
		return http.StatusTeapot
	}

	machinetest.Enrolled(t, "127.0.0.1")
	host, pin, got := credRelay(t, refuseCert, false)
	_, err := policy(ctx, t, host, pin)
	if nfnet.CodeOf(err) != nfnet.CodeAuth {
		t.Fatalf("refused certificate: %v, want an auth error", err)
	}
	if g := got(); len(g) != 1 || g[0] != (credSeen{cert: true}) {
		t.Fatalf("upgrades = %+v, want the certificate alone, once (no key)", g)
	}

	// A network error: not a refusal.
	machinetest.Enrolled(t, "127.0.0.1")
	host, pin, got = credRelay(t, nil, true)
	_, err = policy(ctx, t, host, pin)
	if err == nil || nfnet.CodeOf(err) == nfnet.CodeAuth || len(got()) != 1 || !got()[0].cert {
		t.Fatalf("network error: err %v, upgrades %+v", err, got())
	}
}

// policy asks the relay at host for its E2EE policy as `nfltr pipe`
// dials it.
func policy(ctx context.Context, t *testing.T, host, pin string) (string, error) {
	t.Helper()
	d, err := nfnet.NewDialer(DialConfig(host, true, pin, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	return d.E2EEPolicy(ctx)
}

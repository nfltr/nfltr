// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// An IdP that accepts and never answers holds up its own sign-ins only:
// another IdP's discovery runs beside it, and so does the use of one known.
func TestHungIdPHoldsOnlyItsOwnSignIns(t *testing.T) {
	t.Parallel()
	asked := make(chan struct{}, 1)
	hung := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked <- struct{}{}
		<-r.Context().Done()
	}))
	defer hung.Close()
	good := httptest.NewUnstartedServer(nil)
	good.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": good.URL, "jwks_uri": good.URL + "/jwks"})
	})
	good.Start()
	defer good.Close()

	var p providers
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := p.get(ctx, hung.URL); first <- err }()
	<-asked
	type answer struct {
		p   *oidc.Provider
		err error
	}
	other := make(chan answer, 1)
	go func() { pr, err := p.get(context.Background(), good.URL); other <- answer{pr, err} }()
	select {
	case a := <-other:
		if a.err != nil {
			t.Error(a.err)
		}
		if again, err := p.get(context.Background(), good.URL); err != nil || again != a.p {
			t.Errorf("the second use of an IdP: %p, %v, want the one kept (%p)", again, err, a.p)
		}
	case <-time.After(10 * time.Second): //realclock: real sockets; reached only when the sign-in is held up
		t.Error("a sign-in at another IdP waits for the one that never answers")
	}
	cancel()
	if err := <-first; err == nil {
		t.Error("the IdP that never answers answered")
	}
}

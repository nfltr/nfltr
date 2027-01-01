// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/machinecred"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// TestJourneyRevokeRefusesAtOnce is the invariant behind TestJourney/revoked
// (red once: nfltr status on a machine just revoked said
// online): once nfltr machines revoke has returned, the relay answers no
// request of the revoked machine's certificate as valid. The machine asks
// the relay what nfltr status asks (/api/v1/my/agents, its own
// certificate) without pause while the revoke runs, so its answers race
// the revoke; every request sent after the revoke returned must be 401.
func TestJourneyRevokeRefusesAtOnce(t *testing.T) {
	j := newJourney(t)
	laptop := j.machine("laptop", "admin")
	j.login(laptop, true)
	rounds := 3
	if n, err := strconv.Atoi(os.Getenv("NFLTR_REVOKE_RACE_ROUNDS")); err == nil && n > 0 {
		rounds = n
	}
	for i := range rounds {
		box := j.machine("box"+strconv.Itoa(i), "admin")
		j.addMachine(laptop, box)
		cred := machinecred.ForRelay(filepath.Dir(box.config), "127.0.0.1:"+strconv.Itoa(j.r.port))
		if cred == nil {
			t.Fatalf("%s holds no certificate for the relay", box.name)
		}
		client := &http.Client{Timeout: 2 * time.Minute, Transport: cred.TransportFor(relaytrust.WithPin(nil, j.r.pin))}
		url := "https://" + j.r.httpAddr() + "/api/v1/my/agents"
		ask := func() (int, error) {
			resp, err := client.Get(url)
			if err != nil {
				return 0, err
			}
			_ = resp.Body.Close()
			return resp.StatusCode, nil
		}
		if code, err := ask(); err != nil || code != http.StatusOK {
			t.Fatalf("%s before the revoke: %d %v, want 200", box.name, code, err)
		}
		var (
			mu       sync.Mutex
			returned bool
			late     []string
			n        int
		)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					mu.Lock()
					after := returned
					mu.Unlock()
					code, err := ask()
					mu.Lock()
					n++
					if after && code != http.StatusUnauthorized {
						late = append(late, time.Now().Format("15:04:05.000000")+" "+strconv.Itoa(code)+" "+errString(err))
					}
					mu.Unlock()
				}
			}()
		}
		out, err := j.cmd(laptop, "", false, "machines", "revoke", box.name).CombinedOutput()
		if err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("machines revoke %s: %v\n%s", box.name, err, out)
		}
		t.Logf("revoke returned at %s:\n%s", time.Now().Format("15:04:05.000000"), out)
		mu.Lock()
		returned = true
		mu.Unlock()
		time.Sleep(500 * time.Millisecond)
		close(stop)
		wg.Wait()
		if code, err := ask(); code != http.StatusUnauthorized {
			late = append(late, "last: "+strconv.Itoa(code)+" "+errString(err))
		}
		if len(late) > 0 {
			t.Fatalf("round %d: after nfltr machines revoke %s returned, the relay answered its certificate %d times not 401 (of %d requests; the first: %v)", i, box.name, len(late), n, late[:min(len(late), 5)])
		}
		t.Logf("round %d: %d requests raced the revoke of %s; every one after it was 401", i, n, box.name)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

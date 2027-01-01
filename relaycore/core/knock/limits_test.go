// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package knock

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
)

// source is the n-th source address.
func source(n int) netip.Addr { return netip.AddrFrom4([4]byte{198, 18, byte(n >> 8), byte(n)}) }

// serve runs one request of src through ServeHTTP and returns its status.
func serve(ctx context.Context, st *Store, src netip.Addr, op string, m msg) int {
	b, _ := json.Marshal(m) // #nosec G117 -- a test's own proof
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, Path+op, strings.NewReader(string(b)))
	r.RemoteAddr = netip.AddrPortFrom(src, 4242).String()
	w := httptest.NewRecorder()
	st.ServeHTTP(w, r)
	return w.Code
}

// kept is one share its sender parked from src.
type kept struct {
	rid   RID
	proof []byte
}

func (k kept) owner() msg {
	return msg{RID: hex.EncodeToString(k.rid[:]), Proof: base64.RawURLEncoding.EncodeToString(k.proof)}
}

func (k kept) contact(c Contact) msg {
	return msg{RID: hex.EncodeToString(k.rid[:]), Contact: hex.EncodeToString(c[:])}
}

func park(t *testing.T, st *Store, src netip.Addr) kept {
	t.Helper()
	l, _, err := nf1.Mint(host)
	if err != nil {
		t.Fatal(err)
	}
	k := kept{l.Address().RID, l.RegistrationProof()}
	if code := serve(t.Context(), st, src, "park", k.owner()); code != http.StatusOK {
		t.Fatalf("park: %d", code)
	}
	return k
}

func numbered(n int) (c Contact) { binary.BigEndian.PutUint64(c[8:], uint64(n)); return c } // #nosec G115 -- small

// waits starts n waits of src on contact c and returns their statuses.
func waits(ctx context.Context, st *Store, src netip.Addr, k kept, c Contact, n int, codes chan int) {
	for range n {
		go func() { codes <- serve(ctx, st, src, "wait", k.contact(c)) }()
	}
}

// drained checks that no wait is counted any more.
func drained(t *testing.T, st *Store) {
	t.Helper()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.held != 0 || len(st.waits) != 0 {
		t.Fatalf("%d waits of %d sources still counted after every one ended", st.held, len(st.waits))
	}
}

// TestWaitsHeldAreBounded: the waits the relay holds have a bound for each
// contact, each source and all of them; one past it is refused at once, and
// one that ends gives its place back.
func TestWaitsHeldAreBounded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                       string
		sources, contacts, perWait int // sources, contacts a source waits on, waits it sends on each
		want, refused              int
	}{
		{"one contact", 1, 1, 5000, contactWaits, http.StatusTooManyRequests},
		{"one source", 1, 40, contactWaits, sourceWaits, http.StatusTooManyRequests},
		{"the relay", 42, 32, contactWaits, relayWaits, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := DefaultSettings
				s.SourceBurst = 1000 // the waits alone are measured
				st := New(s, []string{host}, nil)
				ctx, cancel := context.WithCancel(t.Context())
				sent := tc.sources * tc.contacts * tc.perWait
				codes := make(chan int, sent)
				for n := range tc.sources {
					var k kept
					for c := range tc.contacts {
						if c%s.Cap == 0 {
							k = park(t, st, source(n))
						}
						if code := serve(ctx, st, source(n), "knock", k.contact(numbered(c))); code != http.StatusOK {
							t.Fatalf("knock: %d", code)
						}
						waits(ctx, st, source(n), k, numbered(c), tc.perWait, codes)
					}
				}
				synctest.Wait()
				if held := sent - len(codes); held != tc.want {
					t.Fatalf("the relay holds %d of %d waits, want %d", held, sent, tc.want)
				}
				for range len(codes) {
					if code := <-codes; code != tc.refused {
						t.Fatalf("a wait past the bound got %d, want %d", code, tc.refused)
					}
				}
				cancel()
				synctest.Wait()
				drained(t, st)
			})
		})
	}
}

// TestWaitsOfEveryRequestASourceCanMake: receivers behind one address that
// knock as fast as their address may, each waiting on its own request until
// the sender answers, are never refused a wait.
func TestWaitsOfEveryRequestASourceCanMake(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		st := New(DefaultSettings, []string{host}, nil)
		var ks []kept
		for n := range 40 { // room for every knock: 8 requests a share
			ks = append(ks, park(t, st, source(1000+n)))
		}
		ctx, cancel := context.WithCancel(t.Context())
		src, codes, held := source(1), make(chan int, 1000), 0
		for end := time.Now().Add(DefaultSettings.TTL - time.Second); time.Now().Before(end); {
			if serve(ctx, st, src, "knock", ks[held/8].contact(numbered(held))) != http.StatusOK {
				time.Sleep(time.Second) // the source's knocks are spent for now
				continue
			}
			n := held
			go func() { // as Client.Wait: again after each Hold
				for {
					if code := serve(ctx, st, src, "wait", ks[n/8].contact(numbered(n))); code != http.StatusAccepted {
						codes <- code
						return
					}
				}
			}()
			held++
		}
		synctest.Wait()
		if len(codes) != 0 || held < 200 {
			t.Fatalf("%d receivers waited (want over 200), %d were refused", held, len(codes))
		}
		t.Logf("%d receivers of one source wait at once", held)
		cancel()
		synctest.Wait()
		drained(t, st)
	})
}

// TestProofChecksAreLimitedPerSource: a source's pending, answer and revoke
// requests are refused past its burst before their proof is checked, and
// another source's are not.
func TestProofChecksAreLimitedPerSource(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"pending", "answer", "revoke"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				st := New(DefaultSettings, []string{host}, nil)
				k := park(t, st, source(1))
				m := k.owner()
				m.Contact = k.contact(numbered(1)).Contact
				checked, slow := 0, 0
				for range 10 * proofBurst {
					if serve(t.Context(), st, source(1), op, m) == http.StatusTooManyRequests {
						slow++
					} else {
						checked++
					}
				}
				if checked != proofBurst || slow == 0 {
					t.Fatalf("%d of %d requests had their proof checked, want %d", checked, 10*proofBurst, proofBurst)
				}
				m.Proof = ""
				if code := serve(t.Context(), st, source(1), op, m); code != http.StatusTooManyRequests {
					t.Fatalf("a request past the burst with no proof got %d: its proof was checked first", code)
				}
				if code := serve(t.Context(), st, source(2), op, m); code != http.StatusForbidden {
					t.Fatalf("another source's request got %d, want its proof checked (403)", code)
				}
			})
		})
	}
}

// TestSendersOfOneSourceAskOn: a source with its most shares kept, each
// asking for its pending requests every 2 s, is never refused, and with
// every share's most requests pending answers them all within a few askings.
func TestSendersOfOneSourceAskOn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := DefaultSettings
		s.SourceBurst = s.PerSource
		st := New(s, []string{host}, nil)
		src := source(1)
		var ks []kept
		for range s.PerSource {
			ks = append(ks, park(t, st, src))
		}
		ask := func(rounds int) (refused, answered int) {
			for range rounds {
				for _, k := range ks {
					if serve(t.Context(), st, src, "pending", k.owner()) == http.StatusTooManyRequests {
						refused++
						continue
					}
					cs, _ := st.Pending(k.rid, k.proof) // the contacts it was told
					for _, c := range cs {
						m := k.owner()
						m.Contact = hex.EncodeToString(c[:])
						if serve(t.Context(), st, src, "answer", m) == http.StatusOK {
							answered++
						}
					}
				}
				time.Sleep(2 * time.Second)
			}
			return refused, answered
		}
		if refused, _ := ask(60); refused != 0 {
			t.Fatalf("%d of %d askings refused over 2 minutes", refused, 60*len(ks))
		}
		for i, k := range ks {
			for c := range s.Cap {
				if _, err := st.Knock(t.Context(), source(100+i), k.rid, numbered(c)); err != nil {
					t.Fatal(err)
				}
			}
		}
		const rounds = 30 // a minute
		if _, answered := ask(rounds); answered != len(ks)*s.Cap {
			t.Fatalf("%d of %d requests answered in %d askings", answered, len(ks)*s.Cap, rounds)
		}
	})
}

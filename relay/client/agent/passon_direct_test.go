// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
)

// lentOrg is an organisation whose rules admit nobody: a client is let in
// by a second certificate beside its own (a grant, or access passed on), to
// that certificate's end, unless it was taken back.
type lentOrg struct{ *fakeOrg }

func (l lentOrg) CheckClient(certs []*x509.Certificate, services []string, now time.Time) (time.Time, error) {
	if len(certs) < 2 {
		return time.Time{}, errors.New("no rule lets it use this service")
	}
	until, err := l.fakeOrg.CheckClient(certs[:1], services, now)
	if err != nil {
		return time.Time{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.revoked[certs[1].SerialNumber.String()] {
		return time.Time{}, errors.New("taken back")
	}
	if !now.Before(certs[1].NotAfter) {
		return time.Time{}, errors.New("ended")
	}
	if certs[1].NotAfter.Before(until) {
		until = certs[1].NotAfter
	}
	return until, nil
}

// lentRig is a rig of a lentOrg, whose client's own certificate opens
// nothing by itself.
func lentRig(t *testing.T) *directRig {
	return lentRigOf(t, func(o lentOrg) Org { return o })
}

func lentRigOf(t *testing.T, org func(lentOrg) Org) *directRig {
	r := newDirectRig(t, DirectOn, rigMem)
	tb := r.l.targets.services
	o := org(lentOrg{r.org})
	tb.direct.org = o
	for _, s := range tb.byName {
		if s.org != nil {
			s.org = o
		}
	}
	return r
}

// lent opens a session that presents a second certificate for life beside
// the client's own, and runs it.
func lent(t *testing.T, r *directRig, life time.Duration) (*DirectSession, *orgConn, chan PathEvent, *x509.Certificate) {
	t.Helper()
	first, err := r.open(t, r.svc)
	if err != nil {
		t.Fatal(err)
	}
	extra := r.client.o.machine(t, "extra", nil, life, false)
	both := r.client.cert
	both.Certificate = append(slices.Clone(both.Certificate), extra.Certificate[0])
	cfg := r.d.punchTLS(&directPair{machine: "web"})
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &both, nil }
	BindNameTLS(cfg, []string{r.alpn + passALPNSuffix}, false)
	ds, tc := frameOrg(t, r.d, first, cfg)
	t.Cleanup(func() { _ = tc.Close() })
	events := make(chan PathEvent, 16)
	if err := ds.Run(tc.ConnectionState(), "web", "web", "blob", r.mode, pathSink(events)); err != nil {
		t.Fatal(err)
	}
	return ds, tc, events, extra.Leaf
}

func ping(t *testing.T, tc *orgConn) {
	t.Helper()
	_ = tc.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.WriteString(tc, "ping"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(tc, make([]byte, 4)); err != nil {
		t.Fatalf("echo: %v", err)
	}
	_ = tc.SetDeadline(time.Time{})
}

// clientConn is the direct connection of r's client.
func clientConn(t *testing.T, r *directRig) *quic.Conn {
	t.Helper()
	p := r.d.pair("web", "web")
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.q == nil {
		t.Fatal("no direct connection")
	}
	return p.q
}

// openAfter reports whether q is still open d from now.
func openAfter(t *testing.T, q *quic.Conn, d time.Duration) bool {
	select {
	case <-q.Context().Done():
		return false
	case <-after(t, d):
		return true
	}
}

// lentRefused reports whether the agent refuses r's client, with cert, a
// control exchange, a relayed re-attach and a direct connection: each made
// with that certificate alone.
func lentRefused(t *testing.T, r *directRig, cert tls.Certificate) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for what, proto := range map[string]string{"control": MachineALPN("web", DirectServiceName), "re-attach": orgReattachALPN} {
		st := r.orgReattachTLS(t, cert, proto)
		if what == "control" {
			_, _ = io.WriteString(st, `{"service":"blob"}`+"\n")
		}
		_ = st.SetReadDeadline(time.Now().Add(20 * time.Second))
		_, err := st.Read(make([]byte, 1))
		var alert tls.AlertError
		out[what] = errors.As(err, &alert) || err != nil && strings.Contains(err.Error(), "remote error: tls")
		_ = st.Close()
	}
	d := r.l.targets.services.direct
	err := d.listenTLS().VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert.Leaf}})
	out["direct connection"] = err != nil
	return out
}

func allRefused(t *testing.T, r *directRig, cert tls.Certificate, want bool) {
	t.Helper()
	for what, got := range lentRefused(t, r, cert) {
		if got != want {
			t.Errorf("%s: refused %v, want %v", what, got, want)
		}
	}
}

// A session that a second certificate admits (a grant, or access passed on)
// goes direct as any other: its machine's control exchange, its direct
// connection and its relayed re-attach show the machine's own certificate
// alone, and stand on the session that runs. Nothing else does: the same
// machine before its session and after it, and another machine meanwhile,
// are refused as ever.
func TestLentSessionGoesDirect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := lentRig(t)
		allRefused(t, r, r.client.cert, true) // no session yet
		_, tc, events, _ := lent(t, r, time.Hour)
		waitPath(t, events, PathDirect)
		ping(t, tc)
		allRefused(t, r, r.client.cert, false)
		allRefused(t, r, r.client.o.machine(t, "other", []string{"db"}, time.Hour, false), true)
		d := r.l.targets.services.direct
		if _, err := d.admits(d.org, tls.ConnectionState{PeerCertificates: []*x509.Certificate{r.client.cert.Leaf}}, []string{"another"}, time.Now(), false); err == nil {
			t.Fatal("a session of one service let its client to another's direct path")
		}
		// the direct path dies: the session goes on relayed
		_ = clientConn(t, r).CloseWithError(0, "the direct path dies")
		waitPath(t, events, PathRelayed)
		ping(t, tc)
		_ = tc.Close()
		pause(time.Second)
		// ended, it is findable for a while: a re-attach is answered with its
		// end, and nothing else stands on it
		if got := lentRefused(t, r, r.client.cert); !got["control"] || !got["direct connection"] || got["re-attach"] {
			t.Fatalf("just after the session's end, refused: %v", got)
		}
		pause(directDetach + time.Minute) // the agent forgot it
		allRefused(t, r, r.client.cert, true)
	})
}

// lentAudit is a lentOrg that counts the refusals it is told to record.
type lentAudit struct {
	lentOrg
	refused *atomic.Int32
}

func (lentAudit) Audit([]*x509.Certificate, string, []string, time.Time) (func(orgaudit.End), error) {
	return func(orgaudit.End) {}, nil
}
func (l lentAudit) AuditRefused([]*x509.Certificate, string, error, time.Time) { l.refused.Add(1) }

// The control exchange nfltr makes for a session on a grant can reach the
// machine when the session is over: it is refused, and no record says that
// the organisation refused this client, whose session's record stands
// alone. One of a client that has had no session here is recorded, before
// and once the machine forgot the session.
func TestControlAfterItsSessionIsNoRecordedRefusal(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		var refused atomic.Int32
		r := lentRigOf(t, func(o lentOrg) Org { return lentAudit{o, &refused} })
		control := func(when string, recorded bool) {
			t.Helper()
			n := refused.Load()
			st := r.orgReattachTLS(t, r.client.cert, MachineALPN("web", DirectServiceName))
			_ = st.SetReadDeadline(time.Now().Add(20 * time.Second))
			if _, err := st.Read(make([]byte, 1)); err == nil {
				t.Errorf("%s: the control exchange was answered", when)
			}
			_ = st.Close()
			if got := refused.Load() > n; got != recorded {
				t.Errorf("%s: recorded as a refusal %v, want %v", when, got, recorded)
			}
		}
		control("no session yet", true)
		_, tc, events, _ := lent(t, r, time.Hour)
		waitPath(t, events, PathDirect)
		ping(t, tc)
		_ = tc.Close()
		pause(time.Second)
		control("just after the session", false)
		pause(directDetach + time.Minute)
		control("long after it", true)
	})
}

// What let the session in ends, or is taken back: the session is cut, and
// its machine's direct connection with it, and a new control exchange,
// connection or re-attach is refused.
func TestLentSessionsEndEndsItsDirectConnection(t *testing.T) {
	t.Parallel()
	for _, taken := range []bool{false, true} {
		t.Run(map[bool]string{false: "ended", true: "taken back"}[taken], func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r := lentRig(t)
				_, tc, events, extra := lent(t, r, 10*time.Minute)
				waitPath(t, events, PathDirect)
				q := clientConn(t, r)
				if taken {
					r.org.change(extra)
				} else {
					pause(time.Until(extra.NotAfter))
				}
				if !cutWithin(tc, 5*time.Second) {
					t.Fatal("the session went on")
				}
				if openAfter(t, q, 5*time.Second+directCutGrace) {
					t.Fatal("the direct connection went on")
				}
				allRefused(t, r, r.client.cert, true)
			})
		})
	}
}

// Two sessions of a machine share its direct connection: the end of the
// first one's access cuts that session alone, the end of the last one's the
// connection.
func TestLentSessionsShareADirectConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := lentRig(t)
		_, short, e1, first := lent(t, r, 10*time.Minute)
		waitPath(t, e1, PathDirect)
		_, long, e2, second := lent(t, r, 20*time.Minute)
		waitPath(t, e2, PathDirect)
		q := clientConn(t, r)
		pause(time.Until(first.NotAfter))
		if !cutWithin(short, 5*time.Second) {
			t.Fatal("the first session went on past its end")
		}
		if !openAfter(t, q, time.Minute) {
			t.Fatal("the second session's direct connection was cut at the first one's end")
		}
		ping(t, long)
		pause(time.Until(second.NotAfter))
		if !cutWithin(long, 5*time.Second) {
			t.Fatal("the second session went on past its end")
		}
		if openAfter(t, q, 5*time.Second+directCutGrace) {
			t.Fatal("the direct connection went on past the last session's end")
		}
	})
}

// A control exchange that comes while its session is still being set up
// here (its client's handshake ends first) waits for it, within a bound.
func TestLentControlWaitsForItsSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := lentRig(t)
		d := r.l.targets.services.direct
		cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{r.client.cert.Leaf}}
		ask := func() <-chan error {
			got := make(chan error, 1)
			go func() { _, err := d.admits(d.org, cs, d.services, time.Now(), true); got <- err }()
			return got
		}
		setUp := d.handshaking()
		got := ask()
		synctest.Wait()
		select {
		case err := <-got:
			t.Fatalf("answered before the session was set up: %v", err)
		default:
		}
		start := time.Now()
		if err := <-got; err == nil || time.Since(start) >= e2eeHeaderTimeout {
			t.Fatalf("no session came: %v after %s, want a refusal inside the handshake's bound", err, time.Since(start))
		}
		got = ask()
		synctest.Wait()
		lent(t, r, time.Hour)
		setUp()
		if err := <-got; err != nil {
			t.Fatalf("its session is set up: %v", err)
		}
	})
}

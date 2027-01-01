// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/orgaudit"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// auditOrg is a fakeOrg that keeps an audit record (OrgAuditor).
type auditOrg struct {
	*fakeOrg
	opened  chan string
	ended   chan orgaudit.End
	refused chan string
	fail    error // Audit's: the open record not written
}

func (a *auditOrg) AuditRefused(certs []*x509.Certificate, service string, why error, _ time.Time) {
	a.refused <- certs[0].Subject.CommonName + "/" + service + ": " + why.Error()
}

func (a *auditOrg) Audit(certs []*x509.Certificate, service string, _ []string, _ time.Time) (func(orgaudit.End), error) {
	if a.fail != nil {
		return nil, a.fail
	}
	a.opened <- certs[0].Subject.CommonName + "/" + service
	return func(e orgaudit.End) { a.ended <- e }, nil
}

// orgMemTunnel is orgTunnel to memTargetAddr, its targets dialled in
// memory (in a synctest bubble).
func orgMemTunnel(t *testing.T) (*linkSessions, *testOrg, tls.Certificate, *memTargets) {
	t.Helper()
	targets := &memTargets{}
	t.Cleanup(targets.closeUnread)
	l, o, cli := orgTunnel(t, memTargetAddr)
	l.targets.dial = targets.dial
	return l, o, cli, targets
}

// TestOrgSessionAudited: a session the agent admits is audited at its
// open (the client certificate and the service), and at its end with the
// plaintext bytes each way and why it ended: either side's end, or a
// change that revokes the client.
func TestOrgSessionAudited(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for _, revoke := range []bool{false, true} {
			l, o, cli, targets := orgMemTunnel(t)
			targets.serveOne(t.Context(), memTargetAddr, func(c net.Conn) {
				_, _ = io.ReadFull(c, make([]byte, len("hello")))
				_, _ = io.WriteString(c, "world!")
				_, _ = io.Copy(io.Discard, c) // until the client's end, or the revoke's cut
			})
			a := &auditOrg{fakeOrg: l.targets.org.(*fakeOrg), opened: make(chan string, 1), ended: make(chan orgaudit.End, 1)}
			l.targets.org = a
			s, c := memSessionPair(t)
			h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "localhost:1", E2Ee: true, Answer: true})
			if err != nil {
				t.Fatal(err)
			}
			go l.accept("", h, s)
			if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
				t.Fatalf("answer %v, %v", a, err)
			}
			tc := orgClient(c, o, cli, "localhost:1")
			if _, err := io.WriteString(tc, "hello"); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(tc, make([]byte, len("world!"))); err != nil {
				t.Fatal(err)
			}
			if got := <-a.opened; got != "cli/localhost:1" {
				t.Fatalf("opened %q", got)
			}
			want := orgaudit.ReasonClosed
			if revoke {
				want = orgaudit.ReasonRevoked
				a.change(cli.Leaf)
			} else {
				_ = tc.CloseWrite()
				go func() { _, _ = io.Copy(io.Discard, tc) }() // the agent's end is the client's to read: its record waits for that
			}
			select {
			case e := <-a.ended:
				if e.In != 5 || e.Out != 6 || e.Reason != want || e.Path != PathRelayed || e.Closed.IsZero() {
					t.Fatalf("revoke %v: the end %+v, want in 5 out 6 reason %s", revoke, e, want)
				}
			case <-bubbleAfter(10 * time.Second):
				t.Fatalf("revoke %v: no audit end", revoke)
			}
			_ = tc.Close()
		}
	})
}

// TestOrgRefusalAudited: a client the organisation refuses is audited
// refused (its certificate, the service and why), and no session opens.
func TestOrgRefusalAudited(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, o, cli, _ := orgMemTunnel(t) // refused: its target is never dialled
		a := &auditOrg{fakeOrg: l.targets.org.(*fakeOrg), opened: make(chan string, 1), ended: make(chan orgaudit.End, 1), refused: make(chan string, 1)}
		a.allow = []string{"ops"} // cli is in db
		l.targets.org = a
		s, c := memSessionPair(t)
		h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "localhost:1", E2Ee: true, Answer: true})
		if err != nil {
			t.Fatal(err)
		}
		go l.accept("", h, s)
		if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
			t.Fatalf("answer %v, %v", a, err)
		}
		tc := orgClient(c, o, cli, "localhost:1")
		defer tc.Close()                   //nolint:errcheck
		_, _ = io.WriteString(tc, "hello") // the handshake: refused
		select {
		case got := <-a.refused:
			if !strings.HasPrefix(got, "cli/localhost:1: no rule lets it use") {
				t.Fatalf("refused %q", got)
			}
		case <-bubbleAfter(10 * time.Second):
			t.Fatal("no refusal audited")
		}
		select {
		case got := <-a.opened:
			t.Fatalf("a refused client's session opened: %q", got)
		default:
		}
	})
}

// blockingAudit is a fakeOrg whose Audit (the open line) returns only at
// release.
type blockingAudit struct {
	*fakeOrg
	called, release chan struct{}
}

func (a *blockingAudit) AuditRefused([]*x509.Certificate, string, error, time.Time) {}

func (a *blockingAudit) Audit([]*x509.Certificate, string, []string, time.Time) (func(orgaudit.End), error) {
	close(a.called)
	<-a.release
	return func(orgaudit.End) {}, nil
}

// TestOrgSessionDialAfterTheOpenLine: an admitted session's target is
// dialled only once its open line is written (finding F1: an exec
// service's program never starts unrecorded), and no byte crosses either
// way before the line is written (spec/AuditLog.tla OpenLine, Dial,
// Serve; ServedIsDurable).
func TestOrgSessionDialAfterTheOpenLine(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, o, cli := orgTunnel(t, "localhost:1")
		a := &blockingAudit{fakeOrg: l.targets.org.(*fakeOrg), called: make(chan struct{}), release: make(chan struct{})}
		s, c := memSessionPair(t)
		target, far := net.Pipe()
		t.Cleanup(func() { _ = far.Close() })
		dial := func() net.Conn {
			select {
			case <-a.release:
			default:
				t.Error("the target was dialled before its open line was written")
			}
			return target
		}
		p := sessionPlan{org: a, services: []string{"localhost:1"}, bind: serviceBind{agent: "web", service: "localhost:1"}}
		done := make(chan struct{})
		go func() { defer close(done); serveE2EETCP(s, dial, p, slog.New(slog.DiscardHandler)) }()
		tc := orgClient(c, o, cli, "localhost:1")
		if _, err := io.WriteString(tc, "hello"); err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = io.WriteString(far, "world!") }()
		atClient, atTarget := make(chan string, 1), make(chan string, 1)
		go func() { b := make([]byte, 6); _, _ = io.ReadFull(tc, b); atClient <- string(b) }()
		go func() { b := make([]byte, 5); _, _ = io.ReadFull(far, b); atTarget <- string(b) }()
		<-a.called
		synctest.Wait()
		select {
		case got := <-atClient:
			t.Fatalf("the client read %q before the open line was written", got)
		case got := <-atTarget:
			t.Fatalf("the target read %q before the open line was written", got)
		case <-bubbleAfter(300 * time.Millisecond):
		}
		close(a.release)
		for _, ch := range []struct {
			got  chan string
			want string
		}{{atClient, "world!"}, {atTarget, "hello"}} {
			select {
			case got := <-ch.got:
				if got != ch.want {
					t.Fatalf("read %q, want %q", got, ch.want)
				}
			case <-bubbleAfter(10 * time.Second):
				t.Fatalf("no %q after the open line", ch.want)
			}
		}
		_ = tc.Close()
		_ = far.Close()
		<-done
	})
}

// TestOrgSessionUnrecordedRefused (finding F1, spec/AuditLog.tla
// ServedIsDurable): a session whose open record cannot be written is
// refused at the handshake: the client reads the refusal, the service is
// never dialled and no byte reaches it.
func TestOrgSessionUnrecordedRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t) // the refused client's session lingers its detach bound
		l, o, cli, targets := orgMemTunnel(t)
		dialled := make(chan struct{}, 1)
		targets.serveOne(t.Context(), memTargetAddr, func(net.Conn) { dialled <- struct{}{} })
		a := &auditOrg{fakeOrg: l.targets.org.(*fakeOrg), opened: make(chan string, 1), ended: make(chan orgaudit.End, 1),
			fail: errors.New("disk full")}
		l.targets.org = a
		var logged syncBuffer
		l.logger = slog.New(slog.NewTextHandler(&logged, nil))
		s, c := memSessionPair(t)
		h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "localhost:1", E2Ee: true, Answer: true})
		if err != nil {
			t.Fatal(err)
		}
		go l.accept("", h, s)
		if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
			t.Fatalf("answer %v, %v", a, err)
		}
		tc := orgClient(c, o, cli, "localhost:1")
		defer tc.Close() //nolint:errcheck
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(tc, "hello")
		if _, err := tc.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "bad certificate") {
			t.Fatalf("the client read %v, want the handshake's refusal", err)
		}
		synctest.Wait()
		select {
		case <-dialled:
			t.Fatal("an unrecorded session dialled the service")
		case <-bubbleAfter(200 * time.Millisecond):
		}
		if got := logged.String(); !strings.Contains(got, "session refused: its access record was not written") || !strings.Contains(got, "disk full") {
			t.Fatalf("the serving machine's log: %q", got)
		}
	})
}

// syncBuffer is a bytes.Buffer a logger writes from the session's goroutine.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestOrgSessionRevokedSaysSo: a session this machine cuts because the
// organisation revoked its client ends at the client with the abort code
// of ERROR_REASON_ACCESS_REVOKED; one cut at its admission's own end (a
// grant's) with ERROR_REASON_ACCESS_ENDED, never a bare reset, which reads
// as a network fault.
func TestOrgSessionRevokedSaysSo(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for revoke, want := range map[bool]relayv1.ErrorReason{
			true:  relayv1.ErrorReason_ERROR_REASON_ACCESS_REVOKED,
			false: relayv1.ErrorReason_ERROR_REASON_ACCESS_ENDED,
		} {
			l, o, cli, targets := orgMemTunnel(t)
			targets.serveOne(t.Context(), memTargetAddr, func(c net.Conn) { _, _ = io.Copy(c, c) })
			s, c := memSessionPair(t)
			h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "localhost:1", E2Ee: true, Answer: true})
			if err != nil {
				t.Fatal(err)
			}
			served := make(chan struct{})
			go func() { l.accept("", h, abortPipe{s, new(sync.Once)}); close(served) }()
			if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
				t.Fatalf("answer %v, %v", a, err)
			}
			tc := orgClient(c, o, cli, "localhost:1")
			if _, err := io.WriteString(tc, "hello"); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(tc, make([]byte, 5)); err != nil {
				t.Fatal(err)
			}
			if revoke {
				l.targets.org.(*fakeOrg).change(cli.Leaf)
			} // else its certificate's end comes
			_, err = tc.Read(make([]byte, 1))
			a, ok := errors.AsType[*link.Abort](err)
			if !ok && !errors.Is(err, link.ErrReset) {
				t.Fatalf("revoke %v: the client's read: %v, want a reset", revoke, err)
			}
			if reason, _ := dataplane.AbortReason(a); reason != want {
				t.Errorf("revoke %v: the client's read: %v (reason %v), want %v", revoke, err, reason, want)
			}
			_ = tc.Close()
			<-served
		}
	})
}

// abortPipe is a memSessionPair end that carries an abort's code and ends
// once, as a link session does: a Reset during the abort waits for it (a
// QueueConn ends its directions one after the other, and Join's Reset came
// between).
type abortPipe struct {
	*QueueConn
	once *sync.Once
}

func (p abortPipe) AbortWith(a *link.Abort) error { p.once.Do(func() { p.end(a) }); return nil }
func (p abortPipe) Reset() error                  { return p.AbortWith(&link.Abort{}) }

// TestOrgCutSessionsReason: a session that ends without the client's end
// (its program interrupted, its connection lost, or the relay's cut) is
// recorded with a reason this machine knows. The relay may cut it before
// this machine takes the change that revokes it (a session from another
// relay account: the relay ends it on the organisation's new status, which
// reaches the machine a moment later), so the end waits cutSettle
// (TestMain's 1 s) for that change: "revoked" when a revocation signed by
// the time it ended refuses the client, whatever other change comes before.
// A client removed after it had gone was not cut by that (an interrupted
// command read "revoked"), a refusal with no time says nothing of it, and
// with no refusal nothing is known either: "cut", never "closed".
func TestOrgCutSessionsReason(t *testing.T) {
	t.Parallel()
	const moment = 200 * time.Millisecond
	for name, tc := range map[string]struct {
		after func(a *auditOrg, cli *x509.Certificate, cut time.Time) // what comes after the end
		want  string
	}{
		"nothing": {func(*auditOrg, *x509.Certificate, time.Time) {}, orgaudit.ReasonCut},
		"revoked before, told after": {func(a *auditOrg, cli *x509.Certificate, cut time.Time) {
			bubbleSleep(moment)
			a.changeAt(cut.Add(-moment), cli)
		}, orgaudit.ReasonRevoked},
		"revoked after": {func(a *auditOrg, cli *x509.Certificate, _ time.Time) {
			bubbleSleep(moment)
			a.changeAt(time.Now(), cli)
		}, orgaudit.ReasonCut},
		"refused, no time known": {func(a *auditOrg, cli *x509.Certificate, _ time.Time) {
			bubbleSleep(moment)
			a.change(cli)
		}, orgaudit.ReasonCut},
		"refused, its time known later": {func(a *auditOrg, cli *x509.Certificate, cut time.Time) {
			bubbleSleep(moment)
			a.change(cli)
			bubbleSleep(moment)
			a.changeAt(cut.Add(-moment), cli)
		}, orgaudit.ReasonRevoked},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l, o, cli, targets := orgMemTunnel(t)
				targets.serveOne(t.Context(), memTargetAddr, func(c net.Conn) {
					_, _ = io.ReadFull(c, make([]byte, len("hello")))
					_, _ = io.WriteString(c, "world!")
					_, _ = io.Copy(io.Discard, c)
				})
				a := &auditOrg{fakeOrg: l.targets.org.(*fakeOrg), opened: make(chan string, 1), ended: make(chan orgaudit.End, 1)}
				l.targets.org = a
				s, c := memSessionPair(t)
				h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "localhost:1", E2Ee: true, Answer: true})
				if err != nil {
					t.Fatal(err)
				}
				go l.accept("", h, s)
				if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
					t.Fatalf("answer %v, %v", a, err)
				}
				sess := orgClient(c, o, cli, "localhost:1")
				if _, err := io.WriteString(sess, "hello"); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(sess, make([]byte, len("world!"))); err != nil {
					t.Fatal(err)
				}
				<-a.opened
				cut := time.Now()
				_ = c.Close() // the transport ends, no close_notify
				tc.after(a, cli.Leaf, cut)
				select {
				case e := <-a.ended:
					if e.Reason != tc.want || e.In != 5 || e.Out != 6 || e.Closed.Sub(cut) > 150*time.Millisecond {
						t.Fatalf("the end %+v (%v after the cut), want reason %s, in 5 out 6, closed at the cut", e, e.Closed.Sub(cut), tc.want)
					}
				case <-bubbleAfter(10 * time.Second):
					t.Fatal("no audit end")
				}
			})
		})
	}
}

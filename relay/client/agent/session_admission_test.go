// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/internal/bytequeue"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/grpc/metadata"
)

// answerStream is a relay's stream that keeps each session's last answer
// and abort reason.
type answerStream struct {
	*fakeRelayStream
	amu     sync.Mutex
	answers map[string]*relayv1.SessionAnswer
	aborts  map[string]relayv1.ErrorReason
	cleanly map[string]bool // ended first without an abort
}

func (s *answerStream) Send(f *pb.TCPData) error {
	id := f.GetSessionId()
	s.amu.Lock()
	switch {
	case f.GetClose():
		_, aborted := s.aborts[id]
		if f.GetAbort() {
			s.aborts[id] = relayv1.ErrorReason(f.GetAbortReason())
		} else if !aborted {
			s.cleanly[id] = true
		}
	case s.answers[id] == nil && !strings.HasPrefix(id, "_"):
		s.answers[id], _ = dataplane.ReadAnswer(bytes.NewReader(f.GetData()))
	}
	s.amu.Unlock()
	return s.fakeRelayStream.Send(f)
}

func (s *answerStream) answer(id string) *relayv1.SessionAnswer {
	synctest.Wait()
	s.amu.Lock()
	defer s.amu.Unlock()
	return s.answers[id]
}

func (s *answerStream) open(id, source string) *relayv1.SessionAnswer {
	s.feed(&pb.TCPData{SessionId: id, TargetAddr: "db", Open: true, E2Ee: true, Answer: true, ClientAddr: source})
	return s.answer(id)
}

// admissionRig is a tunnel's stream to an organisation's service, the relay
// the test's.
func admissionRig(t *testing.T, org Org, a *sessionAdmission, md metadata.MD, logger *slog.Logger) *answerStream {
	t.Helper()
	table, err := NewServiceTable([]Service{{Name: "db", Kind: agentservices.TCP, Queue: NewSessionQueue(4), E2EE: agentservices.E2EEOn, Org: org}})
	if err != nil {
		t.Fatal(err)
	}
	st := &answerStream{answers: map[string]*relayv1.SessionAnswer{}, aborts: map[string]relayv1.ErrorReason{}, cleanly: map[string]bool{},
		fakeRelayStream: &fakeRelayStream{in: make(chan *pb.TCPData), stop: make(chan struct{}), closed: map[string]bool{}, md: md}}
	done := make(chan error, 1)
	go func() {
		done <- serveTCPStream(context.Background(), st, sessionTargets{services: table, agent: "web", admission: a}, nil, nil, logger, &tcpStreamGrowth{}, nil)
	}()
	t.Cleanup(func() { close(st.stop); <-done })
	return st
}

func wantLimit(t *testing.T, a *relayv1.SessionAnswer, limit int) {
	t.Helper()
	if a.GetReason() != relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED || !strings.Contains(a.GetMessage(), strconv.Itoa(limit)) {
		t.Errorf("a session over the bound is answered %v, want ERROR_REASON_LIMIT_EXCEEDED naming the limit, %d", a, limit)
	}
}

// Sessions whose client proves nothing take at most maxUnadmitted places of
// a tunnel, three quarters of them from one address. One more is refused at
// once with the limit it met, and the places are free again once the
// handshakes' bound passed.
func TestUnadmittedSessionsAreBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		o := newTestOrg(t)
		var log bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&log, nil))
		st := admissionRig(t, o.agentOrg(o.machine(t, "web", []string{"web"}, time.Hour, false)), newSessionAdmission(logger), nil, logger)
		const ofSource = maxUnadmitted * 3 / 4
		start := time.Now()
		for i := range ofSource {
			if r := st.open("a"+strconv.Itoa(i), "192.0.2.1"); r == nil || r.GetReason() != 0 {
				t.Fatalf("session %d of one address: %v", i, r)
			}
		}
		wantLimit(t, st.open("a-over", "192.0.2.1"), ofSource)
		for i := range maxUnadmitted - ofSource {
			if r := st.open("b"+strconv.Itoa(i), "192.0.2.2"); r == nil || r.GetReason() != 0 {
				t.Fatalf("session %d of another address: %v", i, r)
			}
		}
		wantLimit(t, st.open("b-over", "192.0.2.2"), maxUnadmitted)
		wantLimit(t, st.open("c-over", ""), maxUnadmitted)
		if waited := time.Since(start); waited != 0 {
			t.Errorf("the refusals took %v, want none", waited)
		}
		if n := strings.Count(log.String(), "\n"); n != 1 {
			t.Errorf("three refusals at once log %d lines, want 1:\n%s", n, &log)
		}
		bubbleSleep(e2eeHeaderTimeout + time.Second)
		if r := st.open("later", "192.0.2.1"); r == nil || r.GetReason() != 0 {
			t.Errorf("once the first sessions' handshakes ended: %v", r)
		}
	})
}

// A place is an unadmitted session's: an admitted one gives it back while it
// goes on, and the agent link's sessions take from the same places.
func TestAdmittedSessionLeavesItsPlace(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t)
	cli := o.machine(t, "cli", []string{"db"}, time.Hour, false)
	l := orgSessions(t, o.agentOrg(o.machine(t, "web", nil, time.Hour, false)), "db")
	a := newSessionAdmission(slog.New(slog.DiscardHandler))
	a.slots.limit = 1
	l.targets.admission = a
	for i := range 3 { // each stays open
		if _, err := orgSession(t, l, "db", &cli); err != nil {
			t.Fatalf("session %d, the ones before it admitted: %v", i, err)
		}
	}
	s, c := sessionPair(t) // one whose client leaves gives its place back too
	_ = c.Close()
	h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "db", E2Ee: true, Answer: true})
	if err != nil {
		t.Fatal(err)
	}
	l.accept("", h, s)
	done, _ := a.slots.admit("")
	if done == nil {
		t.Fatal("the admitted sessions still hold a place")
	}
	if _, err := orgSession(t, l, "db", &cli); err == nil || !strings.Contains(err.Error(), "LIMIT_EXCEEDED") {
		t.Errorf("a link session with no place left: %v, want LIMIT_EXCEEDED", err)
	}
}

// slowOrg is an Org busy as a session starts: nothing reads the session.
type slowOrg struct {
	*fakeOrg
	busy chan struct{}
}

func (o slowOrg) Changed() <-chan struct{} { <-o.busy; return o.fakeOrg.Changed() }

// What unadmitted sessions hold unread is bounded too, three quarters of it
// from one address. The session that goes over is reset with the reason,
// never ended cleanly, and the others go on.
func TestUnadmittedSessionsBytesAreBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		o := newTestOrg(t)
		org := slowOrg{o.agentOrg(o.machine(t, "web", []string{"web"}, time.Hour, false)), make(chan struct{})}
		logger := slog.New(slog.DiscardHandler)
		st := admissionRig(t, org, newSessionAdmission(logger), creditMD, logger)
		defer close(org.busy)
		frame := make([]byte, 1<<20) // one array, whatever is queued
		frame[0] = tlsRecordHandshake
		upload := func(id string, mib int) {
			for range mib {
				st.feed(&pb.TCPData{SessionId: id, Data: frame})
			}
			synctest.Wait()
		}
		const window, ofSource, all = tcpDataWindow >> 20, maxUnadmittedBytesOfSource >> 20, maxUnadmittedBytes >> 20
		cut := func(id string) bool {
			st.amu.Lock()
			defer st.amu.Unlock()
			if st.cleanly[id] {
				t.Errorf("session %s, over the budget, ended cleanly", id)
			}
			return st.aborts[id] == relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED
		}
		fill := func(name, source string, mib int) (ids []string) {
			for i := 0; mib > 0; i++ {
				id := name + strconv.Itoa(i)
				st.open(id, source)
				upload(id, min(mib, window))
				mib -= window
				ids = append(ids, id)
			}
			return ids
		}
		// The first frame of each is read at once: its session peeks at it.
		as := fill("a", "192.0.2.1", ofSource)
		for _, id := range as {
			if cut(id) {
				t.Fatalf("%s is cut within its address's budget", id)
			}
		}
		st.open("a-over", "192.0.2.1")
		upload("a-over", window)
		if !cut("a-over") {
			t.Errorf("one address holds %d MiB unread and more, want its next session reset with ERROR_REASON_LIMIT_EXCEEDED", ofSource)
		}
		fill("b", "192.0.2.2", all-ofSource)
		st.open("c", "192.0.2.3")
		upload("c", window)
		if !cut("c") {
			t.Errorf("all hold %d MiB unread and more, want the next session reset with ERROR_REASON_LIMIT_EXCEEDED", all)
		}
		for _, id := range as {
			if cut(id) {
				t.Errorf("%s is cut for another's bytes", id)
			}
		}
	})
}

// An admitted session's bytes, and one's its server read, are not charged.
func TestUnadmittedChargeIsGivenBack(t *testing.T) {
	t.Parallel()
	a := newSessionAdmission(slog.New(slog.DiscardHandler))
	u, err := a.enter(&pb.TCPData{ClientAddr: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 * maxUnadmittedBytes >> 20 { // read as it comes
		if !u.take(1 << 20) {
			t.Fatalf("refused after %d MiB, all read", i)
		}
		u.read(1 << 20)
	}
	if !u.take(maxUnadmittedBytes) || a.bytes.total != maxUnadmittedBytes {
		t.Fatalf("%d bytes charged, want %d", a.bytes.total, maxUnadmittedBytes)
	}
	u.release()
	u.release()
	if a.bytes.total != 0 || a.slots.running != 0 {
		t.Fatalf("released: %d bytes, %d places held", a.bytes.total, a.slots.running)
	}
	if !u.take(2*maxUnadmittedBytes) || a.bytes.total != 0 {
		t.Errorf("an admitted session's bytes are charged: %d", a.bytes.total)
	}
	u.read(1) // what came before it was admitted
	if a.bytes.total != 0 {
		t.Errorf("a read after the release leaves %d bytes", a.bytes.total)
	}
}

// A tunnel's stream and its agent link hold their unadmitted sessions
// against one bound: a relay gets no second one by using both.
func TestTunnelSharesTheUnadmittedBound(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		o := newTestOrg(t)
		table, err := NewServiceTable([]Service{{Name: "db", Kind: agentservices.TCP, Queue: NewSessionQueue(4), E2EE: agentservices.E2EEOn,
			Org: o.agentOrg(o.machine(t, "web", nil, time.Hour, false))}})
		if err != nil {
			t.Fatal(err)
		}
		r := newFakeLinkRelay(t)
		logger, winner := linkWinner()
		st := newChanStream(t, 8, 8)
		relay := &primaryClient{st: st, md: metadata.Pairs(tcpBindHeader, testLinkToken, dataplane.AgentLinkHeader, "tcp")}
		go func() {
			_ = runTCPTunnel(t.Context(), relay, r.dialer(TransportTCP), t.Context(), sessionTargets{services: table, agent: "web"}, nil, logger, nil)
		}()
		defer st.closeIn()
		st.in <- &pb.TCPData{SessionId: dataplane.AgentLinkSID, Data: []byte(dataplane.AgentLinkDial)}
		r.won(t, winner)
		open := &pb.TCPData{TargetAddr: "db", E2Ee: true, Answer: true, ClientAddr: "192.0.2.1"}
		onLink := func() string {
			s := r.open(t, r.tcp, open)
			defer s.Close() //nolint:errcheck
			a, err := dataplane.ReadAnswer(s)
			return fmt.Sprint(a, err)
		}
		if got := onLink(); strings.Contains(got, "too many sessions") {
			t.Fatalf("the first session, on the link: %s", got)
		}
		synctest.Wait()
		for i := range maxUnadmitted * 3 / 4 {
			st.in <- &pb.TCPData{SessionId: "s" + strconv.Itoa(i), TargetAddr: "db", Open: true, E2Ee: true, Answer: true, ClientAddr: "192.0.2.1"}
			<-st.out // its answer
		}
		if got := onLink(); !strings.Contains(got, "too many sessions at once from one address") {
			t.Errorf("a session on the link past the bound its tunnel's stream met: %s", got)
		}
	})
}

// What an unadmitted session's server reads is given back as it reads.
func TestUnadmittedReadIsGivenBack(t *testing.T) {
	t.Parallel()
	a := newSessionAdmission(slog.New(slog.DiscardHandler))
	u, err := a.enter(&pb.TCPData{})
	if err != nil {
		t.Fatal(err)
	}
	q := bytequeue.New(1 << 20)
	c := newSessionConn(nil, "s", q)
	c.held = u
	if !u.take(5) || !q.Push([]byte("hello")) {
		t.Fatal("refused")
	}
	if n, err := c.Read(make([]byte, 5)); n != 5 || err != nil || a.bytes.total != 0 {
		t.Errorf("read %d, %v: %d bytes still charged", n, err, a.bytes.total)
	}
}

// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// learnRig is an agent's half of direct paths whose relay says its public
// address is public, and counts the questions.
type learnRig struct {
	d     *directServer
	relay *qadTarget
	asked *atomic.Int32
	late  atomic.Int64 // how long the relay takes to answer
}

const learnedPublic = "203.0.113.7:4242"

func newLearnRig(t *testing.T) *learnRig {
	t.Helper()
	host := newMemHost()
	ln := qadListenOn(t, newTestOrg(t).machine(t, "relay", nil, time.Hour, false), host.listen(t))
	l := &learnRig{asked: new(atomic.Int32)}
	go func() {
		for {
			q, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			l.asked.Add(1)
			go func() {
				pause(time.Duration(l.late.Load()))
				if s, err := q.OpenUniStream(); err == nil {
					_, _ = io.WriteString(s, learnedPublic)
					_ = s.Close()
				}
				<-q.Context().Done()
			}()
		}
	}()
	d, err := newDirectServer(nil, nil, map[string]DirectMode{"share": DirectOn}, host.listen(t), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestDirect(d) })
	d.ep.loopback = true
	l.d, l.relay = d, &qadTarget{addr: ln.Addr().String(), tls: &tls.Config{InsecureSkipVerify: true}} // #nosec G402 -- a test's relay
	return l
}

// offers reports whether the offer to a client's request, over a session
// relay carried, has the public address.
func (l *learnRig) offers(t *testing.T, relay *qadTarget) bool {
	t.Helper()
	c, s := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = l.d.control(s, relay, "", false, func(string) DirectMode { return DirectOn })
		_ = s.Close()
	}()
	var o directOffer
	if err := json.NewEncoder(c).Encode(directRequest{}); err != nil {
		t.Fatal(err)
	}
	if err := readJSONLine(bufio.NewReader(c), &o); err != nil || o.Error != "" {
		t.Fatalf("offer %+v: %v", o, err)
	}
	_ = c.Close()
	<-done
	return slices.Contains(o.Candidates, learnedPublic)
}

// TestLearnedAddressIsInTheOffer: the public address an agent asked for ahead
// goes with its offer, not behind it, as long as it is this network's, recent
// and the word of the relay that carries the session; asked twice in a row
// it asks once.
func TestLearnedAddressIsInTheOffer(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		before func(t *testing.T, l *learnRig)
		want   bool
		asked  int32
	}{
		"not asked":   {func(*testing.T, *learnRig) {}, false, 0},
		"asked ahead": {func(_ *testing.T, l *learnRig) { l.d.learn() }, true, 1},
		"asked at the pairing and at the acceptance": {func(_ *testing.T, l *learnRig) {
			l.d.learn()
			synctest.Wait()
			pause(learnedFresh - time.Second)
			l.d.learn()
		}, true, 1},
		"the person took a minute": {func(_ *testing.T, l *learnRig) {
			l.d.learn()
			pause(time.Minute)
			l.d.learn()
		}, true, 2},
		"a minute old": {func(_ *testing.T, l *learnRig) {
			l.d.learn()
			pause(time.Minute)
		}, false, 1},
		"the network changed": {func(_ *testing.T, l *learnRig) {
			l.d.learn()
			synctest.Wait()
			l.d.netChanged()
		}, false, 1},
		"the network changed, asked again": {func(_ *testing.T, l *learnRig) {
			l.d.learn()
			synctest.Wait()
			l.d.netChanged()
			l.d.learn()
		}, true, 2},
		"the network changed before the answer": {func(_ *testing.T, l *learnRig) {
			l.late.Store(int64(time.Second))
			l.d.learn()
			synctest.Wait()
			l.d.netChanged()
			pause(2 * time.Second)
		}, false, 1},
		"another relay's word": {func(_ *testing.T, l *learnRig) {
			l.d.learn()
			synctest.Wait()
			l.relay = &qadTarget{addr: "127.0.0.1:1", tls: l.relay.tls}
		}, false, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				l := newLearnRig(t)
				l.d.learn() // no relay yet: nothing to ask
				l.d.learned.on(l.relay)
				c.before(t, l)
				synctest.Wait()
				if n := l.asked.Load(); n != c.asked {
					t.Errorf("the relay was asked %d times before the request, want %d", n, c.asked)
				}
				if got := l.offers(t, l.relay); got != c.want {
					t.Errorf("the offer has the public address: %v, want %v", got, c.want)
				}
			})
		})
	}
}

// TestLaterFieldInADirectExchange: a field that a later release adds to a line
// of the exchange is passed over, at the agent (the request, the client's
// candidates) and at the client (the offer, a word of a watch).
func TestLaterFieldInADirectExchange(t *testing.T) {
	t.Parallel()
	l := newLearnRig(t)
	c, s := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- l.d.control(s, nil, "", false, func(service string) DirectMode {
			if service != "share" {
				return DirectOff
			}
			return DirectOn
		})
		_ = s.Close()
	}()
	r := bufio.NewReader(c)
	var o directOffer
	if _, err := io.WriteString(c, `{"service":"share","later":{"x":1}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	if err := readJSONLine(r, &o); err != nil || o.Error != "" || len(o.Candidates) == 0 {
		t.Fatalf("the offer to a later client: %+v, %v", o, err)
	}
	go func() { _, _ = io.Copy(io.Discard, r) }()
	if _, err := io.WriteString(c, `{"candidates":["192.0.2.1:5"],"later":[1]}`+"\n"); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if err := <-done; err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("a later client's candidates: %v", err)
	}
	var later directOffer
	if err := readJSONLine(bufio.NewReader(strings.NewReader(`{"candidates":["192.0.2.1:5"],"later":{"x":1}}`+"\n")), &later); err != nil || len(later.Candidates) != 1 {
		t.Errorf("a later agent's offer: %+v, %v", later, err)
	}
	client, agent := net.Pipe()
	go func() {
		_, _ = bufio.NewReader(agent).ReadBytes('\n')
		_, _ = io.WriteString(agent, `{"watching":true,"later":1}`+"\n"+`{"changed":true,"later":1}`+"\n")
		_ = agent.Close()
	}()
	n := 0
	if known, opened := watchOn(client, "share", func() { n++ }); !known || !opened || n != 1 {
		t.Errorf("a later agent's word: known %v, opened %v, told %d times", known, opened, n)
	}
}

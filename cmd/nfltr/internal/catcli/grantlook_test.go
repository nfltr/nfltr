// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

func (b *grantLab) look(to push.Grant) (push.About, error) {
	b.t.Helper()
	c, err := b.relay.dial(to.Address.String())
	if err != nil {
		return push.About{}, err
	}
	defer synctest.Wait() // the inbox is through with it
	defer c.Close()       //nolint:errcheck
	return to.Look(c)
}

// Whoever holds a link is told its own limits and end, and nothing of what is
// there: the same words before and after another sender filled the inbox.
func TestLookTellsLimitsAndNothingElse(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		g, to := b.link(func(g *inboxd.Grant) { g.Transfer, g.Space = 1<<20, 1<<20 })
		b.up()
		want := push.About{From: xfer.Readable(machineName()), Transfer: 1 << 20, Expires: g.Expires}
		a, err := b.look(to)
		if err != nil || !reflect.DeepEqual(a, want) {
			t.Fatalf("%+v, %v; want %+v", a, err, want)
		}
		other := to
		other.Secret = []byte("another sender's")
		b.sent(outsider{to: other}, fileOf(t, "secret-name.pdf", 1<<20))
		if a, err = b.look(to); err != nil || !reflect.DeepEqual(a, want) {
			t.Errorf("with the inbox full: %+v, %v; want %+v", a, err, want)
		}
		j, _ := json.Marshal(a)
		for _, no := range []string{"Support", "secret-name", b.inbox, g.ID} {
			if strings.Contains(string(j), no) {
				t.Errorf("a look is told %q: %s", no, j)
			}
		}
	})
}

// A look takes no place and leaves nothing: no folder, no entry in the list,
// no transfer in the grant's state.
func TestLookTakesNoPlace(t *testing.T) {
	t.Parallel()
	// On the real clock: a look that waits for a transfer may stop the bubble's.
	stuck := time.AfterFunc(time.Minute, func() { panic("a look still waits") })
	defer stuck.Stop()
	grantTest(t, func(t *testing.T, b *grantLab) {
		g, to := b.link(func(g *inboxd.Grant) { g.Senders = 1 })
		b.up()
		for range 3 * inboxd.GrantSessions {
			if _, err := b.look(to); err != nil {
				t.Fatal(err)
			}
		}
		if st, err := b.s.State(g.ID); err != nil || len(st.Transfers) != 0 || len(b.inInbox()) != 0 {
			t.Errorf("after the looks: %+v, %v, the inbox has %q", st, err, b.inInbox())
		}
		if es, _ := readInboxLog(b.log); len(es) != 0 {
			t.Errorf("the list: %+v", es)
		}
		b.sent(outsider{to: to}, fileOf(t, "a", 10))
	})
}

// A link that is over says so at the look, as it is on disk at that moment.
func TestLookAtALinkThatIsOver(t *testing.T) {
	t.Parallel()
	for word, end := range map[string]func(b *grantLab, g inboxd.Grant){
		inboxd.RefusedRevoked: func(b *grantLab, g inboxd.Grant) { _, _, _ = b.s.Revoke(g.ID, time.Now()) },
		inboxd.RefusedExpired: func(b *grantLab, _ inboxd.Grant) { b.later(inboxd.GrantLinkLife) },
	} {
		grantTest(t, func(t *testing.T, b *grantLab) {
			g, to := b.link(nil)
			b.up()
			if _, err := b.look(to); err != nil {
				t.Fatal(err)
			}
			end(b, g)
			a, err := b.look(to)
			if no, ok := errors.AsType[*xfer.Refusal](err); !ok || no.Word != word || no.Message == "" || !reflect.DeepEqual(a, push.About{}) {
				t.Errorf("%s: %+v, %v", word, a, err)
			}
		})
	}
}

// A link that ends while a look waits for its answer is over in the answer.
func TestLookAtALinkThatEndsMeanwhile(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		g, to := b.link(nil)
		b.up()
		c, err := b.relay.dial(to.Address.String())
		if err != nil {
			t.Fatal(err)
		}
		defer synctest.Wait()
		defer c.Close() //nolint:errcheck
		a, err := to.Look(&beforeWrite{ReadWriter: c, do: func() { _, _, _ = b.s.Revoke(g.ID, time.Now()) }})
		if no, ok := errors.AsType[*xfer.Refusal](err); !ok || no.Word != inboxd.RefusedRevoked {
			t.Errorf("%+v, %v", a, err)
		}
	})
}

// beforeWrite does do before its first write: the inbox let the session in.
type beforeWrite struct {
	io.ReadWriter
	do func()
}

func (w *beforeWrite) Write(b []byte) (int, error) {
	if do := w.do; do != nil {
		w.do = nil
		do()
	}
	return w.ReadWriter.Write(b)
}

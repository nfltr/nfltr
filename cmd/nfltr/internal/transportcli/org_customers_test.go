// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// answersBox is a relay holding one mailbox's messages.
type answersBox struct {
	name string
	msgs [][]byte
}

func (b answersBox) Append(context.Context, string, []byte, mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	return mailboxclient.Appended{}, errors.New("read only")
}
func (b answersBox) Ack(context.Context, string, uint64) error { return errors.New("read only") }
func (b answersBox) Pull(_ context.Context, box string, after uint64, _ int, _ time.Duration) ([]mailboxmsg.Envelope, string, error) {
	var out []mailboxmsg.Envelope
	for i, m := range b.msgs {
		if box == b.name && uint64(i+1) > after {
			out = append(out, mailboxmsg.Envelope{Seq: uint64(i + 1), Payload: m})
		}
	}
	return out, "", nil
}

// A customer's denial of this organisation's request is told on the
// vendor's machine, naming the customer and the request; a grant's answer
// and another customer's mailbox tell nothing.
func TestCustomersDenialIsTold(t *testing.T) {
	denial, _ := json.Marshal(orgpki.Answer{ID: "r-denied", Grant: &orgpki.GrantAnswer{Request: "r-denied", Denied: true}})
	grant, _ := json.Marshal(orgpki.Answer{ID: "r-granted", Grant: &orgpki.GrantAnswer{Request: "r-granted", Serial: "63"}})
	mb := answersBox{name: orgpki.VendorAnswersMailbox("o-customer", "o-vendor"), msgs: [][]byte{grant, denial}}
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	warnDenied(context.Background(), log, mb, "o-other", "o-vendor")
	if out.Len() != 0 {
		t.Fatalf("another customer's answers told: %s", out.String())
	}
	warnDenied(context.Background(), log, mb, "o-customer", "o-vendor")
	if got := out.String(); !strings.Contains(got, "denied") || !strings.Contains(got, "request=r-denied") || !strings.Contains(got, "org=o-customer") || strings.Contains(got, "r-granted") {
		t.Fatalf("the denial as told: %q; want the customer and request r-denied only", got)
	}
}

// A customers file a crash tore (empty, cut short) or cannot be read is an
// error naming the fix, never "no customers"; AddCustomer refuses it and
// leaves it as it is.
func TestCustomersTornIsLoud(t *testing.T) {
	for name, data := range map[string]string{"empty": "", "cut short": "o-one\no-tw"} {
		dir := t.TempDir()
		path := filepath.Join(dir, CustomersFile)
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if ids, err := Customers(dir); err == nil || !strings.Contains(err.Error(), "run nfltr access request --org ORG WHERE/SERVICE again") {
			t.Errorf("%s: Customers = %q, %v; want a loud error naming the fix", name, ids, err)
		}
		if err := AddCustomer(dir, "o-three"); err == nil {
			t.Errorf("%s: AddCustomer over a torn file succeeded", name)
		}
		if got, _ := os.ReadFile(path); string(got) != data {
			t.Errorf("%s: the torn file was rewritten to %q", name, got)
		}
	}
	if ids, err := Customers(t.TempDir()); err != nil || ids != nil {
		t.Errorf("no file: %q, %v; want none", ids, err)
	}
}

// Two requests at once keep both customers (the lock), and each answer
// box is recorded durably or the call fails.
func TestAddCustomerConcurrentKeepsBoth(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if err := AddCustomer(dir, fmt.Sprintf("o-%d", i)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ids, err := Customers(dir); err != nil || len(ids) != 20 {
		t.Fatalf("Customers = %d %v, want 20", len(ids), err)
	}
	if err := AddCrossRequest(filepath.Join(dir, "gone"), CrossAsk{Org: "o-1", ID: "r-1"}); err == nil {
		t.Fatal("AddCrossRequest into a missing directory succeeded")
	}
}

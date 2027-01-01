// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// anotherProcess appends op by k on the head of o's member log as another
// process does (nfltr org token): under the directory's lock, with an
// issuer of its own.
func anotherProcess(t *testing.T, o *org, k crypto.Signer, op string, body any) {
	t.Helper()
	o.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		ch := iss.MemberLog()
		first, err := orglog.Parse(ch[0])
		check(t, err)
		last, err := orglog.Parse(ch[len(ch)-1])
		check(t, err)
		line, err := orgpki.SignLogEntry(k, first.ID(), last.ID(), last.N, op, body, time.Now())
		check(t, err)
		_, err = iss.AppendLog(line, time.Now())
		check(t, err)
	})
}

// entryService is an issuer service, not running, that has replayed its
// directory once; its log has a genesis and a person. redeem is an
// enrolment request by one-shot key ck on the head now.
func entryService(t *testing.T) (f *org, s *service, redeem func(id string, ck ed25519.PrivateKey) mailboxmsg.Envelope) {
	t.Helper()
	f = newOrg(t, time.Now())
	r1, _, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	r2, _, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	g, err := orgpki.MemberLogGenesis(f.rootKey, f.id, "test", [2]crypto.PublicKey{r1, r2}, time.Now())
	check(t, err)
	f.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		_, err := iss.AppendLog(g, time.Now())
		check(t, err)
	})
	anotherProcess(t, f, f.rootKey, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@example.com"})
	s = &service{Service: Service{Dir: f.dir, Logger: quiet()}, org: f.id}
	check(t, s.with(func(*orgpki.Issuer, *orgissuer.Store) error { return nil }))
	return f, s, func(id string, ck ed25519.PrivateKey) mailboxmsg.Envelope {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		check(t, err)
		pub, err := orglog.EncodeKey(k.Public())
		check(t, err)
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x-1"}}, k)
		check(t, err)
		var line []byte
		f.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
			ch := iss.MemberLog()
			first, err := orglog.Parse(ch[0])
			check(t, err)
			last, err := orglog.Parse(ch[len(ch)-1])
			check(t, err)
			line, err = orgpki.SignLogEntry(ck, first.ID(), last.ID(), last.N, orglog.OpRedeem, orglog.Redeem{Key: pub, Machine: "x-1"}, time.Now())
			check(t, err)
		})
		b, err := json.Marshal(orgpki.Request{ID: id, Enrol: &orgpki.EnrolRequest{CSR: csr, Entry: line}})
		check(t, err)
		return mailboxmsg.Envelope{Seq: 1, Payload: b}
	}
}

// decided is s's refusal of req as a stranger's ("": none).
func decided(t *testing.T, s *service, req orgpki.Request) string {
	t.Helper()
	refuse, err := s.strangersEntry(req)
	check(t, err)
	return refuse
}

func request(t *testing.T, e mailboxmsg.Envelope) (r orgpki.Request) {
	t.Helper()
	check(t, json.Unmarshal(e.Payload, &r))
	return r
}

// An enrolment and an append no key of the log signed are refused while
// another process holds the issuer directory's lock: the service waits for
// it for neither.
func TestAStrangersEntryNeverWaitsForTheDirectory(t *testing.T) {
	t.Parallel()
	_, s, redeem := entryService(t)
	_, nobody, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	enrol := request(t, redeem("r-1", nobody))
	st, err := orgissuer.Lock(s.Dir)
	check(t, err)
	defer st.Unlock()
	refused := make(chan string, 2)
	go func() {
		for _, r := range []orgpki.Request{enrol, {ID: "r-2", Log: &orgpki.LogAppend{Line: enrol.Enrol.Entry}}} {
			why, err := s.strangersEntry(r)
			if err != nil {
				why = err.Error()
			}
			refused <- why
		}
	}()
	for range 2 {
		select {
		case why := <-refused:
			if !strings.Contains(why, "no key of the member log") {
				t.Fatalf("refused as %q", why)
			}
		case <-stalltest.After(20 * time.Second): //realclock: a flock wait is a system call; only a regression reaches this
			t.Fatal("the check of a stranger's entry waits for the directory's lock")
		}
	}
}

// The whole answer: a stranger's enrolment is refused under its id, and
// one by a code another process appended after the service last read the
// log is certified.
func TestACodeAnotherProcessAppendedIsNoStrangers(t *testing.T) {
	t.Parallel()
	f, s, redeem := entryService(t)
	_, code, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	answer := func(e mailboxmsg.Envelope) orgpki.Answer {
		t.Helper()
		r := request(t, e)
		data, err := s.decide(t.Context(), r, decided(t, s, r), time.Now())
		check(t, err)
		var a orgpki.Answer
		check(t, json.Unmarshal(data, &a))
		return a
	}
	if a := answer(redeem("r-1", code)); a.ID != "r-1" || !strings.Contains(a.Refused, "no key of the member log") {
		t.Fatalf("a code not in the log: %+v", a)
	}
	k, err := orglog.EncodeKey(code.Public())
	check(t, err)
	anotherProcess(t, f, f.rootKey, orglog.OpCode, orglog.Code{Key: k, Person: "ana@example.com", Names: []string{"*"}, May: orglog.Powers(), Groups: []string{"web"}, Expires: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	if a := answer(redeem("r-2", code)); a.Refused != "" || a.Cert == nil {
		t.Fatalf("the code another process appended: %+v", a)
	}
}

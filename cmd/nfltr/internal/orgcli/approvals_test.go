// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// The approvals page's server and nfltr access approvers --enrol, on a
// local relay with a real issuer (spec/phoneapprove Enrol, EnrolOwnKey, Approve, Revoke): a
// software passkey stands for the phone's, posting what the page's script
// posts. The page itself runs in a browser in approvals_browser_test.go.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// syncBuf is a command's output read while it runs.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

var enrolLink = regexp.MustCompile(`(https://\S+)/#enrol=([A-Za-z0-9_-]{22})`)

// enrolPasskey runs nfltr access approvers --enrol person --origin origin on the
// root's machine h, hands the link it prints to open (the phone), answers
// the fingerprint question with confirm, and returns the command's exit
// code, output and the question it asked.
func (h *harness) enrolPasskey(t *testing.T, person, origin string, confirm bool, open func(link string, secret []byte)) (code int, out, asked string) {
	t.Helper()
	return h.enrolWith(t, []string{"approvers", "--enrol", person, "--origin", origin, "--wait", "20s"}, origin, confirm, open)
}

// enrolWith is enrolPasskey with the command's own args.
func (h *harness) enrolWith(t *testing.T, args []string, origin string, confirm bool, open func(link string, secret []byte)) (code int, out, asked string) {
	t.Helper()
	var o, errb syncBuf
	e := h.env
	e.stdout, e.stderr = &o, &errb
	e.confirm = func(prompt string) (bool, error) { asked = prompt; return confirm, nil }
	done := make(chan int, 1)
	go func() {
		done <- runAccess(args, e)
	}()
	var m []string
	for m == nil {
		select {
		case code := <-done:
			return code, o.String() + errb.String(), asked
		case <-time.After(5 * time.Millisecond):
			m = enrolLink.FindStringSubmatch(o.String())
		}
	}
	secret, err := base64.RawURLEncoding.DecodeString(m[2])
	if err != nil || m[1] != origin {
		t.Fatalf("the enrol link %q", m[0])
	}
	open(m[0], secret)
	return <-done, o.String() + errb.String(), asked
}

// post is the page's POST of doc to the approvals server at path: the
// status code and the JSON answer.
func post(t *testing.T, url string, doc any) (int, map[string]any) {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var ans map[string]any
	_ = json.NewDecoder(res.Body).Decode(&ans)
	return res.StatusCode, ans
}

// offer is what the page posts to /api/enrol for passkey p under secret.
func (p softPasskey) offer(t *testing.T, secret []byte, origin string) map[string]any {
	rp := strings.TrimPrefix(origin, "https://")
	return map[string]any{"id": orgpki.KeyOfferID(secret), "key": p.spki(t), "rp_id": rp, "origin": origin, "mac": orgpki.KeyOfferMAC(secret, p.spki(t), rp, origin)}
}

func TestApprovalsPageEnrolApproveDenyRevoke(t *testing.T) {
	h, relay := grantSetup(t)
	db := h.joinPerson(t, relay, "db-1", "")
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	if code, _, errs := h.access("approvers", "db-1/web", "alice@example.com"); code != 0 {
		t.Fatalf("approvers: %s", errs)
	}
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 1 })
	// The page is served by a member machine of the organisation (db-1's nfltr up).
	srv := httptest.NewServer(approvalsHandler(db.env, time.Minute)) // a hang bound
	defer srv.Close()

	// The page and its script, same origin only.
	res, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	var page bytes.Buffer
	_, _ = page.ReadFrom(res.Body)
	res.Body.Close()
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(page.String(), `<script src="approve.js">`) || !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("the page: CSP %q", csp)
	}
	if res, err = http.Get(srv.URL + "/approve.js"); err != nil || res.StatusCode != 200 || res.ContentLength == 0 {
		t.Fatalf("the script: %v %v", res, err)
	}
	res.Body.Close()

	// Enrol (spec/phoneapprove EnrolOwnKey). Refused, nothing signed: a
	// key the relay swapped in transit (its MAC is the phone's, over the
	// phone's key: enrol-unauthenticated), a passkey made on another
	// origin, a fingerprint the owner does not confirm, no offer at all.
	phone, attacker := newSoftPasskey(t), newSoftPasskey(t)
	for what, c := range map[string]struct {
		confirm bool
		open    func(link string, secret []byte)
		want    string
	}{
		"the relay swapped the key": {true, func(_ string, secret []byte) {
			o := phone.offer(t, secret, testOrigin)
			o["key"] = attacker.spki(t)
			post(t, srv.URL+"/api/enrol", o)
		}, "MAC"},
		"made on another origin": {true, func(_ string, secret []byte) {
			post(t, srv.URL+"/api/enrol", newSoftPasskey(t).offer(t, secret, "https://nfltr.xyz"))
		}, "not on " + testOrigin},
		"the owner sees another fingerprint": {false, func(_ string, secret []byte) {
			post(t, srv.URL+"/api/enrol", newSoftPasskey(t).offer(t, secret, testOrigin))
		}, "not confirmed"},
	} {
		code, out, _ := h.enrolPasskey(t, "alice@example.com", testOrigin, c.confirm, c.open)
		if code == 0 || !strings.Contains(out, c.want) || !strings.Contains(out, "nothing was signed") {
			t.Errorf("%s: exit %d %q", what, code, out)
		}
	}
	for _, args := range [][]string{
		{"approvers", "--enrol", "alice@example.com", "--origin", "http://approve.example.com"},
		{"approvers", "--enrol", "alice@example.com"},
		{"approvers", "--enrol", "alice@example.com", "--origin", testOrigin, "a-key"},
		{"approvers", "--enrol", "alice@example.com", "--remove-key", phone.id(t), "--origin", testOrigin},
	} {
		if code, _, _ := h.access(args...); code != 2 {
			t.Errorf("%q: exit %d, want a usage refusal", args, code)
		}
	}
	if code, _, _ := h.access("approvers", "--key", "alice@example.com", "--origin", testOrigin, phone.spki(t)); code == 0 {
		t.Error("approvers --key, the former form that took a key on the root's word, still enrols")
	}
	var token string
	code, out, asked := h.enrolPasskey(t, "alice@example.com", testOrigin, true, func(_ string, secret []byte) {
		code, ans := post(t, srv.URL+"/api/enrol", phone.offer(t, secret, testOrigin))
		if code != 200 {
			t.Errorf("the offer: %d %v", code, ans)
		}
		token, _ = ans["read_token"].(string)
	})
	id := phone.id(t)
	fp := id[0:4] + " " + id[4:8] + " " + id[8:12] + " " + id[12:16]
	if code != 0 || !strings.Contains(out, "Done") || !strings.Contains(asked, fp) {
		t.Fatalf("enrol: exit %d %q, asked %q (fingerprint %s)", code, out, asked, fp)
	}
	if !strings.Contains(out, "No --scope: the key answers for machine:db-1/web only, the one service alice@example.com approves.") || !strings.Contains(out, "from now, for machine:db-1/web only") {
		t.Errorf("enrol with no --scope, the narrowest: %q", out)
	}

	// The list: bob's request, as the issuer's status carries it, read
	// with the passkey's read token once db-1 holds its enrolment.
	dm, err := orgmachine.Open(filepath.Join(db.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dm.TakeSequenced(h.memberLines(t), h.memberCheckpoint(t)); err != nil {
		t.Fatal(err)
	}
	status := func() (st struct {
		OrgID    string                      `json:"org_id"`
		Requests []orgpki.StatusGrantRequest `json:"requests"`
		Grants   []orgpki.StatusGrant        `json:"grants"`
	}) {
		t.Helper()
		res := getStatus(t, srv.URL, token)
		defer res.Body.Close()
		if err := json.NewDecoder(res.Body).Decode(&st); err != nil || res.StatusCode != 200 {
			t.Fatalf("the status: %d %v", res.StatusCode, err)
		}
		return st
	}
	ask := func() orgpki.StatusGrantRequest {
		t.Helper()
		_, out, _ := bob.access("request", "db-1/web", "--for", "1h")
		id := requestID.FindStringSubmatch(out)[1]
		var r orgpki.StatusGrantRequest
		waitFor(t, "the page's status lists the request", func() bool {
			for _, x := range status().Requests {
				if x.ID == id {
					r = x
					return true
				}
			}
			return false
		})
		return r
	}
	org := status().OrgID

	// Approve: the issuer signs the grant, db-1 admits bob by it.
	r := ask()
	approval := orgpki.GrantAct{Act: orgpki.GrantApprove, ID: r.ID, Digest: r.Digest, Who: r.Who, Where: r.Where, Service: r.Service, Until: time.Now().Add(time.Hour)}
	if code, ans := post(t, srv.URL+"/api/act", stranger(t).sign(t, org, approval, h.clock())); code != http.StatusConflict {
		t.Errorf("a stranger passkey's approval: %d %v", code, ans)
	}
	machine := phone.sign(t, org, approval, h.clock())
	machine.Sig = []byte{1}
	if code, _ := post(t, srv.URL+"/api/act", machine); code != http.StatusBadRequest {
		t.Errorf("an act with a machine signature beside the passkey's: %d", code)
	}
	if code, ans := post(t, srv.URL+"/api/act", phone.sign(t, org, approval, h.clock())); code != 200 || ans["answer"] == nil {
		t.Fatalf("the passkey's approval: %d %v", code, ans)
	}
	waitFor(t, "bob's machine holds the grant", func() bool { _, out, _ := bob.access("grants"); return strings.Contains(out, "grant ") })
	if _, err := dm.TakeSequenced(h.memberLines(t), h.memberCheckpoint(t)); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(5 * time.Second) // past the carrier's NotBefore, the issuer's clock (grantSetup)
	certs := memberCerts(t, bob, "web")
	if _, err := dm.CheckClient(certs, []string{"web"}, at); err != nil {
		t.Fatalf("db-1 refuses the grant a passkey approved: %v", err)
	}
	if g, _ := orgid.GrantOf(certs[2]); g.By != "alice@example.com" {
		t.Errorf("the grant is approved by %q", g.By)
	}

	// Revoke: the grant leaves the status. Deny: answered once.
	if code, ans := post(t, srv.URL+"/api/act", phone.sign(t, org, orgpki.GrantAct{Act: orgpki.GrantRevoke, ID: r.ID}, h.clock())); code != 200 {
		t.Fatalf("the passkey's revoke: %d %v", code, ans)
	}
	waitFor(t, "the revoked grant leaves the status", func() bool { return len(status().Grants) == 0 })
	r = ask()
	deny := phone.sign(t, org, orgpki.GrantAct{Act: orgpki.GrantDeny, ID: r.ID, Digest: r.Digest}, h.clock())
	if code, ans := post(t, srv.URL+"/api/act", deny); code != 200 {
		t.Fatalf("the passkey's deny: %d %v", code, ans)
	}
	if code, ans := post(t, srv.URL+"/api/act", deny); code != http.StatusConflict || !strings.Contains(ans["refused"].(string), "answered already") {
		t.Errorf("a replayed deny: %d %v", code, ans)
	}

	// The root removes the passkey: its approval is refused.
	r = ask()
	if code, _, errs := h.access("approvers", "--remove-key", phone.id(t), "--lost"); code != 0 {
		t.Fatalf("remove-key: %s", errs)
	}
	approval = orgpki.GrantAct{Act: orgpki.GrantApprove, ID: r.ID, Digest: r.Digest, Who: r.Who, Where: r.Where, Service: r.Service, Until: time.Now().Add(time.Hour)}
	if code, ans := post(t, srv.URL+"/api/act", phone.sign(t, org, approval, h.clock())); code != http.StatusConflict {
		t.Errorf("a removed passkey's approval: %d %v", code, ans)
	}

	// Only what the page sends is read.
	res, err = http.Post(srv.URL+"/api/act", "text/plain", strings.NewReader("{}"))
	if err != nil || res.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("a form post: %v %v", res, err)
	}
}

// getStatus is the page's GET /api/status with token as its bearer
// token ("": none).
func getStatus(t *testing.T, url, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url+"/api/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// The list is closed by default: GET /api/status answers only to the read token this machine
// gave an enrolling page, while its passkey is an approver key of the
// member log this machine holds; else 401 and nothing of the list.
func TestApprovalsStatusReadGate(t *testing.T) {
	h, relay := grantSetup(t)
	db := h.joinPerson(t, relay, "db-1", "")
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	h.accessOK("approvers", "db-1/web", "alice@example.com")
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 1 })
	bob.access("request", "db-1/web", "--for", "1h")
	srv := httptest.NewServer(approvalsHandler(db.env, time.Minute)) // a hang bound
	defer srv.Close()
	dm, err := orgmachine.Open(filepath.Join(db.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	gossip := func() { // db-1 takes the member log as nfltr up does
		t.Helper()
		if _, err := dm.TakeSequenced(h.memberLines(t), h.memberCheckpoint(t)); err != nil {
			t.Fatal(err)
		}
	}
	enrol := func(p softPasskey, confirm bool) (token string) {
		t.Helper()
		h.enrolPasskey(t, "alice@example.com", testOrigin, confirm, func(_ string, secret []byte) {
			code, ans := post(t, srv.URL+"/api/enrol", p.offer(t, secret, testOrigin))
			token, _ = ans["read_token"].(string)
			if code != 200 || token == "" {
				t.Errorf("the offer: %d %v", code, ans)
			}
		})
		return token
	}
	// A temp file left by a crash or another writer (the readers file was
	// written through one fixed .tmp name, no fsync) blocks no offer: each
	// write has its own temp file, fsynced and renamed, the directory
	// fsynced (atomicfile.Write).
	if err := os.Mkdir(filepath.Join(db.env.dir, "machine", readersFile+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	phone, unconfirmed := newSoftPasskey(t), newSoftPasskey(t)
	valid, pending := enrol(phone, true), enrol(unconfirmed, false)
	gossip()
	read := func(what, token string, want int) {
		t.Helper()
		res := getStatus(t, srv.URL, token)
		defer res.Body.Close()
		var ans map[string]any
		_ = json.NewDecoder(res.Body).Decode(&ans)
		_, listed := ans["requests"]
		if res.StatusCode != want || (want != 200) == listed || (want == 200) != (ans["org_id"] != nil) {
			t.Errorf("%s: %d %v, want %d", what, res.StatusCode, ans, want)
		}
	}
	read("no token", "", http.StatusUnauthorized)
	read("a wrong token", base64.RawURLEncoding.EncodeToString(make([]byte, 16)), http.StatusUnauthorized)
	read("not a token", "x", http.StatusUnauthorized)
	read("the token of a passkey the owner did not confirm", pending, http.StatusUnauthorized)
	read("the token of an approver key", valid, http.StatusOK)

	// Another offer of the approver key (its public key is in the member
	// log) gets no token of its own.
	if code, ans := post(t, srv.URL+"/api/enrol", phone.offer(t, []byte("0123456789abcdef"), testOrigin)); code != http.StatusConflict || ans["read_token"] != nil {
		t.Errorf("a second offer of an enrolled key: %d %v", code, ans)
	}
	// The root removes the key: its token reads nothing once db-1 holds
	// the removal.
	h.accessOK("approvers", "--remove-key", phone.id(t), "--lost")
	gossip()
	read("the token of a removed key", valid, http.StatusUnauthorized)
}

func stranger(t *testing.T) softPasskey { return newSoftPasskey(t) }

// nfltr up approvals: serves the page on a loopback address only.
func TestServeApprovalsLoopbackOnly(t *testing.T) {
	if upcli.ServeApprovals == nil {
		t.Fatal("nfltr up has no approvals page server")
	}
	if _, err := upcli.ServeApprovals(t.Context(), "0.0.0.0:0"); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("a non-loopback address: %v", err)
	}
	ln, err := upcli.ServeApprovals(t.Context(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.String()
	res, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var page bytes.Buffer
	_, _ = page.ReadFrom(res.Body)
	if res.StatusCode != 200 || !strings.Contains(page.String(), `id="app"`) {
		t.Errorf("the page: %d", res.StatusCode)
	}
}

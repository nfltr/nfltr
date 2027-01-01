// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// The approvals page (spec/phoneapprove):
// nfltr up serves it on a loopback address of a member machine of the
// organisation (approvals: 127.0.0.1:<port>), and the organisation puts
// its own TLS and domain in front, so the page's origin is the
// customer's, never nfltr's. The page lists the open requests and the
// grants in force from the issuer's status (checked here under the root
// this machine pins), has an approver's passkey sign a grant act, and
// posts it here; this machine hands it to the issuer's drop box as nfltr
// access approve|deny|revoke does. It signs nothing and checks nothing a
// decision rests on: the issuer and every serving machine verify the
// passkey's signature, its origin and its RP id against the member log
// (relay client/orgid VerifyPasskeyAct). Enrolment: the page offers the
// new passkey to the root's machine, MACed under the enrol link's secret
// (nfltr access approvers --enrol). Reading the list takes the read
// token this machine gave the passkey's page at enrolment, while the
// passkey is an approver key of the member log (readGate).

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/localendpoint"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/uiassets"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

//go:embed approve.html
var approveHTML []byte

// approvalsWait: how long one act waits for the issuer before the page is
// told it is still waiting (under a reverse proxy's usual 60 s).
const approvalsWait = 45 * time.Second

func init() { upcli.ServeApprovals = ServeApprovals } // nfltr up approvals:

// ServeApprovals serves the approvals page on the loopback address addr
// until ctx ends, and returns the address it listens on.
func ServeApprovals(ctx context.Context, addr string) (net.Addr, error) {
	if !localendpoint.Loopback(addr) {
		return nil, fmt.Errorf("approvals %s: want a loopback address (127.0.0.1:<port>)", addr)
	}
	ln, err := localendpoint.Listen(addr)
	if err != nil {
		return nil, fmt.Errorf("approvals %s: %w", addr, err)
	}
	srv := &http.Server{Handler: approvalsHandler(defaultEnv(), approvalsWait), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	context.AfterFunc(ctx, func() { _ = srv.Close() })
	return ln.Addr(), nil
}

// offerID reports whether id is an enrol link's request id
// (orgpki.KeyOfferID): "offer-" and 32 lower-case hex digits.
func offerID(id string) bool {
	hexs, ok := strings.CutPrefix(id, "offer-")
	return ok && len(hexs) == 32 && strings.Trim(hexs, "0123456789abcdef") == ""
}

// approvalsHandler is the page, its script and its three calls.
func approvalsHandler(e env, wait time.Duration) http.Handler {
	mux := http.NewServeMux()
	var readers sync.Mutex // the read tokens file (readersFile)
	static := func(ctype string, body []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ctype)
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body)) // embedded bytes, never a caller's
		}
	}
	mux.HandleFunc("GET /{$}", static("text/html; charset=utf-8", approveHTML))
	mux.HandleFunc("GET /approve.js", static("text/javascript; charset=utf-8", []byte(uiassets.ApproveJS())))
	// The issuer's status as the relay holds it, checked under the root
	// this machine pins: the requests and grants the page lists.
	// Closed by default: only to a read token of a logged approver key.
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		readers.Lock()
		err := readGate(e, r.Header.Get("Authorization"))
		readers.Unlock()
		if err != nil {
			answerJSON(w, http.StatusUnauthorized, map[string]any{"error": err.Error()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), wait)
		defer cancel()
		v, err := readMember(ctx, e)
		if err != nil {
			answerJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		answerJSON(w, http.StatusOK, map[string]any{"org_id": v.pins.OrgID, "now": e.now().UTC(), "requests": shownRequests(v.st.Requests), "grants": shownGrants(v.st.Grants)})
	})
	// A grant act a passkey signed, to the issuer's drop box; the
	// issuer's answer, its refusal, or that it has not answered yet.
	mux.HandleFunc("POST /api/act", func(w http.ResponseWriter, r *http.Request) {
		var g orgpki.GrantRequest
		if !readJSON(w, r, &g) {
			return
		}
		if g.Passkey == nil || len(g.Sig) != 0 || len(g.Cert) != 0 || len(g.Req) != 0 {
			answerJSON(w, http.StatusBadRequest, map[string]any{"error": "not a passkey's grant act"})
			return
		}
		v, err := readSelf(e)
		if err != nil {
			answerJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		ans, err := orgenrol.SendGrant(r.Context(), transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), v.pins.OrgID, g, wait)
		answerIssuer(w, err, map[string]any{"answer": ans})
	})
	// A new passkey offered to the root's machine (the enrol link), and
	// the read token of its page: one per key, the first offer's.
	mux.HandleFunc("POST /api/enrol", func(w http.ResponseWriter, r *http.Request) {
		var o struct {
			ID string `json:"id"`
			orgpki.KeyOffer
		}
		if !readJSON(w, r, &o) {
			return
		}
		if !offerID(o.ID) || !o.KeyOffer.Valid() {
			answerJSON(w, http.StatusBadRequest, map[string]any{"error": "not a passkey offer"})
			return
		}
		v, err := readSelf(e)
		if err != nil {
			answerJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		key, err := offerKeyID(o.Key)
		if err != nil {
			answerJSON(w, http.StatusBadRequest, map[string]any{"error": "not a passkey offer"})
			return
		}
		// The token is kept before the offer leaves: the relay and the
		// issuer see the key on its way and must find it taken.
		readers.Lock()
		token, err := addReader(v, key, e.now())
		readers.Unlock()
		if err != nil {
			answerJSON(w, http.StatusConflict, map[string]any{"refused": err.Error()})
			return
		}
		if err = orgenrol.OfferKey(r.Context(), transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), v.pins.OrgID, o.ID, o.KeyOffer, wait); err != nil {
			answerIssuer(w, err, nil)
			return
		}
		answerJSON(w, http.StatusOK, map[string]any{"read_token": token})
	})
	return mux
}

// readersFile, in the machine's organisation directory: the SHA-256 of
// each read token this machine gave an enrolling page, by the key id of
// the passkey it offered. Never the token itself.
const readersFile = "approval-readers.json"

// reader is a read token's SHA-256 (hex) and when it was given.
type reader struct {
	Hash string    `json:"sha256"`
	At   time.Time `json:"at"`
}

// maxReaders bounds readersFile against offers nobody confirms; when it
// is full, a token given more than a day ago to a key that is no approver
// key goes.
const maxReaders = 256

func loadReaders(dir string) (map[string]reader, error) {
	b, err := os.ReadFile(filepath.Join(dir, readersFile)) // #nosec G304 -- this machine's own organisation directory
	rs := map[string]reader{}
	if errors.Is(err, os.ErrNotExist) {
		return rs, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &rs)
	}
	return rs, err
}

// addReader makes key's read token and keeps its hash: once per key, so
// another offer of the key (the relay saw it; the member log publishes
// it) never reads.
func addReader(v memberView, key string, now time.Time) (string, error) {
	rs, err := loadReaders(v.dir)
	if err != nil {
		return "", err
	}
	if _, ok := rs[key]; ok {
		return "", errors.New("this passkey was offered before: make a new one")
	}
	lines := v.id.Verifier().LogLines()
	for k, r := range rs {
		if len(rs) >= maxReaders && now.Sub(r.At) > 24*time.Hour && !loggedApproverKey(lines, k) {
			delete(rs, k)
		}
	}
	if len(rs) >= maxReaders {
		return "", errors.New("this machine holds the most unconfirmed passkey offers it keeps: try again tomorrow")
	}
	t := make([]byte, 16) // 128 bits
	_, _ = rand.Read(t)
	sum := sha256.Sum256(t)
	rs[key] = reader{Hash: hex.EncodeToString(sum[:]), At: now.UTC()}
	b, err := json.Marshal(rs)
	if err != nil {
		return "", err
	}
	// Durable before the token leaves: a crash must not bring back a file
	// without this key, which would let the key be offered again for a
	// second token.
	if err := atomicfile.Write(filepath.Join(v.dir, readersFile), b, 0o600); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(t), nil
}

// readGate is nil when auth ("Bearer <token>") carries a read token this
// machine gave, of a key the member log it holds admits as an approver
// key: not one offered but never confirmed, nor one the root removed.
func readGate(e env, auth string) error {
	tok, ok := strings.CutPrefix(auth, "Bearer ")
	t, err := base64.RawURLEncoding.DecodeString(tok)
	if !ok || err != nil || len(t) != 16 {
		return errors.New("this page lists nothing without the read token of an enrolled passkey")
	}
	v, err := readSelf(e)
	if err != nil {
		return err
	}
	rs, err := loadReaders(v.dir)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(t)
	key := ""
	for k, r := range rs {
		if subtle.ConstantTimeCompare([]byte(r.Hash), []byte(hex.EncodeToString(sum[:]))) == 1 {
			key = k
		}
	}
	if key == "" || !loggedApproverKey(v.id.Verifier().LogLines(), key) {
		return errors.New("this page lists nothing to this passkey: it is not an approver key of the member log this machine holds")
	}
	return nil
}

// loggedApproverKey reports whether the member log of lines admits key as an
// approver key (orglog State.ApproverKeyOf). lines are the log this
// machine's verifier pinned to its root.
func loggedApproverKey(lines [][]byte, key string) bool {
	for _, line := range lines {
		if e, err := orglog.Parse(line); err == nil && e.Op == orglog.OpGenesis {
			l := orglog.New(e.ID())
			_ = l.Merge(lines...)
			_, ok := l.State().ApproverKeyOf(key)
			return ok
		}
	}
	return false
}

// offerKeyID is the member log's id of an offer's key (base64 SPKI).
func offerKeyID(key string) (string, error) {
	der, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return "", err
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", err
	}
	return orglog.KeyID(pub)
}

// answerIssuer answers with what the issuer said: ok, its refusal (409),
// or that it has not answered (504: the page says it is waiting, never
// that the act took effect).
func answerIssuer(w http.ResponseWriter, err error, ok map[string]any) {
	switch {
	case err == nil:
		answerJSON(w, http.StatusOK, ok)
	case errors.Is(err, orgenrol.ErrIssuerRefused):
		answerJSON(w, http.StatusConflict, map[string]any{"refused": err.Error()})
	default:
		answerJSON(w, http.StatusGatewayTimeout, map[string]any{"waiting": true, "error": err.Error()})
	}
}

// readJSON reads a small JSON body into v, or answers why not.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "application/json" {
		answerJSON(w, http.StatusUnsupportedMediaType, map[string]any{"error": "want application/json"})
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(v); err != nil {
		answerJSON(w, http.StatusBadRequest, map[string]any{"error": "not JSON this page sends"})
		return false
	}
	return true
}

func answerJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// shownRequests are rs as the page shows them: the requester's words, plain
// (atPlace, reasonOf). An act the page signs names a place as it is written, so
// one written otherwise is refused, not approved.
func shownRequests(rs []orgpki.StatusGrantRequest) []orgpki.StatusGrantRequest {
	rs = slices.Clone(rs)
	for i := range rs {
		r := &rs[i]
		r.Who, r.Where, r.Service, r.Reason = termtext.Safe(r.Who), termtext.Safe(r.Where), termtext.Safe(r.Service), termtext.Safe(r.Reason)
	}
	return rs
}

// shownGrants is shownRequests for the grants made of them.
func shownGrants(gs []orgpki.StatusGrant) []orgpki.StatusGrant {
	gs = slices.Clone(gs)
	for i := range gs {
		g := &gs[i]
		g.Who, g.Where, g.Service = termtext.Safe(g.Who), termtext.Safe(g.Where), termtext.Safe(g.Service)
	}
	return gs
}

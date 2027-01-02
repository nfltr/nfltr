// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build enroltrace

package orgid

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Trace mode (go test -tags enroltrace, ENROLTRACE=<dir>) appends one JSON
// line per step to <dir>/<pid>.ndjson; scripts/spec-enrol.sh
// traces checks it with spec/enrol/TraceEnrol.tla. A verifier writes under
// its lock, so its lines are in its order.
var traceMu sync.Mutex

func traceLine(l map[string]any) {
	dir := os.Getenv("ENROLTRACE")
	if dir == "" {
		return
	}
	b, err := json.Marshal(l)
	if err != nil {
		panic(err)
	}
	traceMu.Lock()
	defer traceMu.Unlock()
	f, err := os.OpenFile(filepath.Join(dir, strconv.Itoa(os.Getpid())+".ndjson"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		panic(err)
	}
}

// traceCarry appends a CRL message's take through carrier via to
// <dir>/<pid>.crlcarriers ({"ev": "take", "via", "v": the identity, "k":
// the CRL's authority key id, "num", "next", "t", "res": taken, same (the
// CRL held already) or refused}); scripts/spec-enrol.sh traces checks it
// with spec/enrol/TraceCrlCarriers.tla.
func traceCarry(via string, m any, der []byte, t time.Time, took bool, err error) {
	res := "same"
	switch {
	case err != nil:
		res = "refused"
	case took:
		res = "taken"
	}
	l := map[string]any{"ev": "take", "via": via, "v": traceID(m), "k": "", "num": int64(0), "next": int64(0), "t": t.Unix(), "res": res}
	if c, perr := x509.ParseRevocationList(der); perr == nil && c.Number != nil {
		l["k"], l["num"], l["next"] = hex.EncodeToString(c.AuthorityKeyId), c.Number.Int64(), c.NextUpdate.Unix()
	}
	carryLine(l)
}

func carryLine(l map[string]any) {
	dir := os.Getenv("ENROLTRACE")
	if dir == "" {
		return
	}
	b, err := json.Marshal(l)
	if err != nil {
		panic(err)
	}
	traceMu.Lock()
	defer traceMu.Unlock()
	f, err := os.OpenFile(filepath.Join(dir, strconv.Itoa(os.Getpid())+".crlcarriers"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		panic(err)
	}
}

// grantTrace (GRANTTRACE=<dir>) appends a grant check's line to
// <dir>/<pid>.ndjson, beside the issuer's (relay org orgpki), for
// spec/grant/TraceGrant.tla. One write per line (O_APPEND): the two
// writers' lines stay whole.
func grantTrace(l map[string]any) {
	dir := os.Getenv("GRANTTRACE")
	if dir == "" {
		return
	}
	b, err := json.Marshal(l)
	if err != nil {
		panic(err)
	}
	traceMu.Lock()
	defer traceMu.Unlock()
	f, err := os.OpenFile(filepath.Join(dir, strconv.Itoa(os.Getpid())+".ndjson"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		panic(err)
	}
}

// xgTrace writes one cross-organisation admission check (CheckCrossGrant)
// to $XGTRACE/<pid>.ndjson for spec/crossgrant/TraceCrossGrant.tla.
func xgTrace(f xgFacts) {
	dir := os.Getenv("XGTRACE")
	if dir == "" {
		return
	}
	b, err := json.Marshal(f)
	if err != nil {
		panic(err)
	}
	traceMu.Lock()
	defer traceMu.Unlock()
	fl, err := os.OpenFile(filepath.Join(dir, strconv.Itoa(os.Getpid())+".ndjson"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	defer fl.Close() //nolint:errcheck
	if _, err := fl.Write(append(b, '\n')); err != nil {
		panic(err)
	}
}

// passTrace writes one decision on a pass (pass.admit) and all it was made
// from to $PASSTRACE/<pid>.ndjson for spec/passon/TracePassOn.tla. Lists,
// never null; a time that is not set is 0.
func passTrace(p pass, f passFacts, until time.Time, err error) {
	dir := os.Getenv("PASSTRACE")
	if dir == "" {
		return
	}
	at := func(t time.Time) int64 {
		if t.IsZero() {
			return 0
		}
		return t.Unix()
	}
	type step struct {
		By    string   `json:"by"`
		Key   string   `json:"key"`
		Who   string   `json:"who"`
		Where string   `json:"where"`
		Svc   string   `json:"svc"`
		NB    int64    `json:"nb"`
		Until int64    `json:"until"`
		More  int      `json:"more"`
		Rev   []string `json:"rev"`   // who revoked it
		Run   bool     `json:"run"`   // its key is one command's
		Known bool     `json:"known"` // the organisation's log named that key once
		VOrg  string   `json:"vorg"`  // the other organisation it names the key of; "" for none
	}
	type member struct {
		Key   string `json:"key"`
		Who   string `json:"who"`
		Until int64  `json:"until"`
	}
	steps, members, admins := []step{}, []member{}, []string{}
	for i, s := range p.steps {
		_, run := runOf(s.Who)
		steps = append(steps, step{p.signers[i], s.Key, s.Who, s.Where, s.Service, at(s.NB), at(s.Until), s.More, append([]string{}, slices.Sorted(maps.Keys(f.revoked[s.ID]))...), run, f.known[s.Key], s.VOrg})
	}
	for _, k := range slices.Sorted(maps.Keys(f.members)) {
		members = append(members, member{k, f.members[k].who, at(f.members[k].until)})
	}
	for k, ok := range f.admins {
		if ok {
			admins = append(admins, k)
		}
	}
	b, merr := json.Marshal(map[string]any{"ev": "open", "t": at(f.now), "self": f.self, "svcs": append([]string{}, f.services...), "holder": f.holder,
		"giver": f.giver, "guntil": at(f.giverUntil), "gsteps": f.giverSteps, "outside": f.outside, "away": f.away, "list": at(f.list), "most": int64(f.most / time.Second),
		"members": members, "admins": append(admins, rootRevoker), "steps": steps, "ok": err == nil, "u": at(until)})
	if merr != nil {
		panic(merr)
	}
	traceMu.Lock()
	defer traceMu.Unlock()
	fl, ferr := os.OpenFile(filepath.Join(dir, strconv.Itoa(os.Getpid())+".ndjson"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if ferr != nil {
		panic(ferr)
	}
	defer fl.Close() //nolint:errcheck
	if _, err := fl.Write(append(b, '\n')); err != nil {
		panic(err)
	}
}

// traceIDs keeps every object traceID named alive: its address, the id,
// is then never another's (a collected verifier's address is reused, and
// TraceEnrol.tla read the new verifier's first CRL as an older one). Trace builds only.
var traceIDs sync.Map

// traceID is p's id in the trace: its address, p kept alive.
func traceID(p any) string {
	traceIDs.Store(p, nil)
	return fmt.Sprintf("%p", p)
}

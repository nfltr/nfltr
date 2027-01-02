// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

// Receive later (relay-core core/knock, spec/Knock.tla). send --keep FILE
// serves one address across runs (its key in FILE) and parks it on the
// relay; a receiver whose open finds the sender offline knocks and waits
// (receive --wait), and the sender, when it serves again, answers each
// knock: the receiver then opens the address on the normal path. The
// relay keeps a request's rid, contact and expiry, never bytes or names.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/knock"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/termtext"
)

// keepFile is --keep's file: the address and its Ed25519 key (a secret, 0600).
type keepFile struct {
	Address string `json:"address"`
	Key     []byte `json:"key"` // ed25519.PrivateKey
}

// keptListener is the listener of the address kept in path for relay: read
// when the file exists, else minted and written (0600, never over a file).
func keptListener(path, relay string) (*nf1.Listener, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the user's --keep file
	if errors.Is(err, os.ErrNotExist) {
		l, key, err := nf1.Mint(relay)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(keepFile{Address: l.Address().String(), Key: key})
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the user's --keep file
		if err != nil {
			return nil, fmt.Errorf("--keep: %w", err)
		}
		if _, err := f.Write(b); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return nil, fmt.Errorf("--keep: %w", err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(path)
			return nil, fmt.Errorf("--keep: %w", err)
		}
		return l, nil
	}
	if err != nil {
		return nil, fmt.Errorf("--keep: %w", err)
	}
	var k keepFile
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, fmt.Errorf("--keep %s: not a kept share (%v): give another file, or delete this one to start a new address", path, err)
	}
	a, err := capaddr.Parse(k.Address)
	if err != nil {
		return nil, fmt.Errorf("--keep %s: %w", path, err)
	}
	if a.Relay != relay {
		at := a.Relay // the address names port 443 by leaving it out; --relay takes host:port
		if _, _, err := net.SplitHostPort(at); err != nil {
			at = net.JoinHostPort(at, "443")
		}
		return nil, fmt.Errorf("--keep %s: its address is at relay %s, not %s: serve it with --relay %s, or give another file for a new address", path, a.Relay, relay, at)
	}
	return nf1.NewListener(a, ed25519.PrivateKey(k.Key))
}

// knockHold bounds one wait request: the relay holds it up to 50 s.
const knockHold = 80 * time.Second

// knockClient calls the knock store of cfg.Relay (the host the address
// names) the way the dialer reaches it: cfg.DialRelay, cfg.RelayTLS,
// cfg.Plaintext.
func knockClient(cfg nfnet.Config) *knock.Client {
	tr := &http.Transport{TLSClientConfig: cfg.RelayTLS, Proxy: http.ProxyFromEnvironment}
	if cfg.DialRelay != nil {
		tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) { return cfg.DialRelay(ctx, addr) }
	}
	scheme := "https"
	if cfg.Plaintext {
		scheme = "http"
	}
	return &knock.Client{Base: scheme + "://" + cfg.Relay, HTTP: &http.Client{Transport: tr, Timeout: knockHold}}
}

// knockPoll is how often a kept share's sender asks for knocks while it
// serves; parkEvery how often it parks again (the relay keeps a park a day).
var knockPoll, parkEvery = 2 * time.Second, 10 * time.Minute

// answerKnocks parks l's address on c and, until ctx ends or keep is
// deleted (revoke), answers every knock.
func answerKnocks(ctx context.Context, c *knock.Client, l *nf1.Listener, keep string, errw io.Writer) {
	rid, proof := l.Address().RID, l.RegistrationProof()
	var parked time.Time
	told := false
	for {
		if _, err := os.Stat(keep); errors.Is(err, os.ErrNotExist) {
			return // revoked: never park it again
		}
		if time.Since(parked) >= parkEvery {
			if err := c.Park(ctx, rid, proof, knock.Token{}, nil); err == nil {
				parked = time.Now()
			} else if !told && ctx.Err() == nil {
				told = true
				fmt.Fprintf(errw, "the relay does not keep knocks for this address (%v): a receiver who opens it while this sender is stopped is not woken when it is back; it receives the same address again\n", termtext.Long(err.Error()))
			}
		}
		if !parked.IsZero() {
			cs, _ := c.Pending(ctx, rid, proof)
			for _, ct := range cs {
				if c.Answer(ctx, rid, proof, ct) == nil {
					fmt.Fprintln(errw, "a receiver knocked while this sender was stopped: told it to resume")
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(knockPoll):
		}
	}
}

// errNotKept: the address is not parked on its relay (never kept,
// revoked, expired): nothing to wait for.
var errNotKept = errors.New("not kept")

// knockWait knocks at t's address and waits, up to limit, until its sender
// answers (nil). A request that expires is made again; errNotKept when the
// address is not parked; ctx's error when ctx or limit ends first.
func knockWait(ctx context.Context, w io.Writer, cfg nfnet.Config, t nfnet.Target, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	c, rid := knockClient(cfg), t.Address.RID
	for {
		ct, _, err := c.Knock(ctx, rid)
		switch {
		case errors.Is(err, knock.ErrNoShare):
			return errNotKept
		case err != nil:
			return err
		}
		fmt.Fprintf(w, "the sender is offline; knocked: this receive resumes when it serves again (waiting up to %s; Ctrl-C stops, and a later receive of the same address knocks again)\n", limit)
		if err := c.Wait(ctx, rid, ct); !errors.Is(err, knock.ErrGone) {
			return err
		}
	}
}

// revokeCmd is nfltr-send revoke: the kept share's address stops for good
// (the relay forgets it and its knocks; the file with its key is deleted).
func revokeCmd(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("nfltr-send revoke", flag.ContinueOnError)
	pin := fs.String("cert-sha256", env(relaytrust.PinEnv, loadSavedRelay().Pin), "accept the relay certificate with this SHA-256 `fingerprint` (a private relay's); $"+relaytrust.PinEnv+", else the saved relay's")
	keep := fs.String("keep", "", "the kept share's `file` (send --keep)")
	yes := fs.Bool("yes", false, "revoke: the address stops for good and the file with its key is deleted")
	if help, err := parse(fs, args); help || err != nil {
		if help {
			return 0
		}
		return fail(1, err)
	}
	if *keep == "" || fs.NArg() != 0 {
		return fail(1, errors.New("revoke: name the kept share: nfltr-send revoke --keep FILE --yes"))
	}
	if *pin != "" {
		if _, err := relaytrust.ParsePin(*pin); err != nil {
			return fail(1, fmt.Errorf("--cert-sha256: %w", err))
		}
	}
	return revoke(ctx, nfnet.Config{RelayTLS: relaytrust.WithPin(nil, *pin)}, *keep, *yes, os.Stderr)
}

// revoke revokes the share kept in keep at its relay (cfg's TLS and dial),
// then deletes keep; without yes it refuses, changing nothing.
func revoke(ctx context.Context, cfg nfnet.Config, keep string, yes bool, errw io.Writer) int {
	fail := func(code int, err error) int { return failTo(errw, false, code, err) }
	b, err := os.ReadFile(keep) // #nosec G304 -- the user's --keep file
	if err != nil {
		return fail(1, fmt.Errorf("revoke: %w (nothing to revoke: send --keep FILE makes a kept share)", err))
	}
	var k keepFile
	if err := json.Unmarshal(b, &k); err != nil {
		return fail(1, fmt.Errorf("revoke: %s is not a kept share (%v)", keep, err))
	}
	a, err := capaddr.Parse(k.Address)
	if err != nil {
		return fail(1, fmt.Errorf("revoke %s: %w", keep, err))
	}
	if !yes {
		return fail(1, fmt.Errorf("revoke: this stops the address in %s for good and deletes the file (its key); run nfltr-send revoke --keep %s --yes", keep, keep))
	}
	l, err := nf1.NewListener(a, ed25519.PrivateKey(k.Key))
	if err != nil {
		return fail(1, fmt.Errorf("revoke %s: %w", keep, err))
	}
	cfg.Relay = a.Relay
	if err := knockClient(cfg).Revoke(ctx, a.RID, l.RegistrationProof()); err != nil {
		return fail(int(nfnet.CodeUnreachable), fmt.Errorf("revoke: the relay did not take it (%w); %s is kept: run the same command again", err, keep))
	}
	if err := os.Remove(keep); err != nil {
		return fail(1, fmt.Errorf("revoke: the relay forgot the share, but %s stays (%w): delete it", keep, err))
	}
	fmt.Fprintf(errw, "revoked: the relay forgot the share and %s is deleted; a sender still serving it stops parking it (stop it with Ctrl-C)\n", keep)
	return 0
}

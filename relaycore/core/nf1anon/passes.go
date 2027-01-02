// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relaycore/core/pluspass"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/spf13/viper"
)

// Passes is the relay's Plus pass check from nf1.anon.plus_keys,
// nf1.anon.plus_tiers and nf1.anon.plus_issuer (nil, nil: no keys, the
// relay takes no passes). plus_keys is a file, read once, or the https URL
// of the signed relay list, read every minute until ctx ends, so a new
// month's key needs no restart. Calls to the issuer go over issuer (a
// relay's signs each with its identity key: services.SignRelayRequests for
// PassIssuer). A keys file
// that does not read, a key that does not parse, a missing or malformed
// issuer URL, or a tier no key has fails the relay's start, naming the
// setting to fix. The relay keeps no spent passes: the issuer holds the
// one set (spec/PlusPass.tla).
func Passes(ctx context.Context, issuer http.RoundTripper) (*pluspass.Verifier, error) {
	return passes(ctx, viper.GetViper(), issuer, http.DefaultTransport)
}

// PassIssuer is the service name the relay signs its calls for
// (relaycore/services RelayOnly at the issuer).
const PassIssuer = "passissuer"

// passes is Passes from cfg, the list read over list.
func passes(ctx context.Context, cfg *viper.Viper, issuerRT, list http.RoundTripper) (*pluspass.Verifier, error) {
	path := cfg.GetString("nf1.anon.plus_keys")
	tiers := cfg.GetStringSlice("nf1.anon.plus_tiers")
	if path == "" {
		if len(tiers) > 0 {
			return nil, errors.New("nf1.anon.plus_tiers is set but nf1.anon.plus_keys is not, so the relay takes no passes: unset nf1.anon.plus_tiers or set nf1.anon.plus_keys")
		}
		return nil, nil
	}
	iss := cfg.GetString("nf1.anon.plus_issuer")
	if err := issuerURL(iss); err != nil {
		return nil, err
	}
	issuer := pluspass.IssuerClient{URL: iss, HTTP: &http.Client{
		Transport:     issuerRT,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // a pass goes to the issuer named here only
	}}
	if strings.HasPrefix(path, "https://") {
		var roots []ed25519.PublicKey
		for _, r := range strings.Split(cfg.GetString("nf1.anon.plus_keys_root"), ",") {
			if k, err := base64.StdEncoding.DecodeString(r); err == nil && len(k) == ed25519.PublicKeySize {
				roots = append(roots, k)
				continue
			}
			return nil, errors.New("nf1.anon.plus_keys is the relay list's URL, but nf1.anon.plus_keys_root is not the list's root key (base64 of its Ed25519 public key; two during a change): set it, or give plus_keys a file")
		}
		v, err := pluspass.NewVerifier(nil, issuer)
		if err != nil {
			return nil, err
		}
		v.TakeOnly(tiers)
		go keepKeys(ctx, v, path, roots, relaytrust.Client(&http.Client{Timeout: 10 * time.Second, Transport: list}))
		return v, nil
	}
	b, err := os.ReadFile(path) // #nosec G304 -- the operator's nf1.anon.plus_keys
	if err != nil {
		return nil, fmt.Errorf("nf1.anon.plus_keys: %w", err)
	}
	var f struct {
		Keys []pluspass.Key `json:"plus_keys"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("nf1.anon.plus_keys %s: %w (want {\"plus_keys\": [...]}, the relay list's entries)", path, err)
	}
	if len(f.Keys) == 0 {
		return nil, fmt.Errorf("nf1.anon.plus_keys %s has no keys; unset nf1.anon.plus_keys to take no passes", path)
	}
	v, err := pluspass.NewVerifier(f.Keys, issuer)
	if err == nil {
		err = v.Accept(tiers)
	}
	if err != nil {
		return nil, fmt.Errorf("nf1.anon.plus_keys %s: %w", path, err)
	}
	return v, nil
}

// keysEvery is how often the relay reads the signed list for new pass
// keys: an app that read the list before the relay did is told to keep its
// pass for that long at most.
const keysEvery = time.Minute

// keepKeys gives v the pass keys of the signed relay list at url, now and
// every keysEvery until ctx ends. A list that does not come or verify
// leaves the keys held, each to its own expiry.
func keepKeys(ctx context.Context, v *pluspass.Verifier, url string, roots []ed25519.PublicKey, hc *http.Client) {
	var held *relaylist.List
	var said string
	for {
		l, err := fetchList(ctx, hc, url, roots, held)
		if err == nil {
			if err = v.SetKeys(l.PlusKeys); err == nil {
				held = &l
			}
		}
		switch {
		case ctx.Err() != nil:
			return
		case err == nil:
			slog.Info("nf1.anon.plus_keys: read the relay list", "seq", l.Seq, "keys", len(l.PlusKeys))
			said = ""
		case errors.Is(err, relaylist.ErrRollback): // the one held
			said = ""
		case err.Error() != said: // once, not every minute
			said = err.Error()
			slog.Warn("nf1.anon.plus_keys: the relay list did not read; the pass keys held stay in use until they expire", "url", url, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(keysEvery):
		}
	}
}

func fetchList(ctx context.Context, hc *http.Client, url string, roots []ed25519.PublicKey, held *relaylist.List) (relaylist.List, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return relaylist.List{}, err
	}
	resp, err := hc.Do(req) // #nosec G704 -- the operator's nf1.anon.plus_keys
	if err != nil {
		return relaylist.List{}, err
	}
	defer resp.Body.Close() //nolint:errcheck
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return relaylist.List{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return relaylist.List{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return relaylist.Accept(b, roots, held, time.Now())
}

// issuerURL refuses an issuer spend URL that is not https (or http to a
// loopback address, a lab's).
func issuerURL(s string) error {
	if s == "" {
		return errors.New("nf1.anon.plus_keys is set but nf1.anon.plus_issuer is not: set it to the Plus pass issuer's spend URL (https://...), or unset nf1.anon.plus_keys to take no passes")
	}
	u, err := url.Parse(s)
	if err == nil && u.Host != "" && (u.Scheme == "https" || u.Scheme == "http" && isLoopback(u.Hostname())) {
		return nil
	}
	return fmt.Errorf("nf1.anon.plus_issuer %q is not an https URL (http only to a loopback address): set it to the issuer's spend URL, https://...", s)
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.IsLoopback()
}

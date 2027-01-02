// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

// The organisation credentials no process renews by itself in time: the
// issuer certificate (orgpki.IssuerLife, 30 days; only nfltr org issuer
// renew, with the root, renews it) and the member log's checkpoint
// (orglog.MaxCheckpointLife, 7 days; an admin machine's nfltr daemon
// renews it from orglog.CheckpointRenew). nfltr org status judges both
// with IssuerExpiry and CheckpointExpiry; a running nfltr up logs the
// issuer's warning once a day (WarnIssuerExpiry; the keeper already warns
// of the checkpoint). Every organisation's, not one's.

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/internal/platform/democlock"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

const (
	// ExpiryWarn: a warning (exit 0) from this long before a credential
	// expires.
	ExpiryWarn = 7 * 24 * time.Hour
	// ExpiryFail: nfltr org status exits non-zero from this long before.
	ExpiryFail = 3 * 24 * time.Hour
)

// IssuerExpiry judges the issuer certificate valid until until, at now:
// nothing while more than ExpiryWarn is left, a warning from then, the
// same as an error too from ExpiryFail. Each says what renews it.
func IssuerExpiry(until, now time.Time) (warning string, err error) {
	left := until.Sub(now)
	switch {
	case left <= 0:
		msg := "the issuer certificate has expired " + until.UTC().Format(time.RFC3339) + ": every organisation session is refused until nfltr org issuer renew (with the root)"
		return msg, errors.New(msg)
	case left > ExpiryWarn:
		return "", nil
	}
	msg := fmt.Sprintf("the issuer certificate expires %s (in %s): every organisation session is refused from then; renew it with nfltr org issuer renew (with the root)", until.UTC().Format(time.RFC3339), left.Round(time.Minute))
	if left <= ExpiryFail {
		return msg, errors.New(msg)
	}
	return msg, nil
}

// CheckpointExpiry judges the member log's checkpoint signed at at and
// lapsing at until, at now: nothing until it is orglog.CheckpointRenew
// old (an admin machine renews it then), a warning from then (its renewal
// is overdue; from ExpiryWarn before it lapses would be always, its life
// being 7 days), an error from ExpiryFail before it lapses.
func CheckpointExpiry(at, until, now time.Time) (warning string, err error) {
	left := until.Sub(now)
	switch {
	case left <= 0:
		msg := "the member log's checkpoint has lapsed: every machine admits no one until an admin machine renews it (start its nfltr daemon)"
		return msg, errors.New(msg)
	case now.Sub(at) < orglog.CheckpointRenew:
		return "", nil
	}
	msg := fmt.Sprintf("no admin machine has renewed the member log's checkpoint since %s: every machine holding it admits no one from %s (in %s; start an admin machine's nfltr daemon)",
		at.UTC().Format(time.RFC3339), until.UTC().Format(time.RFC3339), left.Round(time.Minute))
	if left <= ExpiryFail {
		return msg, errors.New(msg)
	}
	return msg, nil
}

// WarnIssuerExpiry logs IssuerExpiry's warning (or error) of the issuer
// certificate in this machine's organisation chain at once, once a day
// and at its expiry while ctx lasts (nfltr up, serve, forward), on
// democlock's clock. A machine in no organisation logs nothing.
// stop returns once the warner has.
func WarnIssuerExpiry(ctx context.Context, logger *slog.Logger) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	day := time.NewTicker(24 * time.Hour)
	var run sync.WaitGroup
	run.Go(func() {
		warnIssuerExpiry(ctx, chainIssuerUntil, democlock.Now, day.C, func() <-chan struct{} { return democlock.Changed(nil) }, logger)
	})
	return func() { cancel(); day.Stop(); run.Wait() }
}

// warnIssuerExpiry logs at once, at each day, at the certificate's
// expiry and each time moved's channel closes (a democlock build's clock
// moved; nil: never).
func warnIssuerExpiry(ctx context.Context, until func() (time.Time, bool), now func() time.Time, day <-chan time.Time, moved func() <-chan struct{}, logger *slog.Logger) {
	for {
		var expiry <-chan time.Time
		if u, ok := until(); ok {
			t := now()
			switch w, err := IssuerExpiry(u, t); {
			case err != nil:
				logger.Error("org: " + err.Error())
			case w != "":
				logger.Warn("org: " + w)
			}
			if u.After(t) {
				expiry = time.After(u.Sub(t))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-day:
		case <-moved():
		case <-expiry:
		}
	}
}

// chainIssuerUntil is the NotAfter of the issuer certificate in this
// machine's organisation certificate file (orgmachine.CertFile: the
// machine's, then its issuer's), read again each time: a renewed issuer
// reaches it with the machine's next renewal.
func chainIssuerUntil() (time.Time, bool) {
	b, err := os.ReadFile(filepath.Join(orgmachine.Dir(filepath.Dir(cliconfig.ConfigPath())), orgmachine.CertFile))
	if err != nil {
		return time.Time{}, false
	}
	var certs []*x509.Certificate
	for blk, rest := pem.Decode(b); blk != nil; blk, rest = pem.Decode(rest) {
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return time.Time{}, false
		}
		certs = append(certs, c)
	}
	if len(certs) < 2 {
		return time.Time{}, false
	}
	return certs[1].NotAfter, true
}

// Enrolled reports whether this machine holds an organisation certificate
// (nfltr join): its services are end to end by default (nfltr serve).
func Enrolled() bool {
	_, err := os.Stat(filepath.Join(orgmachine.Dir(filepath.Dir(cliconfig.ConfigPath())), orgmachine.CertFile))
	return err == nil
}

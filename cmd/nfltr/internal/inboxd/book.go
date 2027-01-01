// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// Book is who keeps the inbox: where each receive's end is told, and what the
// owner allows beside taking files.
type Book interface {
	// Ended is told of each receive that ended, before its sender is: the
	// names that it put in place, its answer, the bytes that came. It returns
	// the link that the sender asked for (nil: none).
	Ended(c net.Conn, names []string, a xfer.Answer, err error, got int64, in Landed) *xfer.Link
	// NoLink and noCodes are why a sender that asks for a link, or a code,
	// to what it sends gets none ("": it does).
	NoLink(dir string, once bool) string
	NoCodes() string
	// Fits refuses an offer too large for the link or code asked for.
	Fits(t push.Transfer, dir string, m xfer.Manifest) error
	// Arrives notes a transfer while its bytes come.
	Arrives() *Arrival
	// Beside is the directory of what is kept of arrivals ("": nothing is).
	Beside() string
	// Gone is whether the files that arrived in folder (the grant's and the
	// transfer's, with a slash) are known and not all there as they arrived.
	Gone(folder string) bool
	// Called is this machine's name for its senders.
	Called() string
	// ForGrant is the book for what the holder of a grant sends, who gets no
	// link to it.
	ForGrant() Book
}

// Landed is what a receive that committed brought into dir, and whether its
// sender wants a link to it.
type Landed struct {
	Transfer string // RecvEvent's
	Dir      string
	Offer    xfer.Manifest
	Link     bool
	From     string // whose grant it came by (grants.go), "": a member's
	Code     bool   // a code in its place
	Once     bool   // for one device
	// In object storage: the files, and the owner's words for a store that
	// failed.
	Files []xfer.Stored
	Why   func(error) string
	// Unsaved notes that the store took nothing, and why.
	Unsaved func(why string)
}

// LinkListener is an *nfnet.Listener.
type LinkListener interface {
	Accept() (net.Conn, error)
	Close() error
	Shutdown(context.Context) error
}

// LinkRetry is how long before an address that the relay refused is tried again.
const LinkRetry = 30 * time.Second

// LinkBytes is the most a link serves: what a share carries.
var LinkBytes = anonshare.DefaultLimits.Cap

// ErrNotServed: no nfltr up here had the relay take the link in time.
var ErrNotServed = errors.New("the relay does not serve it yet")

// ListenerOf is the listener of address with key, its Ed25519 seed.
func ListenerOf(address string, key []byte) (*nf1.Listener, error) {
	a, err := capaddr.Parse(address)
	if err != nil {
		return nil, err
	}
	if len(key) != ed25519.SeedSize {
		return nil, errors.New("the address's key is not one")
	}
	return nf1.NewListener(a, ed25519.NewKeyFromSeed(key))
}

// Size is n bytes for people: 512 B, 1.5 KiB, 3.2 MiB.
func Size(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	f, unit := float64(n)/1024, "KiB"
	for _, u := range []string{"MiB", "GiB", "TiB"} {
		if f < 1024 {
			break
		}
		f, unit = f/1024, u
	}
	return fmt.Sprintf("%.1f %s", f, unit)
}

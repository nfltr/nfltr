// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js

package anonshare

import (
	"context"
	"errors"
	"net"
	"time"
)

// A browser has no UDP: its carriers are the HTTPS stream and WebSocket
// (quic.go is the other platforms', and keeps quic-go out of the wasm).

const quicDialBound = 3 * time.Second

var errNoQUIC = errors.New("anonshare: no QUIC carrier in a browser")

type quicStream struct{}

func (*quicStream) Close() error { return nil }

func raced(_ context.Context, conn net.Conn, err error) (net.Conn, error) { return conn, err }

func raceNonce(context.Context) string { return "" }

func (c *Client) quicAddr(int) (host, addr string, ok bool) { return "", "", false }

func (m *HTTPMailbox) takeSpare() *quicStream { return nil }

func (m *HTTPMailbox) useQUIC(*quicStream) (*clientCarrier, bool, error) {
	return nil, false, errNoQUIC
}

// No QUIC session, so no takeover (quic.go's): no race lost to one either.

var errLostRace = errors.New("anonshare: the other carrier came up first")

func (m *HTTPMailbox) waitTakeover() *clientCarrier { return nil }

func (m *HTTPMailbox) takeNext() *clientCarrier { return nil }

func (m *HTTPMailbox) raceCarrier() (*clientCarrier, bool, error) { return nil, false, errNoQUIC }

func (m *HTTPMailbox) watchTCP(*clientCarrier, *tcpHold) {}

func (m *HTTPMailbox) dialSelect() (*clientCarrier, bool, error) { return nil, false, errNoQUIC }

// No QUIC carriers in a browser, so no pool: nothing charged (budget.go's).

// QUICCarriers is quic.go's, empty: a browser serves no QUIC carriers.
type QUICCarriers struct{}

// Room is always true: no pool to spend.
func (*QUICCarriers) Room() bool { return true }

type keepCharge struct{}

func keepChargeOf(context.Context, *QUICCarriers, *tune) *keepCharge { return nil }

func (*keepCharge) fit(int) bool { return true }

func (*keepCharge) done() {}

func (q *QUICCarriers) chargePool() (func(), bool) { return func() {}, true }

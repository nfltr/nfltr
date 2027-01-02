// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"net"
	"time"

	"github.com/nfltr/quic-go"
)

// A QUIC connection keeps the route its first packet drew for its life, and
// some routes lose so much that it crawls while another would run. All the
// sessions of a share's sender ride the one connection of its link, so when
// that one crawls it takes another route: it goes on from a new UDP socket
// (QUIC's connection migration, RFC 9000 section 9), which the networks
// between take for a new flow. No session ends and no byte is asked for
// again; the relay counts one connection, as before. The new route has to
// answer first (Path.Probe), and the link stays on it only if it then
// carries routeClearly times as much: else it goes back to the one it had.
// A route that is not faster says that the line is slow: the next try waits
// twice as long, and routeMost of those in a row are the last. The
// receiver's connections, and a sender's TCP ones, are the receiver's to
// replace (xfer.Receiving.Beside).
const (
	routeSlow    = 512 << 10 // bytes a second
	routeLost    = 20        // a route is bad when one in so many packets is lost; slow with less, it is not the route
	routeLeast   = 50        // packets sent to tell
	routeSlowFor = 10 * time.Second
	routeStart   = 2 * time.Second // not compared: what a start puts on its way is no rate yet
	routeFor     = 5 * time.Second
	routeProbe   = 5 * time.Second
	routeClearly = 3
	routePause   = 30 * time.Second
	routeMost    = 4
)

// routed is a dialled connection's sockets beside the one it came from.
type routed struct {
	q   *quic.Conn
	tr  *quic.Transport // it was dialled on
	udp func() (net.PacketConn, error)
	on  *quic.Path // it is on; nil: tr's
}

// keepRoute moves r's connection off a bad route while it lasts.
func (r *routed) keepRoute() {
	pause := routePause
	for lost := 0; lost < routeMost; {
		before, bad, ok := r.rate(routeSlowFor)
		if !ok {
			return
		}
		if !bad || before >= routeSlow {
			continue
		}
		if r.better(before) {
			lost, pause = 0, routePause
			continue
		}
		if lost++; !r.wait(pause) {
			return
		}
		pause *= 2
	}
}

// better tries another route, and reports whether the connection is on it,
// faster than before bytes a second.
func (r *routed) better(before float64) bool {
	pc, err := r.udp()
	if err != nil {
		return false
	}
	tr := &quic.Transport{Conn: pc}
	context.AfterFunc(r.q.Context(), func() { _ = tr.Close(); _ = pc.Close() }) // not before: a Transport ends the connections it ever carried
	next, ok := r.take(tr)
	if !ok {
		return false
	}
	was := r.on
	r.on = next
	if !r.wait(routeStart) {
		return false
	}
	if after, _, ok := r.rate(routeFor); !ok || after >= routeClearly*before {
		return ok
	}
	if was == nil {
		if was, ok = r.take(r.tr); !ok { // the old route answers no more
			return false
		}
	} else if was.Switch() != nil {
		return false
	}
	r.on = was
	_ = next.Close()
	return false
}

// take has the connection go on from tr's socket, once the relay answered
// there.
func (r *routed) take(tr *quic.Transport) (*quic.Path, bool) {
	p, err := r.q.AddPath(tr)
	if err != nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(r.q.Context(), routeProbe)
	defer cancel()
	if p.Probe(ctx) != nil || p.Switch() != nil {
		_ = p.Close()
		return nil, false
	}
	return p, true
}

// rate is what the connection sends and the relay gets, in bytes a second
// over d from now, and whether it loses as a bad route does; ok is false
// once it ended.
func (r *routed) rate(d time.Duration) (_ float64, bad, ok bool) {
	a := r.q.ConnectionStats()
	if !r.wait(d) {
		return 0, false, false
	}
	b := r.q.ConnectionStats()
	sent, lost := b.PacketsSent-a.PacketsSent, int64(b.PacketsLost)-int64(a.PacketsLost)                 // #nosec G115 -- counts of packets
	got := int64(b.BytesSent-a.BytesSent) - (int64(b.BytesLost) - int64(a.BytesLost))                    // #nosec G115 -- counts of bytes
	return float64(max(got, 0)) / d.Seconds(), sent >= routeLeast && lost*routeLost >= int64(sent), true // #nosec G115 -- a count of packets
}

// wait waits d; false once the connection ended.
func (r *routed) wait(d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-r.q.Context().Done():
		return false
	}
}

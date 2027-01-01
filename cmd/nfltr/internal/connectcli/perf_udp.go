// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/perfcli"
	relayagent "github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/dgram"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
)

// udpPerfGrace is how long a udp perf run waits for its last echoes.
const udpPerfGrace = 2 * time.Second

func checkUDPPerfFlags(rate, size, parallel int) error {
	switch {
	case rate < 1 || rate > perfcli.MaxRate:
		return fmt.Errorf("--rate %d: want 1 to %d", rate, perfcli.MaxRate)
	case size < perfcli.DatagramHeader || size > dgram.MaxDatagram:
		return fmt.Errorf("--size %d: want %d to %d", size, perfcli.DatagramHeader, dgram.MaxDatagram)
	case parallel != 1:
		return errors.New("--udp: one association, no --parallel")
	}
	return nil
}

// runUDPPerf measures o's udp perf sink over one
// association (one flow) and prints the report; its exit code. With
// direct paths asked it first waits, within OpenTimeout, for the
// session's first path event, and the report's path is the session's:
// direct, relayed, or mixed (direct, then back on the relay). A flow
// that ends before --time (the association cut) is exit reset, after the
// report.
func runUDPPerf(ctx context.Context, o perfOptions, rate, size int, asJSON bool) int {
	fail := func(err error) int {
		e := o.errorEvent(err, nfnet.CodeReset)
		o.Events.Emit(e)
		return ExitCodes[e.Code]
	}
	path := perfcli.NewPathLog() // one association: one session's path events
	d, err := o.newDialer(func(e nfnet.Event) {
		path.Set(e.Path)
		o.Events.Emit(pathEvent(o.target(), e))
	})
	if err != nil {
		return fail(err)
	}
	defer d.Close() //nolint:errcheck
	octx, cancel := context.WithTimeout(ctx, o.OpenTimeout)
	defer cancel()
	t, err := o.resolve(octx)
	if err != nil {
		return fail(err)
	}
	a, err := d.DialAssociation(octx, t, o.Dial, dgram.Config{}) // its Stats: the drops on this side
	if err != nil {
		return fail(err)
	}
	defer a.Close() //nolint:errcheck
	c, err := a.Dial(nfnet.Addr{Target: "flow"}, nfnet.Addr{Target: t.String()})
	if err != nil {
		return fail(err)
	}
	if o.Dial.Direct != relayagent.DirectOff {
		select {
		case <-path.Settled():
		case <-octx.Done():
		}
	}
	rep := perfcli.MeasureDatagrams(ctx, c, size, rate, o.Time, udpPerfGrace, o.Shared)
	rep.Dropped = perfcli.Dropped(a.Stats())
	_ = c.Close()
	if closed(path.Lost()) {
		rep.Path = "mixed"
	} else if closed(path.Direct()) {
		rep.Path = path.Last()
	}
	if asJSON {
		b, _ := json.Marshal(rep)
		fmt.Println(string(b))
	} else {
		fmt.Print(rep.Text())
	}
	if rep.Ended {
		if c.Reason() == dgram.ReasonRevoked {
			return fail(&nfnet.Error{Code: nfnet.CodeReset, Reason: "revoked",
				Message: "the agent revoked the association before --time (its address replaced, or this machine's certificate revoked)"})
		}
		if c.Reason() == dgram.ReasonEnded {
			return fail(&nfnet.Error{Code: nfnet.CodeReset, Reason: relayv1.ErrorReason_ERROR_REASON_ACCESS_ENDED.String(),
				Message: "session ended before --time: the access it was opened on reached its end"})
		}
		return fail(errors.New("the association ended before --time"))
	}
	return 0
}

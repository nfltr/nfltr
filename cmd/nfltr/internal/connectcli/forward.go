// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/localendpoint"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

const forwardUsage = `nfltr forward — a local endpoint whose every connection is one session

Usage:
  nfltr forward <target> --listen 127.0.0.1:5432 [flags]

The local endpoint (--listen) stays up while the remote is offline; each
connection to it is one session to <target> (as nfltr pipe's: its
forms, organisation mode and --plain), and a connection whose session
cannot open is closed at once with an error event, so the application's
own retry policy runs. It is one connect: mapping of nfltr up, the same
code. stderr carries the events (--log-format json: one JSON object per
line, as nfltr pipe). Ctrl+C stops accepting, lets open sessions run
5 s and closes the rest.

With --udp the target is a udp service (nfltr serve --udp) and the
endpoint a datagram listener, --listen udp:127.0.0.1:<port>: one session
(an association) carries every source address's datagrams as a flow of
its own, held while datagrams flow (a flow closes after --udp-idle, the
session 5 min after its last flow). Datagrams are never queued without
bound: an overflow is dropped and counted (--status's /status and
/metrics; events flow_open and flow_close). A non-loopback udp: listen needs --allow-sources. A target
that serves a stream, a wrong pin or a refused credential ends forward
(exit 1, 7, 10, 2).

Examples:
  nfltr forward home/db --listen 127.0.0.1:5432
  nfltr forward db/pg --listen unix:/run/user/1000/nfltr/pg.sock
  nfltr forward web-1/grpc --listen 127.0.0.1:9000 --log-format json
  nfltr forward --address-file ~/db.addr --listen 127.0.0.1:5432   (nf1..., no account needed)
  nfltr forward --udp home/dns --listen udp:127.0.0.1:5353

Flags:
`

// forwardDrain is how long open sessions run after Ctrl+C.
const forwardDrain = 5 * time.Second

// ForwardCmd implements `nfltr forward`.
func ForwardCmd(args []string) int {
	fs := flag.NewFlagSet("nfltr forward", flag.ContinueOnError)
	sf := addSessionFlags(fs)
	sf.stdin = os.Stdin
	sf.addClientCert(fs)
	exitWithParent := fs.Bool("exit-with-parent", false, "stop and exit 8 when the process that started forward exits")
	listen := fs.String("listen", "", "local `endpoint`: host:port (a host-less :PORT binds 127.0.0.1; name a host such as 0.0.0.0 to serve other machines), unix:<path> (a 0600 socket in a directory only you can write to) or pipe:<name> (Windows named pipe, current user only)")
	logFormat := fs.String("log-format", FormatText, "events on stderr: text or json")
	status := fs.String("status", "", "serve GET /status (JSON: this mapping as nfltr up's mappings row, with a udp listen's flows and drops by reason) and GET /metrics on a local `endpoint`: 127.0.0.1:<port>, unix:<path> or pipe:<name>")
	udp := fs.Bool("udp", false, "the target is a udp service; --listen is udp:host:port")
	var ul transportcli.UDPListen
	transportcli.UDPFlagVars(fs, &ul)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, forwardUsage)
		fs.PrintDefaults()
	}
	target, err := cliutil.ParseInterspersed(fs, args)
	ev := &Events{W: os.Stderr, Format: FormatText}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		_, code := usageError(ev, err)
		return code
	}
	if *logFormat != FormatText && *logFormat != FormatJSON {
		_, code := usageError(ev, fmt.Errorf("--log-format %q: want text or json", *logFormat))
		return code
	}
	ev.Format = *logFormat
	if *listen == "" {
		_, code := usageError(ev, errors.New("--listen is required: 127.0.0.1:<port>, unix:<path> or pipe:<name>"))
		return code
	}
	kind, _, err := localendpoint.Parse(*listen)
	if err != nil {
		_, code := usageError(ev, fmt.Errorf("--listen: %w", err))
		return code
	}
	var uo *UDP
	switch {
	case *udp != (kind == localendpoint.UDP):
		_, code := usageError(ev, errors.New("--udp and a udp:host:port --listen go together"))
		return code
	case *udp:
		if uo, err = NewUDP(*listen, ul); err != nil {
			_, code := usageError(ev, err)
			return code
		}
	case ul != transportcli.UDPListen{}:
		_, code := usageError(ev, errors.New("--allow-sources, --udp-idle, --udp-max-flows, --udp-queue and --max-datagram are --udp's"))
		return code
	}
	o, code := sf.options(target, ev)
	if code >= 0 {
		return code
	}
	if load := o.Config.LoadOrg; load != nil { // a mapping holds its identity for its life (FollowOrg)
		org, err := load()
		if err != nil {
			ev.Emit(errorEvent("", err, nfnet.CodeAuth))
			return int(nfnet.CodeAuth)
		}
		o.Config.Org, o.Config.LoadOrg = org, nil
	}
	m := &Mapping{Name: "forward", Target: o.Target, Names: o.names, Listen: *listen, Config: o.Config,
		Direct: o.Dial.Direct, OpenTimeout: o.OpenTimeout, Events: ev, UDP: uo}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer keepRenewed(ctx, o, *sf.useTLS, slog.Default())()
	var parentGone atomic.Bool
	if *exitWithParent {
		WatchParent(ctx, func() {
			parentGone.Store(true)
			ev.Emit(Event{Event: "error", Code: CodeParentGone, Message: "the parent process exited; stopping"})
			cancel()
		})
	}
	if err := m.CheckRelay(ctx); err != nil {
		_, code := usageError(ev, err)
		return code
	}
	if err := m.Bind(); err != nil {
		_, code := usageError(ev, err)
		return code
	}
	if *status != "" {
		if err := ServeStatus(ctx, *status, func() any { return map[string][]MappingStatus{"mappings": {m.Status()}} }); err != nil {
			_, code := usageError(ev, err)
			return code
		}
	}
	err = m.Serve(ctx, forwardDrain)
	oe, failed := errors.AsType[*nfnet.Error](err)
	switch {
	case parentGone.Load():
		return ExitCodes[CodeParentGone]
	case failed: // a udp: listen's open no retry fixes (its error event is out)
		return int(oe.Code)
	case err != nil:
		return 1
	}
	return 0
}

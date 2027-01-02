// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/pathswitch"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/tlsend"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// machineSaw is what the serving machine saw of an organisation session
// whose relay lied about its end: the client's bytes its program read
// after its own half close, and how its session ended.
type machineSaw struct {
	read int64
	err  error
}

// serveOrgSession serves raw as a machine's agent serves an organisation
// session (client agent serveE2EETCP): srv's TLS, then the session framed
// inside it (link pathswitch on the TLS) with the one stream, whose end
// with no end of the session inside resets it.
func serveOrgSession(raw net.Conn, srv *tls.Config) (*pathswitch.Conn, error) {
	w, bind := tlsend.Wrap(raw)
	tc := tls.Server(w, srv)
	if err := tc.Handshake(); err != nil {
		return nil, err
	}
	st := &onlyStream{Conn: bind(tc)}
	c := pathswitch.Server(st, agent.PathRelayed, pathswitch.Config{})
	st.lost.Store(c)
	return c, nil
}

type onlyStream struct {
	*tlsend.Conn
	lost atomic.Pointer[pathswitch.Conn]
}

func (s *onlyStream) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if c := s.lost.Load(); err != nil && err != io.EOF && c != nil {
		c.Abort()
	}
	return n, err
}

// orgEndAckingRelay is a relay stand-in, in memory, for one organisation
// session to the machine whose TLS is srv. It carries both directions
// honestly until the machine's program ended its own (hello, then its
// half close, all passed on), then, with keep, keeps every later byte of
// the client's for itself (without, it is an honest relay to the
// session's end). Once it holds upload bytes of them (the client's whole
// upload, sealed: no fewer) it says all a relay can: it acknowledges the
// client's end itself (link's end acknowledgement, the hop's own frame), ends the
// machine's direction toward the client cleanly and cuts the machine's
// stream. With cut it is honest and, once cut closes, ends the session
// with abort, as a relay or the machine ends one.
func orgEndAckingRelay(t *testing.T, srv *tls.Config, hello []byte, upload int, keep bool, cut <-chan struct{}, abort *link.Abort) (nfnet.Config, <-chan machineSaw) {
	t.Helper()
	out := make(chan machineSaw, 1)
	return nfnet.Config{Plaintext: true, DialRelay: func(context.Context, string) (net.Conn, error) {
		c, nc := net.Pipe()
		done := make(chan struct{})
		t.Cleanup(func() { _ = nc.Close(); <-done })
		go func() {
			defer close(done)
			defer nc.Close() //nolint:errcheck
			if _, err := http.ReadRequest(bufio.NewReader(nc)); err != nil {
				return
			}
			mux, err := dataplane.Accept(context.Background(), nc, 4<<20, "allow")
			if err != nil {
				return
			}
			_ = mux.Serve(func(_ *pb.TCPData, s *dataplane.Session) {
				if s.Accept() != nil {
					return
				}
				relaySide, machineSide := net.Pipe()
				ended := make(chan struct{}) // the machine's program half-closed
				res := make(chan machineSaw, 1)
				go func() { // the machine's honest agent
					var r machineSaw
					defer func() { res <- r }()
					sc, err := serveOrgSession(machineSide, srv)
					if err != nil {
						r.err = err
						close(ended)
						return
					}
					defer sc.Close() //nolint:errcheck
					_, _ = sc.Write(hello)
					_ = sc.CloseWrite()
					close(ended)
					r.read, r.err = io.Copy(io.Discard, sc)
				}()
				down := make(chan struct{})
				go func() { // machine to client: every byte
					defer close(down)
					_, _ = io.Copy(s, relaySide)
				}()
				kept := make(chan struct{}) // the whole upload is in the relay's hands
				up := make(chan struct{})
				go func() { // client to machine: until the machine ended its direction, then to nobody
					defer close(up)
					var n int
					var once sync.Once
					b := make([]byte, 32<<10)
					for {
						m, err := s.Read(b)
						held := false
						if keep {
							select {
							case <-ended:
								held = true
							default:
							}
						}
						if held {
							if n += m; n >= upload {
								once.Do(func() { close(kept) })
							}
						} else {
							_, _ = relaySide.Write(b[:m])
						}
						if err != nil {
							once.Do(func() { close(kept) })
							return
						}
					}
				}()
				<-ended
				if cut != nil {
					<-cut
					_ = s.AbortWith(abort)
					_ = relaySide.Close()
					<-down
					out <- <-res
					<-up
					return
				}
				<-kept
				s.AckEnd()         // "the far end took it"
				_ = s.CloseWrite() // and the machine's direction ended, as far as the client's hop says
				_ = relaySide.Close()
				<-down
				out <- <-res
				_ = s.Close()
				<-up
			})
		}()
		return c, nil
	}}, out
}

// orgPipe runs nfltr pipe with a 1 MiB stdin, sent once the remote
// answered hello and half-closed, on an organisation session to machine
// web's pg through orgEndAckingRelay: its exit, events, stdout, the
// upload's size and what the machine saw.
func orgPipe(t *testing.T, keep bool) (code int, events, stdout string, upload int, r machineSaw) {
	t.Helper()
	return orgPipeCut(t, keep, nil)
}

// orgPipeCut is orgPipe; with abort the pipe's stdin stays open and says
// nothing, and the session is ended with abort once the remote's clean end
// reached stdout.
func orgPipeCut(t *testing.T, keep bool, abort *link.Abort) (code int, events, stdout string, upload int, r machineSaw) {
	t.Helper()
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := t.TempDir()
	o.Enrol(t, filepath.Join(dir, "web"), "web", now, "web")
	o.Enrol(t, filepath.Join(dir, "cli"), "cli", now, "db")
	web, err := orgid.Load(filepath.Join(dir, "web"))
	if err != nil {
		t.Fatal(err)
	}
	cli, err := orgid.Load(filepath.Join(dir, "cli"))
	if err != nil {
		t.Fatal(err)
	}
	// The machine's TLS, any client certificate taken: what is tested is
	// the client's exit.
	srv := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true,
		NextProtos:     []string{agent.MachineALPN("web", "pg")},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return web.Certificate() }}
	payload := bytes.Repeat([]byte("the last megabyte of an upload. "), 1<<15) // 1 MiB
	outClosed := make(chan struct{})
	var cut chan struct{}
	stdin := io.Reader(&heldInput{release: outClosed, r: bytes.NewReader(payload)}) // stdin's bytes come once stdout closed: the remote answered and half-closed
	if abort != nil {
		cut = outClosed
		pr, pw := io.Pipe()
		t.Cleanup(func() { _ = pw.Close() })
		stdin = pr
	}
	cfg, saw := orgEndAckingRelay(t, srv, []byte("hello"), len(payload), keep, cut, abort)
	cfg.Relay, cfg.Token, cfg.Org = "relay.example:443", "key", cli
	target := nfnet.Target{Kind: nfnet.AgentTarget, Agent: "web", Service: "pg"}
	var ev, out bytes.Buffer
	var once sync.Once
	opts := SessionOptions{Config: cfg, Target: transportcli.Dest{Fixed: &target}, E2EE: true, OpenTimeout: 30 * time.Second,
		Events: &Events{W: &ev, Format: FormatJSON}}
	code = RunSession(context.Background(), opts, stdin, &out,
		func() { once.Do(func() { close(outClosed) }) })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	select {
	case r = <-saw:
	case <-ctx.Done():
		t.Fatalf("the relay stand-in never saw the session's end (exit %d, events %s)", code, ev.String())
	}
	if out.String() != "hello" {
		t.Fatalf("stdout %q, want hello (exit %d, events %s): nothing was tested", out.String(), code, ev.String())
	}
	return code, ev.String(), out.String(), len(payload), r
}

// TestRelayCannotMakeAPipeExitZeroOnBytesItDropped: nfltr pipe's exit 0
// and its close event's reason "closed" say the session ended with both
// directions delivered (RunSession: "delivered only when its Close says
// the other end took every byte"). A relay that keeps the upload for
// itself and acknowledges its end must not get them on an organisation
// session: it is TLS between two machines' organisation certificates, and
// the acknowledgement that counts is the far machine's, inside it. The
// writer is told what it can know: not confirmed.
func TestRelayCannotMakeAPipeExitZeroOnBytesItDropped(t *testing.T) {
	t.Parallel()
	code, events, _, upload, r := orgPipe(t, true)
	if r.read == int64(upload) {
		t.Fatalf("the machine read the whole upload: the stand-in kept nothing, nothing was tested")
	}
	if code == 0 {
		t.Fatalf("nfltr pipe exited 0 with %s, but the organisation's machine read %d of the %d bytes of stdin and its session ended with (%v): the relay kept them and acknowledged the session's end itself",
			closeEvent(events), r.read, upload, r.err)
	}
	if strings.Contains(events, "delivered") || !strings.Contains(events, NotConfirmed) {
		t.Fatalf("exit %d, events %s: want the error to say %q and nothing to say delivered", code, events, NotConfirmed)
	}
}

// TestOrgPipeExitZeroIsTheFarMachinesWord: through an honest relay the
// same pipe exits 0, the machine's program read every byte and the end,
// and the close event says delivered, confirmed by the far end: on an
// organisation session a nil Close is the far machine's acknowledgement,
// inside the session's TLS.
func TestOrgPipeExitZeroIsTheFarMachinesWord(t *testing.T) {
	t.Parallel()
	code, events, _, upload, r := orgPipe(t, false)
	if code != 0 || r.read != int64(upload) || r.err != nil {
		t.Fatalf("exit %d, the machine read %d of %d (%v), events %s: want 0 and the whole upload read to its clean end", code, r.read, upload, r.err, events)
	}
	if line := closeEvent(events); !strings.Contains(line, `"reason":"closed","message":"`+SentConfirmed+`"`) {
		t.Fatalf("close event %s: want reason closed with the message %s", line, SentConfirmed)
	}
}

// TestOrgPipeCutAfterTheServicesEndSaysWhy: a pipe whose service already
// ended its side, its own input still open, ends when the session is cut:
// with the reason and a failure when the access was revoked or reached its
// end, never with exit 0 and no word. One whose far side only ends the
// session whole is over, as before: exit 0.
func TestOrgPipeCutAfterTheServicesEndSaysWhy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		reason relayv1.ErrorReason
		says   string
	}{
		{relayv1.ErrorReason_ERROR_REASON_ACCESS_REVOKED, "revoked this access"},
		{relayv1.ErrorReason_ERROR_REASON_ACCESS_ENDED, "reached its end"},
	} {
		code, events, _, _, _ := orgPipeCut(t, false, &link.Abort{Code: dataplane.AbortCode(tc.reason), Msg: "cut"})
		if code != ExitCodes[nfnet.CodeReset.String()] || !strings.Contains(events, `"event":"error"`) || !strings.Contains(events, tc.reason.String()) || !strings.Contains(events, tc.says) {
			t.Errorf("%v: exit %d, events:\n%s\nwant a reset that says %q", tc.reason, code, events, tc.says)
		}
	}
}

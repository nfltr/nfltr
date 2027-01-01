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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/catproto"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/tlsend"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// standInRelay is a relay, in memory, for one nf1 session to l, whose
// honest server runs serve on the session's end-to-end TLS; ended is for
// serve to close once it wrote all it will. The relay carries both
// directions; with keep it takes every byte of the client's that comes
// after ended for itself. Either way it reads the client's end and
// acknowledges it (link's own frame, the hop's), as a relay does. read
// gets the client's bytes serve returned.
func standInRelay(t *testing.T, l *nf1.Listener, keep bool, serve func(sc *tlsend.Conn, ended chan<- struct{}) int64) (nfnet.Config, <-chan int64) {
	t.Helper()
	read := make(chan int64, 1)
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
				relaySide, serverSide := net.Pipe()
				ended := make(chan struct{})
				res := make(chan int64, 1)
				go func() {
					raw, bind := tlsend.Wrap(serverSide)
					tc, err := l.Accept(context.Background(), raw)
					if err != nil {
						close(ended)
						_ = serverSide.Close()
						res <- -1
						return
					}
					sc := bind(tc.(*tls.Conn))
					n := serve(sc, ended)
					_ = serverSide.Close()
					res <- n
				}()
				down := make(chan struct{})
				go func() { // the server's bytes, then its end
					defer close(down)
					_, _ = io.Copy(s, relaySide)
					_ = s.CloseWrite()
				}()
				b := make([]byte, 32<<10)
				for { // the client's bytes, to its end
					n, err := s.Read(b)
					kept := false
					if keep {
						select {
						case <-ended:
							kept = true
						default:
						}
					}
					if !kept {
						_, _ = relaySide.Write(b[:n])
					}
					if err != nil {
						break
					}
				}
				s.AckEnd() // the hop's word, whatever became of the bytes
				if keep {
					_ = relaySide.Close()
				}
				<-down
				read <- <-res
				_ = s.Close()
			})
		}()
		return c, nil
	}}, read
}

// heldInput is a pipe's stdin that has nothing until release is closed,
// then r's bytes, then its end.
type heldInput struct {
	release <-chan struct{}
	r       io.Reader
}

func (h *heldInput) Read(p []byte) (int, error) {
	<-h.release
	return h.r.Read(p)
}

// closeEvent is the JSON close event's line in events.
func closeEvent(events string) string {
	for line := range strings.SplitSeq(events, "\n") {
		if strings.Contains(line, `"event":"close"`) {
			return line
		}
	}
	return ""
}

// TestPipeNeverSaysDeliveredForAnUploadNothingConfirmed: a relayed
// session's clean end rests on the relay's acknowledgement, and here the
// relay keeps the whole upload and acknowledges its end all the same.
// nfltr pipe cannot tell (exit 0 until sessions confirm end to end), so
// its close event and its line on a terminal say what it knows: sent, not
// confirmed by the far end. Never delivered.
func TestPipeNeverSaysDeliveredForAnUploadNothingConfirmed(t *testing.T) {
	t.Parallel()
	for _, format := range []string{FormatJSON, FormatNone, FormatText} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			l, _, err := nf1.Mint("relay.example:443")
			if err != nil {
				t.Fatal(err)
			}
			// The server answers and half-closes first, then reads.
			cfg, read := standInRelay(t, l, true, func(sc *tlsend.Conn, ended chan<- struct{}) int64 {
				_, _ = sc.Write([]byte("hello"))
				_ = sc.CloseWrite()
				close(ended)
				n, _ := io.Copy(io.Discard, sc)
				return n
			})
			target := nfnet.Target{Kind: nfnet.AddressTarget, Address: l.Address()}
			var events, stdout bytes.Buffer
			outClosed := make(chan struct{})
			var once sync.Once
			payload := bytes.Repeat([]byte("the last megabyte of an upload. "), 1<<15)
			o := SessionOptions{Config: cfg, Target: transportcli.Dest{Fixed: &target}, E2EE: true, OpenTimeout: 30 * time.Second,
				Events: &Events{W: &events, Format: format}}
			code := RunSession(context.Background(), o, &heldInput{release: outClosed, r: bytes.NewReader(payload)}, &stdout,
				func() { once.Do(func() { close(outClosed) }) })
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var got int64
			select {
			case got = <-read:
			case <-ctx.Done():
				t.Fatalf("the relay stand-in never saw the session's end (exit %d, events %s)", code, events.String())
			}
			if stdout.String() != "hello" || got == int64(len(payload)) {
				t.Fatalf("stdout %q, the server read %d of %d: the stand-in kept nothing, nothing was tested", stdout.String(), got, len(payload))
			}
			if code != 0 {
				t.Fatalf("exit %d, events %s: want 0, the relay acknowledged the end", code, events.String())
			}
			if strings.Contains(events.String(), "delivered") {
				t.Fatalf("pipe said delivered for an upload of which the server read %d of %d bytes: %s", got, len(payload), events.String())
			}
			switch format {
			case FormatJSON:
				if line := closeEvent(events.String()); !strings.Contains(line, `"reason":"closed","message":"sent, not confirmed by the far end"`) {
					t.Fatalf("close event %s: want reason closed with the message sent, not confirmed by the far end", line)
				}
			case FormatNone:
				if events.String() != "nfltr: sent, not confirmed by the far end\n" {
					t.Fatalf("a terminal's stderr %q: want the one line nfltr: sent, not confirmed by the far end", events.String())
				}
			default:
				if !strings.Contains(events.String(), "(closed): sent, not confirmed by the far end") {
					t.Fatalf("text events %q: the close line does not say sent, not confirmed by the far end", events.String())
				}
			}
		})
	}
}

// TestPipeSaysDeliveredForAnExecStatusInsideTheSessionsTLS: an exec
// service's exit status 0 is the far end's own word, inside the
// end-to-end TLS, that its command had its input and ended well: that
// session's close event says delivered, and a terminal stays silent.
func TestPipeSaysDeliveredForAnExecStatusInsideTheSessionsTLS(t *testing.T) {
	t.Parallel()
	for _, format := range []string{FormatJSON, FormatNone} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			l, _, err := nf1.Mint("relay.example:443")
			if err != nil {
				t.Fatal(err)
			}
			// The exec service: the command reads its input to the end, then its output and status 0.
			cfg, read := standInRelay(t, l, false, func(sc *tlsend.Conn, ended chan<- struct{}) int64 {
				n, _ := io.Copy(io.Discard, sc)
				w, _ := catproto.NewExecWriter(sc)
				_, _ = w.Write([]byte("out"))
				_ = w.End(catproto.Exit{Status: 0, Reason: "exit"})
				_ = sc.CloseWrite()
				close(ended)
				return n
			})
			target := nfnet.Target{Kind: nfnet.AddressTarget, Address: l.Address()}
			var events, stdout bytes.Buffer
			o := SessionOptions{Config: cfg, Target: transportcli.Dest{Fixed: &target}, E2EE: true, OpenTimeout: 30 * time.Second,
				Events: &Events{W: &events, Format: format}}
			code := RunSession(context.Background(), o, strings.NewReader("the command's input"), &stdout, func() {})
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			select {
			case got := <-read:
				if got != int64(len("the command's input")) {
					t.Fatalf("the command read %d bytes of its input: nothing was tested", got)
				}
			case <-ctx.Done():
				t.Fatalf("the relay stand-in never saw the session's end (exit %d, events %s)", code, events.String())
			}
			if code != 0 || stdout.String() != "out" {
				t.Fatalf("exit %d, stdout %q, events %s: want 0 and out", code, stdout.String(), events.String())
			}
			if format == FormatNone {
				if events.Len() != 0 {
					t.Fatalf("a terminal's stderr %q: want nothing for a confirmed session", events.String())
				}
				return
			}
			if line := closeEvent(events.String()); !strings.Contains(line, `"reason":"closed","message":"delivered, confirmed by the far end"`) {
				t.Fatalf("close event %s: want reason closed with the message delivered, confirmed by the far end", line)
			}
		})
	}
}

// TestSentSays: delivered needs the far end's confirmation inside the
// end-to-end encryption; everything else that sent its input whole is
// sent, not confirmed.
func TestSentSays(t *testing.T) {
	t.Parallel()
	ok, failed := &catproto.Exit{Status: 0, Reason: "exit"}, &catproto.Exit{Status: 1, Reason: "exit"}
	const unconfirmed, delivered = "sent, not confirmed by the far end", "delivered, confirmed by the far end"
	for _, tc := range []struct {
		name                string
		sent                int64
		e2ee, exec          bool
		exit                *catproto.Exit
		inputEnded, peerEnd bool
		want                string
	}{
		{"nothing sent", 0, true, false, nil, true, true, ""},
		{"nothing sent to an exec service", 0, true, true, ok, true, false, ""},
		{"a relayed end to end session", 5, true, false, nil, true, false, unconfirmed},
		{"a plain session", 5, false, false, nil, true, false, unconfirmed},
		{"a plain session, whatever its close", 5, false, false, nil, true, true, unconfirmed},
		{"framed for direct paths, its end acknowledged", 5, true, false, nil, true, true, delivered},
		{"framed, the remote ended before the input", 5, true, false, nil, false, true, ""},
		{"the remote ended before the input", 5, true, false, nil, false, false, ""},
		{"exec status 0 inside the TLS", 5, true, true, ok, true, false, delivered},
		{"exec status 0, input still open", 5, true, true, ok, false, false, delivered},
		{"exec status 0 on a plain session", 5, false, true, ok, true, false, unconfirmed},
		{"exec status 1", 5, true, true, failed, true, true, ""},
		{"exec with no status", 5, true, true, nil, true, true, ""},
	} {
		if got := sentSays(tc.sent, tc.e2ee, tc.exec, tc.exit, tc.inputEnded, tc.peerEnd); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

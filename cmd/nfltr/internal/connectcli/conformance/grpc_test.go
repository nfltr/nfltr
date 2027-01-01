// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/nfltr/nfltr/internal/platform/sockdir"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// A gRPC application moves onto the sidecar by changing only its dial
// target to the mapping's endpoint (docs/guides/grpc-over-connect.md). The
// sidecar carries bytes: gRPC's HTTP/2, TLS, keepalive and status are the
// application's own, end to end.

const svcName = "conformance.Echo"

// echoService is a gRPC service with every call shape (no generated code:
// a hand-written ServiceDesc over protobuf's BytesValue).
type echoService struct {
	ctxErrs chan error // what Sleep and Hold saw end their context
}

func (s *echoService) desc() *grpc.ServiceDesc {
	return &grpc.ServiceDesc{
		ServiceName: svcName,
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{
			{MethodName: "Echo", Handler: func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
				in := new(wrapperspb.BytesValue)
				if err := dec(in); err != nil {
					return nil, err
				}
				md, _ := metadata.FromIncomingContext(ctx)
				_ = grpc.SetHeader(ctx, metadata.Pairs("x-echo", first(md["x-req"])))
				_ = grpc.SetTrailer(ctx, metadata.Pairs("x-trailer", "done"))
				if p, ok := peer.FromContext(ctx); ok {
					// The server's end of the connection the call came on.
					_ = grpc.SetTrailer(ctx, metadata.Pairs("x-peer", p.Addr.String()))
					if p.AuthInfo != nil {
						_ = grpc.SetTrailer(ctx, metadata.Pairs("x-auth", p.AuthInfo.AuthType()))
					}
				}
				return in, nil
			}},
			{MethodName: "Sleep", Handler: func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
				if err := dec(new(wrapperspb.BytesValue)); err != nil {
					return nil, err
				}
				<-ctx.Done()
				s.ctxErrs <- ctx.Err()
				return nil, ctx.Err()
			}},
		},
		Streams: []grpc.StreamDesc{
			{StreamName: "Count", ServerStreams: true, Handler: func(_ any, st grpc.ServerStream) error {
				in := new(wrapperspb.BytesValue)
				if err := st.RecvMsg(in); err != nil {
					return err
				}
				n, _ := strconv.Atoi(string(in.Value))
				for i := range n {
					if err := st.SendMsg(wrapperspb.Bytes([]byte(strconv.Itoa(i)))); err != nil {
						return err
					}
				}
				return nil
			}},
			{StreamName: "Sum", ClientStreams: true, Handler: func(_ any, st grpc.ServerStream) error {
				total := 0
				for {
					in := new(wrapperspb.BytesValue)
					if err := st.RecvMsg(in); err == io.EOF {
						return st.SendMsg(wrapperspb.Bytes([]byte(strconv.Itoa(total))))
					} else if err != nil {
						return err
					}
					total += len(in.Value)
				}
			}},
			{StreamName: "Chat", ServerStreams: true, ClientStreams: true, Handler: func(_ any, st grpc.ServerStream) error {
				for {
					in := new(wrapperspb.BytesValue)
					if err := st.RecvMsg(in); err == io.EOF {
						return nil
					} else if err != nil {
						s.ctxErrs <- st.Context().Err()
						return err
					}
					if err := st.SendMsg(in); err != nil {
						return err
					}
				}
			}},
		},
	}
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// countingListener counts the connections a gRPC server accepted.
type countingListener struct {
	net.Listener
	n atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

// startGRPC serves svc on loopback (with creds when non-nil), pinging idle
// clients every second (its keepalive must cross the sidecar).
func startGRPC(t *testing.T, svc *echoService, creds credentials.TransportCredentials) *countingListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cl := &countingListener{Listener: ln}
	opts := []grpc.ServerOption{
		grpc.MaxRecvMsgSize(16 << 20), grpc.MaxSendMsgSize(16 << 20),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: time.Second, Timeout: 3 * time.Second}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: time.Second, PermitWithoutStream: true}),
	}
	if creds != nil {
		opts = append(opts, grpc.Creds(creds))
	}
	srv := grpc.NewServer(opts...)
	srv.RegisterService(svc.desc(), svc)
	go func() { _ = srv.Serve(cl) }()
	t.Cleanup(srv.Stop)
	return cl
}

func port(l net.Listener) int { return l.Addr().(*net.TCPAddr).Port }

// newClient is a gRPC channel to target with keepalive pings of its own;
// nil creds is plaintext (loopback and a user-only socket).
func newClient(t *testing.T, target string, creds credentials.TransportCredentials, opts ...grpc.DialOption) *grpc.ClientConn {
	t.Helper()
	if creds == nil {
		creds = insecure.NewCredentials()
	}
	opts = append([]grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(16<<20), grpc.MaxCallSendMsgSize(16<<20)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 10 * time.Second, Timeout: 3 * time.Second, PermitWithoutStream: true}),
	}, opts...)
	cc, err := grpc.NewClient(target, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return cc
}

func echoCall(ctx context.Context, cc *grpc.ClientConn, in []byte, opts ...grpc.CallOption) ([]byte, error) {
	out := new(wrapperspb.BytesValue)
	err := cc.Invoke(ctx, "/"+svcName+"/Echo", wrapperspb.Bytes(in), out, opts...)
	return out.Value, err
}

func ctxT(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := stalltest.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// TestGRPC runs a grpc-go client and server through connect: mappings (TCP
// and unix socket) and through nfltr pipe, plain and end-to-end encrypted
// (organisation mode: a mapping and dial to an e2ee service from an enrolled
// machine, the plain mappings plain: true): every call shape, deadlines,
// cancellation, metadata and trailers, large messages, 128 concurrent
// streams, keepalive on an idle channel, UNAVAILABLE for an unreachable
// service, the application's own TLS and a reconnect after the agent
// restarts.
func TestGRPC(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	svc := &echoService{ctxErrs: make(chan error, 256)}
	plain := startGRPC(t, svc, nil)
	cert, pool := selfSignedCert(t, "grpc.conformance.test")
	tlsSrv := startGRPC(t, svc, credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
	services := map[string]int{"grpc": port(plain), "grpctls": port(tlsSrv)}
	agent := r.startAgent(t, "home", services)
	// The same server as an end-to-end encrypted service of another agent.
	r.startE2EEAgent(t, "vault", map[string]string{"grpc": fmt.Sprintf("{ tcp: %d, e2ee: true }", port(plain))}, "")

	dir := sockdir.Make(t)
	sock := filepath.Join(dir, "grpc.sock")
	c := r.enrolled(t)
	client := c.startClient(t, fmt.Sprintf(`connect:
  grpc:    { target: home/grpc, listen: "127.0.0.1:0", plain: true }
  grpcsock: { target: home/grpc, listen: "unix:%s", plain: true }
  grpctls: { target: home/grpctls, listen: "127.0.0.1:0", plain: true }
  down:    { target: home/nosuch, listen: "127.0.0.1:0", plain: true }
  grpce2ee: { target: vault/grpc, listen: "127.0.0.1:0" }
`, sock))
	tcpPort, tlsPort, downPort, e2eePort := client.boundPort(t, "grpc"), client.boundPort(t, "grpctls"), client.boundPort(t, "down"), client.boundPort(t, "grpce2ee")

	targets := map[string]*grpc.ClientConn{
		"tcp":       newClient(t, "127.0.0.1:"+strconv.Itoa(tcpPort), nil),
		"unix":      newClient(t, "unix://"+sock, nil),
		"dial":      newClient(t, "passthrough:///home/grpc", nil, grpc.WithContextDialer(dialProcess(r, "home/grpc"))),
		"tcp e2ee":  newClient(t, "127.0.0.1:"+strconv.Itoa(e2eePort), nil),
		"dial e2ee": newClient(t, "passthrough:///vault/grpc", nil, grpc.WithContextDialer(dialProcess(c, "vault/grpc"))),
	}
	for name, cc := range targets {
		t.Run(name, func(t *testing.T) { callShapes(t, cc, svc) })
	}

	t.Run("idle channel keeps its connection (keepalive pings pass)", func(t *testing.T) {
		// The connection the server served each call on, not the count of
		// its accepts: another local process may connect to the mapping's
		// kernel-chosen port (CI: a TLS hello every second, from a client
		// redialing a port that was another's).
		cc := targets["tcp"]
		var before, after metadata.MD
		if _, err := echoCall(ctxT(t, 10*time.Second), cc, []byte("a"), grpc.Trailer(&before)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(12 * time.Second) // server pings every 1 s, client every 10 s
		if _, err := echoCall(ctxT(t, 10*time.Second), cc, []byte("b"), grpc.Trailer(&after)); err != nil {
			t.Fatal(err)
		}
		if b, a := first(before["x-peer"]), first(after["x-peer"]); b == "" || a != b {
			t.Fatalf("the call after an idle 12 s came on connection %q, the one before on %q: the channel did not survive", a, b)
		}
	})

	t.Run("unreachable service is UNAVAILABLE promptly", func(t *testing.T) {
		cc := newClient(t, "127.0.0.1:"+strconv.Itoa(downPort), nil)
		start := stalltest.Start(t)
		_, err := echoCall(ctxT(t, 20*time.Second), cc, []byte("x"))
		if status.Code(err) != codes.Unavailable || start.Ran() > 5*time.Second {
			t.Fatalf("got %v after %s, want UNAVAILABLE within 5 s", err, start.Ran())
		}
	})

	t.Run("application TLS passes through", func(t *testing.T) {
		cc := newClient(t, "127.0.0.1:"+strconv.Itoa(tlsPort),
			credentials.NewTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}),
			grpc.WithAuthority("grpc.conformance.test"))
		var trailer metadata.MD
		got, err := echoCall(ctxT(t, 10*time.Second), cc, []byte("secret"), grpc.Trailer(&trailer))
		if err != nil || string(got) != "secret" || first(trailer["x-auth"]) != "tls" {
			t.Fatalf("got %q %v, trailer %v: want the server's own TLS end to end", got, err, trailer)
		}
	})

	t.Run("reconnect after the agent restarts", func(t *testing.T) {
		cc := targets["tcp"]
		if _, err := echoCall(ctxT(t, 10*time.Second), cc, []byte("before")); err != nil {
			t.Fatal(err)
		}
		before := plain.n.Load()
		agent.kill()
		agent = r.startAgent(t, "home", services)
		got, err := echoCall(ctxT(t, 60*time.Second), cc, []byte("after"), grpc.WaitForReady(true))
		if err != nil || string(got) != "after" {
			t.Fatalf("after the agent restarted: %q %v", got, err)
		}
		if plain.n.Load() == before {
			t.Fatal("the call after the restart reused no new connection: the restart did not cut the channel")
		}
	})
}

// callShapes runs every call shape on cc.
func callShapes(t *testing.T, cc *grpc.ClientConn, svc *echoService) {
	t.Run("unary, metadata and trailers", func(t *testing.T) {
		var header, trailer metadata.MD
		ctx := metadata.AppendToOutgoingContext(ctxT(t, 15*time.Second), "x-req", "42")
		got, err := echoCall(ctx, cc, []byte("hi"), grpc.Header(&header), grpc.Trailer(&trailer))
		if err != nil || string(got) != "hi" || first(header["x-echo"]) != "42" || first(trailer["x-trailer"]) != "done" {
			t.Fatalf("got %q %v header %v trailer %v", got, err, header, trailer)
		}
	})
	t.Run("server streaming", func(t *testing.T) {
		st, err := cc.NewStream(ctxT(t, 15*time.Second), &grpc.StreamDesc{ServerStreams: true}, "/"+svcName+"/Count")
		if err != nil {
			t.Fatal(err)
		}
		_ = st.SendMsg(wrapperspb.Bytes([]byte("1000")))
		_ = st.CloseSend()
		n := 0
		for {
			m := new(wrapperspb.BytesValue)
			if err := st.RecvMsg(m); err == io.EOF {
				break
			} else if err != nil {
				t.Fatal(err)
			}
			if string(m.Value) != strconv.Itoa(n) {
				t.Fatalf("message %d is %q", n, m.Value)
			}
			n++
		}
		if n != 1000 {
			t.Fatalf("%d messages, want 1000", n)
		}
	})
	t.Run("client streaming", func(t *testing.T) {
		st, err := cc.NewStream(ctxT(t, 15*time.Second), &grpc.StreamDesc{ClientStreams: true}, "/"+svcName+"/Sum")
		if err != nil {
			t.Fatal(err)
		}
		for range 100 {
			_ = st.SendMsg(wrapperspb.Bytes(make([]byte, 1000)))
		}
		_ = st.CloseSend()
		m := new(wrapperspb.BytesValue)
		if err := st.RecvMsg(m); err != nil || string(m.Value) != "100000" {
			t.Fatalf("sum %q %v", m.Value, err)
		}
	})
	t.Run("large messages", func(t *testing.T) {
		big := make([]byte, 6<<20)
		_, _ = rand.Read(big)
		got, err := echoCall(ctxT(t, 30*time.Second), cc, big)
		if err != nil || string(got) != string(big) {
			t.Fatalf("6 MiB echo: %d bytes, %v", len(got), err)
		}
	})
	t.Run("128 concurrent bidi streams", func(t *testing.T) {
		var wg sync.WaitGroup
		errs := make(chan error, 128)
		for i := range 128 {
			wg.Go(func() {
				st, err := cc.NewStream(ctxT(t, 30*time.Second), &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, "/"+svcName+"/Chat")
				if err != nil {
					errs <- err
					return
				}
				for j := range 10 {
					msg := fmt.Sprintf("%d-%d", i, j)
					if err := st.SendMsg(wrapperspb.Bytes([]byte(msg))); err != nil {
						errs <- err
						return
					}
					m := new(wrapperspb.BytesValue)
					if err := st.RecvMsg(m); err != nil || string(m.Value) != msg {
						errs <- fmt.Errorf("stream %d: %q %v", i, m.Value, err)
						return
					}
				}
				_ = st.CloseSend()
				if err := st.RecvMsg(new(wrapperspb.BytesValue)); err != io.EOF {
					errs <- fmt.Errorf("stream %d end: %v", i, err)
				}
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
	})
	t.Run("deadline propagates", func(t *testing.T) {
		drain(svc.ctxErrs)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		err := cc.Invoke(ctx, "/"+svcName+"/Sleep", wrapperspb.Bytes(nil), new(wrapperspb.BytesValue))
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("got %v, want DEADLINE_EXCEEDED", err)
		}
		select {
		case err := <-svc.ctxErrs:
			if err == nil {
				t.Fatal("server context ended without an error")
			}
		case <-stalltest.After(5 * time.Second):
			t.Fatal("the server never saw the deadline")
		}
	})
	t.Run("cancellation propagates", func(t *testing.T) {
		drain(svc.ctxErrs)
		ctx, cancel := context.WithCancel(context.Background())
		st, err := cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, "/"+svcName+"/Chat")
		if err != nil {
			t.Fatal(err)
		}
		_ = st.SendMsg(wrapperspb.Bytes([]byte("x")))
		_ = st.RecvMsg(new(wrapperspb.BytesValue))
		cancel()
		select {
		case err := <-svc.ctxErrs:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("server saw %v, want canceled", err)
			}
		case <-stalltest.After(5 * time.Second):
			t.Fatal("the server never saw the cancellation")
		}
	})
}

func drain(ch chan error) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

// dialProcess is a gRPC dialer that runs `nfltr pipe target` per
// connection: its stdin and stdout are the connection (one channel, one
// connection, one session).
func dialProcess(r *relay, target string, args ...string) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, _ string) (net.Conn, error) {
		cmd := r.dial(append([]string{target}, args...)...)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return &procConn{cmd: cmd, in: stdin, out: stdout}, nil
	}
}

type procConn struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  io.ReadCloser
	once sync.Once
}

// Read reads dial's stdout. allow:wrapper
func (c *procConn) Read(b []byte) (int, error)  { return c.out.Read(b) }
func (c *procConn) Write(b []byte) (int, error) { return c.in.Write(b) }
func (c *procConn) Close() error {
	c.once.Do(func() {
		_ = c.in.Close()
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
	})
	return nil
}
func (c *procConn) LocalAddr() net.Addr              { return dialAddr{} }
func (c *procConn) RemoteAddr() net.Addr             { return dialAddr{} }
func (c *procConn) SetDeadline(time.Time) error      { return nil }
func (c *procConn) SetReadDeadline(time.Time) error  { return nil }
func (c *procConn) SetWriteDeadline(time.Time) error { return nil }

type dialAddr struct{}

func (dialAddr) Network() string { return "nfltr-dial" }
func (dialAddr) String() string  { return "nfltr-dial" }

// selfSignedCert is a certificate for name and the pool that trusts it.
func selfSignedCert(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

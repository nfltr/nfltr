// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

const (
	startRelayAddr = "10.0.0.1:9090"
	startBeat      = 15 * time.Second // the relay's heartbeat
	startSilence   = 45 * time.Second // what it allows an agent
)

// startRelay is a relay that ends an agent it heard nothing of for
// startSilence and issues shares only to a registered one, each answer
// taking delay.
type startRelay struct {
	pb.UnimplementedDispatcherServer
	delay time.Duration
	n     *memnettest.Net

	mu      sync.Mutex
	streams []*startStream
	asked   []string // the services whose shares were asked for
	tcp     []tcpOpen
	cut     func()        // ends the live connection
	refuse  atomic.Bool   // it refuses connections
	forgot  atomic.Bool   // it holds no registration, though the connection is open
	plainly atomic.Bool   // it refuses each share for a reason of its own
	answers chan struct{} // one event per answer to a visit
}

type startStream struct {
	grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest]
	mu sync.Mutex // guards Send
}

func (s *startStream) send(m *pb.HTTPProxyRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Send(m)
}

// tcpOpen is a TCP stream the agent opened: when, and the shares whose
// policy it says it enforces.
type tcpOpen struct {
	at     time.Time
	shares []string
}

func (r *startRelay) ConnectHTTP(s grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest]) error {
	if r.refuse.Load() {
		return status.Error(codes.Unavailable, "the relay is away")
	}
	in, _ := metadata.FromIncomingContext(s.Context())
	h := metadata.Pairs(append(agentwire.WelcomePairs("v-test"), agentwire.HeartbeatPairs(agentwire.HeartbeatKey, startBeat)...)...)
	h.Append("x-resolved-agent-id", "slow")
	h.Append(agentservices.Header, in.Get(agentservices.Header)...)
	if err := s.SendHeader(h); err != nil {
		return err
	}
	ctx, cut := context.WithCancel(s.Context())
	defer cut()
	st := &startStream{BidiStreamingServer: s}
	r.mu.Lock()
	r.streams, r.cut = append(r.streams, st), cut
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.streams = slices.DeleteFunc(r.streams, func(o *startStream) bool { return o == st })
	}()
	heard := make(chan struct{}, 1)
	go func() {
		for {
			m, err := s.Recv()
			if err != nil {
				cut()
				return
			}
			select {
			case heard <- struct{}{}:
			default:
			}
			if m.GetResponse() != nil {
				r.answers <- struct{}{}
			}
		}
	}()
	beat := time.NewTicker(startBeat) //realclock: a bubble's clock
	defer beat.Stop()
	silence := time.NewTimer(startSilence) //realclock: a bubble's clock
	defer silence.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-heard:
			silence.Reset(startSilence)
		case <-silence.C:
			return status.Error(codes.DeadlineExceeded, "no heartbeat response")
		case <-beat.C:
			if err := st.send(&pb.HTTPProxyRequest{}); err != nil {
				return err
			}
		}
	}
}

func (r *startRelay) ConnectTCP(s grpc.BidiStreamingServer[pb.TCPData, pb.TCPData]) error {
	in, _ := metadata.FromIncomingContext(s.Context())
	r.mu.Lock()
	r.tcp = append(r.tcp, tcpOpen{time.Now(), in.Get("x-nfltr-share-policy")})
	r.mu.Unlock()
	_ = s.SendHeader(metadata.Pairs(agentwire.WelcomePairs("v-test")...))
	<-s.Context().Done()
	return nil
}

// visit sends the agent a visitor's request on its live connection.
func (r *startRelay) visit() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.streams) == 0 {
		return errors.New("no agent")
	}
	return r.streams[len(r.streams)-1].send(&pb.HTTPProxyRequest{Request: &pb.HTTPRequest{
		TransactionId: "v1", Method: "GET", Url: "http://web1.example/web1/"}})
}

// share answers a share request as the relay server does.
func (r *startRelay) share(ctx context.Context, cfg *Config) ShareIssueResult {
	r.mu.Lock()
	r.asked = append(r.asked, cfg.shareService)
	r.mu.Unlock()
	select {
	case <-time.After(r.delay): //realclock: a bubble's clock
	case <-ctx.Done():
		return ShareIssueResult{Err: ctx.Err()}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.plainly.Load() {
		return ShareIssueResult{Err: errors.New("shares need http.share_domain"), refused: true}
	}
	if len(r.streams) == 0 || r.forgot.Load() {
		return ShareIssueResult{Err: errors.New("agent slow is not connected"), unregistered: true}
	}
	return ShareIssueResult{URL: "https://" + cfg.shareService + ".example", Code: cfg.shareService,
		Policy: &shareIssuePolicy{BearerToken: "secret"}}
}

// startUp runs nfltr up's agent with n http services, each with its share,
// against r until the test ends; started is closed when it reports its
// start, ended gets its end. It returns the results by service.
func startUp(t *testing.T, r *startRelay, n int, e2ee bool) (shares func() map[string]ShareIssueResult, started chan struct{}, ended chan error) {
	t.Helper()
	r.n, r.answers = memnettest.NewNet(1), make(chan struct{}, 1)
	ln, err := r.n.Listen(startRelayAddr)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterDispatcherServer(srv, r)
	go srv.Serve(ln) //nolint:errcheck
	cfg := &Config{AgentID: "slow", Server: startRelayAddr, RetryWait: 1}
	var mu sync.Mutex
	got := map[string]ShareIssueResult{}
	for i := range n {
		s := ServiceSpec{Name: fmt.Sprintf("web%d", i+1), Kind: agentservices.HTTP, Target: "http://127.0.0.1:1", Share: true}
		cfg.Services = append(cfg.Services, s)
	}
	cfg.OnServiceShare = func(name string, res ShareIssueResult) { mu.Lock(); got[name] = res; mu.Unlock() }
	cfg.Routes = serviceRoutes(cfg.Services)
	if e2ee {
		cfg.E2EECert, cfg.E2EEKey = selfSignedFiles(t)
	}
	started, ended = make(chan struct{}), make(chan error, 1)
	cfg.OnConnected = func(string) { close(started) }
	var healthy atomic.Bool
	tr, err := newTunnelRun(cfg, parseRoutes(cfg.Routes), &healthy)
	if err != nil {
		t.Fatal(err)
	}
	tr.request = r.share
	ctx, stop := context.WithCancel(agenttest.WithDialRelay(context.Background(), func(ctx context.Context, network, _ string) (net.Conn, error) {
		return r.n.Dial(ctx, network, startRelayAddr)
	}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		ended <- tr.runAgent(ctx)
		tr.close()
	}()
	t.Cleanup(func() {
		stop()
		<-done
		srv.Stop()
		time.Sleep(time.Minute) // what is left ends //realclock: a bubble's clock
	})
	return func() map[string]ShareIssueResult { mu.Lock(); defer mu.Unlock(); return got }, started, ended
}

// TestUpSurvivesASlowStart: a relay that takes 7 s for each of seven share
// addresses keeps the agent: it is asked for them while the agent answers
// its heartbeats. A visit in the meantime is answered. A connection lost
// in the meantime is made again, and the share it was lost under is asked
// for again.
func TestUpSurvivesASlowStart(t *testing.T) {
	//serial: quietStart replaces os.Stderr and the log's output, process-wide
	quietStart(t)
	for name, during := range map[string]func(t *testing.T, r *startRelay){
		"nothing else": func(*testing.T, *startRelay) {},
		"a visit": func(t *testing.T, r *startRelay) {
			time.Sleep(10 * time.Second) //realclock: a bubble's clock
			if err := r.visit(); err != nil {
				t.Fatal(err)
			}
			at := time.Now()
			select {
			case <-r.answers:
			case <-time.After(startSilence):
			}
			if d := time.Since(at); d > time.Second {
				t.Errorf("a visit during the start waited %s", d)
			}
		},
		"a lost connection": func(_ *testing.T, r *startRelay) {
			time.Sleep(10 * time.Second) //realclock: a bubble's clock
			r.refuse.Store(true)
			r.mu.Lock()
			r.cut()
			r.mu.Unlock()
			time.Sleep(20 * time.Second) //realclock: a bubble's clock
			r.refuse.Store(false)
		},
		"a connection the relay gave up first": func(_ *testing.T, r *startRelay) {
			time.Sleep(10 * time.Second) //realclock: a bubble's clock
			r.forgot.Store(true)
			time.Sleep(20 * time.Second) //realclock: a bubble's clock
			r.mu.Lock()
			r.cut()
			r.mu.Unlock()
			time.Sleep(time.Millisecond) //realclock: a bubble's clock
			r.forgot.Store(false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &startRelay{delay: 7 * time.Second}
				shares, started, ended := startUp(t, r, 7, false)
				during(t, r)
				select {
				case <-started:
				case err := <-ended:
					t.Fatalf("nfltr up ended during its start: %v", err)
				case <-time.After(5 * time.Minute):
					t.Fatal("no start in 5 minutes")
				}
				got := shares()
				for i := range 7 {
					if s := fmt.Sprintf("web%d", i+1); got[s].URL == "" {
						t.Errorf("service %s has no share: %v", s, got[s].Err)
					}
				}
				select {
				case err := <-ended:
					t.Fatalf("nfltr up ended after its start: %v", err)
				case <-time.After(2 * startSilence): // it stays
				}
			})
		})
	}
}

// TestStreamsWaitForTheirShares: the relay hands a visit whose TLS ends on
// the agent only to a TCP stream that names its share's policy, so none
// opens before the shares are known, and those that do name them all.
func TestStreamsWaitForTheirShares(t *testing.T) {
	//serial: quietStart replaces os.Stderr and the log's output, process-wide
	quietStart(t)
	synctest.Test(t, func(t *testing.T) {
		r := &startRelay{delay: 7 * time.Second}
		at := time.Now()
		_, started, _ := startUp(t, r, 2, true)
		startsWithin(t, started)
		time.Sleep(time.Second) //realclock: a bubble's clock
		r.mu.Lock()
		defer r.mu.Unlock()
		if len(r.tcp) == 0 {
			t.Fatal("no TCP stream opened after the start")
		}
		for _, o := range r.tcp {
			if d := o.at.Sub(at); d < 14*time.Second || len(o.shares) == 0 {
				t.Errorf("a TCP stream opened after %s with the policies of %q, want both shares' after 14 s", d, o.shares)
			}
		}
		if want := []string{"web1", "web2"}; !slices.Equal(r.asked, want) {
			t.Errorf("shares asked for: %q, want %q", r.asked, want)
		}
	})
}

// TestRefusedShareIsAskedForOnce: a refusal that is not about the
// registration is the relay's answer; the agent starts without the share.
func TestRefusedShareIsAskedForOnce(t *testing.T) {
	//serial: quietStart replaces os.Stderr and the log's output, process-wide
	quietStart(t)
	synctest.Test(t, func(t *testing.T) {
		r := &startRelay{delay: time.Second}
		r.plainly.Store(true)
		shares, started, _ := startUp(t, r, 2, false)
		time.Sleep(500 * time.Millisecond) //realclock: a bubble's clock
		r.mu.Lock()
		r.cut() // the agent connects again, and the first answer still stands
		r.mu.Unlock()
		startsWithin(t, started)
		if got := shares(); len(got) != 2 || got["web1"].Err == nil {
			t.Errorf("results %v, want two refusals", got)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if want := []string{"web1", "web2"}; !slices.Equal(r.asked, want) {
			t.Errorf("shares asked for: %q, want %q", r.asked, want)
		}
	})
}

// startsWithin waits for the start, 5 minutes of the bubble's clock at
// most: an agent that never starts beats on for ever, and the bubble with it.
func startsWithin(t *testing.T, started <-chan struct{}) {
	t.Helper()
	select {
	case <-started:
	case <-time.After(5 * time.Minute): //realclock: a bubble's clock
		t.Fatal("no start in 5 minutes")
	}
}

// quietStart drops what the start prints for the test's length.
func quietStart(t *testing.T) {
	t.Helper()
	stderr, out := os.Stderr, log.Writer()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = null
	log.SetOutput(io.Discard)
	t.Cleanup(func() { os.Stderr = stderr; log.SetOutput(out); null.Close() })
}

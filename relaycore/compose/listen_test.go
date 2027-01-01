// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"errors"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"testing"

	"github.com/nfltr/nfltr/relaycore/platform/config"
	"github.com/spf13/viper"
)

// A relay started with every port at 0 binds each one itself: the ports are
// distinct, held by the listeners it serves on (nobody else can bind them),
// and recorded in the config so BoundPorts reports the real ports. The old
// launcher probed ports, closed the probes and passed the numbers on, so
// another process could take one before the relay bound it.
func TestListenBindsZeroPortsItselfAndReportsThem(t *testing.T) {
	t.Parallel()
	v := viper.New()
	v.Set("http.server.enabled", true)
	v.Set("internal.enabled", true)
	for _, key := range []string{config.ProxyServerPort, "internal.port", "metrics.port"} {
		v.Set(key, "0")
	}
	v.Set("internal.address", "127.0.0.1")

	listeners, _, err := listen(v, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	bound := boundPorts(v, false)
	// A sync relay binds no dispatcher port: peers' HTTP requests ride the
	// replica link (link phase 3b).
	if len(bound) != 3 || len(listeners) != 3 {
		t.Fatalf("bound=%v listeners=%d, want 3 distinct ports (proxy, internal, metrics): agents share the proxy port", bound, len(listeners))
	}
	for key, port := range bound {
		l := listeners[port]
		if l == nil || port == "0" {
			t.Fatalf("%s=%s has no listener", key, port)
		}
		if got := strconv.Itoa(l.Addr().(*net.TCPAddr).Port); got != port {
			t.Fatalf("%s: config says %s, listener is on %s", key, port, got)
		}
		if other, err := net.Listen("tcp", l.Addr().String()); err == nil {
			_ = other.Close()
			t.Fatalf("%s: port %s was free to another listener", key, port)
		}
	}
	if host := listeners[bound["internal.port"]].Addr().(*net.TCPAddr).IP.String(); host != "127.0.0.1" {
		t.Fatalf("internal port bound on %s, want internal.address", host)
	}
}

// A pinned port is bound as configured next to ephemeral ones.
func TestListenKeepsPinnedPorts(t *testing.T) {
	t.Parallel()
	v := viper.New()
	pinned := strconv.Itoa(pinnablePort(t))
	v.Set("http.server.enabled", true)
	v.Set(config.ProxyServerPort, pinned)
	v.Set("internal.enabled", false)
	v.Set("metrics.port", "0")
	v.Set("internal.address", "127.0.0.1")

	listeners, _, err := listen(v, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	if bound := boundPorts(v, false); bound[config.ProxyServerPort] != pinned || bound["metrics.port"] == "0" || listeners[pinned] == nil || len(listeners) != 2 {
		t.Fatalf("bound=%v listeners=%d", bound, len(listeners))
	}
}

// pinnablePort is a port free on every interface and below every kernel's
// ephemeral range (Linux 32768+, macOS 49152+): no Listen(":0") anywhere is
// given it between this probe and the test's bind, unlike a probed ephemeral
// port a parallel package can take first.
func pinnablePort(t *testing.T) int {
	t.Helper()
	for range 100 {
		p := 20000 + rand.IntN(12000)
		if ln, err := net.Listen("tcp", ":"+strconv.Itoa(p)); err == nil {
			_ = ln.Close()
			return p
		}
	}
	t.Fatal("no free port in 20000-31999")
	return 0
}

// listen.address binds the public (proxy) port on that address only (a
// relay on one interface); unset it binds every interface.
func TestListenHonoursListenAddress(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ address, want string }{
		{"127.0.0.1", "127.0.0.1"},
		{"", ""}, // every interface
	} {
		v := viper.New()
		v.Set("http.server.enabled", true)
		v.Set("internal.enabled", false)
		v.Set(config.ProxyServerPort, "0")
		v.Set("metrics.port", "0")
		v.Set("internal.address", "127.0.0.1")
		v.Set("listen.address", tc.address)
		listeners, _, err := listen(v, false)
		if err != nil {
			t.Fatal(err)
		}
		bound := boundPorts(v, false)
		for _, key := range []string{config.ProxyServerPort} {
			ip := listeners[bound[key]].Addr().(*net.TCPAddr).IP
			if (tc.want == "" && !ip.IsUnspecified()) || (tc.want != "" && ip.String() != tc.want) {
				t.Errorf("listen.address=%q: %s bound on %s, want %q (empty: every interface)", tc.address, key, ip, tc.want)
			}
		}
		for _, l := range listeners {
			_ = l.Close()
		}
	}
}

// A comma-separated listen.address binds the public (proxy) port on every
// entry, on one port each, served through one listener (the local relay adds
// the Docker bridge gateway to loopback this way).
func TestListenBindsEveryListenAddressOnOnePort(t *testing.T) {
	t.Parallel()
	v := viper.New()
	if l, err := net.Listen("tcp", "[::1]:0"); err != nil {
		t.Skipf("no IPv6 loopback here: %v", err)
	} else {
		_ = l.Close()
	}
	v.Set("http.server.enabled", true)
	v.Set("internal.enabled", false)
	v.Set(config.ProxyServerPort, "0")
	v.Set("metrics.port", "0")
	v.Set("internal.address", "127.0.0.1")
	v.Set("listen.address", "127.0.0.1, ::1")
	listeners, _, err := listen(v, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	bound := boundPorts(v, false)
	for _, key := range []string{config.ProxyServerPort} {
		l := listeners[bound[key]]
		if ip := l.Addr().(*net.TCPAddr).IP.String(); ip != "127.0.0.1" {
			t.Fatalf("%s Addr = %s, want the first address", key, ip)
		}
		for _, host := range []string{"127.0.0.1", "::1"} {
			c, err := net.Dial("tcp", net.JoinHostPort(host, bound[key]))
			if err != nil {
				t.Fatalf("%s not listening on %s: %v", key, host, err)
			}
			accepted, err := l.Accept()
			if err != nil {
				t.Fatalf("%s accept from %s: %v", key, host, err)
			}
			_ = accepted.Close()
			_ = c.Close()
		}
	}
	l := listeners[bound[config.ProxyServerPort]]
	_ = l.Close()
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}
	// Close closes the second address's socket too. Checked on that socket
	// itself: a dial to its port after Close can reach whoever binds the
	// freed port next (another test process did).
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	second, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = newMultiListener([]net.Listener{first, second}).Close()
	if _, err := second.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("second address after Close: Accept = %v, want net.ErrClosed", err)
	}
}

// forget undoes the config override Listen set for its kernel-chosen ports:
// the next Listen in this process asks the kernel again instead of binding
// the previous run's numbers as fixed ports (an in-process restart then
// failed with "address already in use" once anything else held one).
func TestListenForgetReadsTheConfiguredPortsAgain(t *testing.T) {
	t.Parallel()
	v := viper.New()
	v.Set("http.server.enabled", false)
	v.Set("internal.enabled", false)
	v.SetDefault("metrics.port", "0") // a layer below Set, as env and flags are
	v.Set("internal.address", "127.0.0.1")

	listeners, forget, err := listen(v, false)
	if err != nil {
		t.Fatal(err)
	}
	port := v.GetString("metrics.port")
	if port == "0" || listeners[port] == nil {
		t.Fatalf("metrics.port=%s listeners=%v, want the bound port", port, listeners)
	}
	// The first run's port stays held (its own listener, open until the
	// end): no other test can take it in between, so this always checks.
	defer listeners[port].Close() //nolint:errcheck
	for p, l := range listeners {
		if p != port {
			_ = l.Close()
		}
	}
	forget()
	if got := v.GetString("metrics.port"); got != "0" {
		t.Fatalf("after forget metrics.port=%s, want 0 (the configured value)", got)
	}
	again, forget, err := listen(v, false)
	if err != nil {
		t.Fatalf("second Listen with the first run's port held: %v", err)
	}
	forget()
	for _, l := range again {
		_ = l.Close()
	}
}

// The SNI router's port (E2EE passthrough on a port of its own: tcp sessions
// and no TLS on the public port) is bound by Listen like the others: "0" binds
// a kernel-chosen port, held for the frontend to serve and reported by
// BoundPorts (the ports file), and forget reads the configured "0" again.
// The frontend bound it itself after the ports file was written, so a
// launcher had to probe a port, close it and pass its number on, and the
// relay failed to start when another process took it in between.
func TestListenBindsZeroSNIPortAndReportsIt(t *testing.T) {
	t.Parallel()
	v := viper.New()
	v.Set("http.server.enabled", false)
	v.Set("internal.enabled", false)
	v.SetDefault("metrics.port", "0")
	v.Set("internal.address", "127.0.0.1")
	v.Set("listen.address", "127.0.0.1")
	v.Set("tcp.enabled", true)
	v.Set("tls.enabled", false)
	v.Set("e2ee.tls_passthrough.enabled", true)
	v.Set("e2ee.tls_passthrough.base_domain", "e2ee.example.com")
	v.SetDefault(config.SNIRouterPort, "0") // a layer below Set, as env and flags are

	listeners, forget, err := listen(v, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	port := boundPorts(v, false)[config.SNIRouterPort]
	l := listeners[port]
	if port == "" || port == "0" || l == nil {
		t.Fatalf("BoundPorts=%v, want %s bound to a kernel-chosen port", boundPorts(v, false), config.SNIRouterPort)
	}
	if got := strconv.Itoa(l.Addr().(*net.TCPAddr).Port); got != port {
		t.Fatalf("config says %s, listener is on %s", port, got)
	}
	if other, err := net.Listen("tcp", l.Addr().String()); err == nil {
		_ = other.Close()
		t.Fatalf("SNI port %s was free to another listener", port)
	}
	forget()
	if got := v.GetString(config.SNIRouterPort); got != "0" {
		t.Fatalf("after forget %s=%s, want 0 (the configured value)", config.SNIRouterPort, got)
	}

	// With the SNI mux on the public port (nfltr-relay under tls.enabled)
	// it serves E2EE there: no port of its own is bound.
	again, forget, err := listen(v, true)
	if err != nil {
		t.Fatal(err)
	}
	forget()
	for _, l := range again {
		_ = l.Close()
	}
	if port, ok := boundPorts(v, true)[config.SNIRouterPort]; ok || len(again) != 1 {
		t.Fatalf("with TLS: SNI port %q bound, %d listeners; want only metrics, the SNI mux sits on the public port", port, len(again))
	}
}

func TestPortNumbers(t *testing.T) {
	t.Parallel()
	v := viper.New()
	v.Set("http.server.enabled", true)
	v.Set(config.ProxyServerPort, "8080")
	v.Set("internal.enabled", true)
	v.Set("internal.port", "8081")
	v.Set("metrics.port", "8082")

	ports := portNumbers(v, false)
	if want := []string{"8080", "8081", "8082"}; !slices.Equal(ports, want) {
		t.Fatalf("GetPorts = %v, want %v (no dispatcher port)", ports, want)
	}
}

func TestPortNumbers_Minimal(t *testing.T) {
	t.Parallel()
	v := viper.New()
	v.Set("http.server.enabled", false)
	v.Set("internal.enabled", false)
	v.Set("metrics.port", "8082")

	ports := portNumbers(v, false)
	if len(ports) < 1 {
		t.Fatal("expected at least 1 port")
	}
}

func TestListenHostBindsPrivatePortsToTheirAddress(t *testing.T) {
	t.Parallel()
	v := viper.New()
	v.Set(config.ProxyServerPort, "8080")
	v.Set("internal.port", "8081")
	v.Set("metrics.port", "8082")
	v.Set("internal.address", "127.0.0.1")

	for port, want := range map[string]string{"8080": "", "8081": "127.0.0.1", "8082": "127.0.0.1"} {
		if got := listenHost(v, port); got != want {
			t.Errorf("listenHost(%s) = %q, want %q", port, got, want)
		}
	}
}

// The per-source-IP connection limits sit in front of the public ports
// (proxy) and not the internal or metrics ones.
func TestListenLimitsOnlyPublicPorts(t *testing.T) {
	t.Parallel()
	v := viper.New()
	v.Set("http.server.enabled", true)
	v.Set("internal.enabled", true)
	for _, key := range []string{config.ProxyServerPort, "internal.port", "metrics.port"} {
		v.Set(key, "0")
	}
	v.Set("internal.address", "127.0.0.1")
	v.Set("security.conn_limit.per_ip_max", 5)

	listeners, _, err := listen(v, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	for key, port := range boundPorts(v, false) {
		_, plain := listeners[port].(*net.TCPListener)
		public := key == config.ProxyServerPort
		if plain == public {
			t.Errorf("%s: limited=%v, want %v", key, !plain, public)
		}
	}
}

// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"

	flag "github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// relayFlags registers the relay's flags on a fresh flag set, as
// SetDefaultFlags does, and parses args.
func relayFlags(t *testing.T, args ...string) *flag.FlagSet {
	t.Helper()
	fs := flag.NewFlagSet(os.Args[0], flag.ContinueOnError)
	registerFlags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return fs
}

// relayViper is a viper with the relay's flags loaded, as SetDefaultFlags
// loads the global one.
func relayViper(t *testing.T) *viper.Viper {
	t.Helper()
	v := viper.New()
	loadFlags(v, relayFlags(t))
	return v
}

// newViper is a viper set up as SetDefaultFlags sets up the global one,
// with the flags loaded by load, then a config file.
func newViper(t *testing.T, fs *flag.FlagSet, load func(*viper.Viper, *flag.FlagSet), configYAML string) *viper.Viper {
	t.Helper()
	v := viper.New()
	load(v, fs)
	v.AutomaticEnv()
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	v.SetConfigType("yaml")
	if err := v.ReadConfig(strings.NewReader(configYAML)); err != nil {
		t.Fatal(err)
	}
	return v
}

func bindPFlags(v *viper.Viper, fs *flag.FlagSet) {
	if err := v.BindPFlags(fs); err != nil {
		panic(err)
	}
}

// TestLoadFlagsMatchesBindPFlags: every key reads the same value through
// loadFlags as through viper.BindPFlags, whichever layer answers it: an
// explicitly set flag (also one set to its default value) over the env
// (AutomaticEnv with the . and - replacer) over a config file over a flag's
// default, a key only the env sets, and a runtime viper.Set over all of them.
func TestLoadFlagsMatchesBindPFlags(t *testing.T) {
	//serial: t.Setenv: viper's AutomaticEnv reads the process environment (os.LookupEnv), with no lookup to inject
	fs := relayFlags(t,
		"--internal.port=7002",           // set flag, env also sets it
		"--http.server.fanout_workers=1", // set to its default value, env also sets it
		"--loopback=127.0.0.2",           // set flag, config also sets it
		"--proxy-port=9443",              // a hyphenated name
	)
	t.Setenv("INTERNAL_PORT", "7001")
	t.Setenv("HTTP_SERVER_FANOUT_WORKERS", "8")
	t.Setenv("HTTP_SHARE_DOMAIN", "env.example")     // env over config and default
	t.Setenv("PROXY_MAX_IDLE_CONNS_PER_HOST", "77")  // env over default
	t.Setenv("NOT_A_FLAG_ONLY_ENV", "from-env")      // a key only the env sets
	t.Setenv("HTTP_DIRECT_AGENT_SUBDOMAINS", "true") // bool from env
	config := strings.Join([]string{
		"http:",
		"  share_domain: config.example",
		"  api_type_prefixes: [a, b]",
		"loopback: 10.0.0.1",
		"request:",
		"  timeout:",
		"    fileop_path_prefix: /cfg", // config over default
	}, "\n")

	want := newViper(t, fs, bindPFlags, config)
	got := newViper(t, fs, loadFlags, config)

	keys := []string{"not_a_flag_only_env", "not.a.key"}
	fs.VisitAll(func(f *flag.Flag) { keys = append(keys, f.Name) })
	check := func(stage string) {
		t.Helper()
		for _, k := range keys {
			if g, w := got.Get(k), want.Get(k); !reflect.DeepEqual(g, w) {
				t.Errorf("%s: %s = %#v, want %#v (as with BindPFlags)", stage, k, g, w)
			}
		}
	}
	check("startup")

	for k, w := range map[string]any{
		"internal.port":                      "7002",
		"http.server.fanout_workers":         1,
		"loopback":                           "127.0.0.2",
		"http.share_domain":                  "env.example",
		"proxy.max_idle_conns_per_host":      "77",
		"not_a_flag_only_env":                "from-env",
		"request.timeout.fileop_path_prefix": "/cfg",
		"http.direct_agent_subdomains":       "true",
		"proxy-port":                         "9443",
	} {
		if g := got.Get(k); !reflect.DeepEqual(g, w) {
			t.Errorf("%s = %#v, want %#v", k, g, w)
		}
	}

	for _, v := range []*viper.Viper{want, got} {
		v.Set("internal.port", "0")
		v.Set("http.share_domain", "")
	}
	check("after a runtime viper.Set")
	if g := got.GetString("internal.port"); g != "0" {
		t.Errorf("runtime viper.Set over a set flag: internal.port = %q, want 0", g)
	}
}

// TestDottedKeyReadDoesNotCopyTheFlagSet guards the request path: the relay
// reads dotted keys per request, and with viper.BindPFlags each such read
// copied every flag into a new map (~35 KB for the relay's flags).
func TestDottedKeyReadDoesNotCopyTheFlagSet(t *testing.T) {
	//serial: measures allocation with runtime.MemStats, which counts every goroutine's: a parallel test's would count as its own
	v := relayViper(t)

	const reads = 100
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range reads {
		_ = v.GetInt64("http.server.max_request_body_size")
	}
	runtime.ReadMemStats(&after)
	if perRead := (after.TotalAlloc - before.TotalAlloc) / reads; perRead > 1024 {
		t.Fatalf("a dotted config read allocates %d bytes, want well under 1 KiB (no copy of the flag set)", perRead)
	}
}

// The relay keeps no request or response bodies: the traffic inspector is
// the agent's (nfltr http --record), so no capture.* flag exists.
func TestNoTrafficCaptureFlags(t *testing.T) {
	t.Parallel()
	relayFlags(t).VisitAll(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "capture.") {
			t.Errorf("flag %q: the relay must not capture traffic", f.Name)
		}
	})
}

// TestKeysOneSpelling: a boolean key that turns a feature on is *.enabled,
// never *.enable, and the hosted product's keys are registered by
// The relay server, the binary that reads them, not here.
func TestKeysOneSpelling(t *testing.T) {
	t.Parallel()
	product := []string{"security.sql.", "security.session.", "security.google.", "security.users.", "mailbox.service", "ui.dev_dir"}
	relayFlags(t).VisitAll(func(f *flag.Flag) {
		if strings.HasSuffix(f.Name, ".enable") {
			t.Errorf("key %q: spell it %senabled", f.Name, strings.TrimSuffix(f.Name, "enable"))
		}
		for _, p := range product {
			if strings.HasPrefix(f.Name, p) {
				t.Errorf("key %q: a hosted-product key; the relay server registers it", f.Name)
			}
		}
	})
}

// TestCheckRenamedRefusesAnOldEnvName: TLS_ENABLE=true, ignored, would
// start the relay without TLS, so it is refused, naming the new spelling.
func TestCheckRenamedRefusesAnOldEnvName(t *testing.T) {
	t.Parallel()
	env := map[string]string{}
	lookupEnv := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	if err := checkRenamed(lookupEnv, "security.sql.enable"); err != nil {
		t.Fatalf("no old name set: %v", err)
	}
	env["TLS_ENABLE"] = "true"
	env["SECURITY_SQL_ENABLE"] = "true"
	err := checkRenamed(lookupEnv, "security.sql.enable")
	if err == nil || !strings.Contains(err.Error(), "TLS_ENABLED") || !strings.Contains(err.Error(), "SECURITY_SQL_ENABLED") {
		t.Fatalf("CheckRenamed = %v, want both old names refused", err)
	}
}

// TestAnonShareFlagDefaults are the design's share budgets ("Limits"),
// the same as anonshare.DefaultLimits.
func TestAnonShareFlagDefaults(t *testing.T) {
	t.Parallel()
	fs := relayFlags(t)
	for name, want := range map[string]string{
		"nf1.anon.share_bytes":                  "5000000000",
		"nf1.anon.share_day_bytes":              "10000000000",
		"nf1.anon.share_per_hour":               "30",
		"nf1.anon.share_failed_claims_per_hour": "30",
		"nf1.anon.share_sessions":               "400",
		"nf1.anon.share_stalled":                "100",
		"nf1.anon.share_rate":                   "0",
		"nf1.anon.app_sessions":                 "0",
		"nf1.anon.app_day_bytes":                "0",
		"nf1.anon.app_life":                     "1h0m0s",
	} {
		if f := fs.Lookup(name); f == nil || f.DefValue != want {
			t.Fatalf("%s: %v, want default %s", name, f, want)
		}
	}
}

// TestNF1ParkedDefaults: one home's phones and computers fit, all of them
// come back at once to a relay that restarted and knows none, and a network
// can take little of the class.
func TestNF1ParkedDefaults(t *testing.T) {
	t.Parallel()
	v := relayViper(t)
	class, source, prefix, fresh := v.GetInt("nf1.parked.max"), v.GetInt("nf1.parked.source_max"), v.GetInt("nf1.parked.prefix_max"), v.GetInt("nf1.parked.new_keys")
	if source < 6 {
		t.Errorf("%d places a network: two people with two phones, a tablet and three computers do not fit", source)
	}
	if fresh < source {
		t.Errorf("%d new addresses at once and %d places: after a restart the rest of a home waits for hours", fresh, source)
	}
	if source*200 > class || prefix*30 > class {
		t.Errorf("%d places a network and %d an IPv6 /48 of a class of %d: a few networks fill it", source, prefix, class)
	}
	if prefix < 2*source {
		t.Errorf("an IPv6 /48 holds %d, less than two networks of %d", prefix, source)
	}
}

// TestNF1SourceDefaults: one source address's default limits hold several
// people who each spread a share over 8 connections (one first, 7 extra),
// two of them starting at once, and stay a bound.
func TestNF1SourceDefaults(t *testing.T) {
	t.Parallel()
	v := relayViper(t)
	for key, want := range map[string]float64{
		"nf1.source_max": 16, "nf1.source_rate": 2, "nf1.source_burst": 10,
		"nf1.source_extra_max": 32, "nf1.source_extra_rate": 4, "nf1.source_extra_burst": 16,
	} {
		if got := v.GetFloat64(key); got != want {
			t.Errorf("%s defaults to %v, want %v", key, got, want)
		}
	}
	if v.GetInt("nf1.source_extra_burst") < 2*7 {
		t.Error("two shares' extra connections do not fit the burst")
	}
}

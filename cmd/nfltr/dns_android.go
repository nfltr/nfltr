// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"strings"
)

// Android has no /etc/resolv.conf, so Go's resolver asks localhost:53 and
// fails. Termux keeps one under $PREFIX/etc: resolve through its first
// nameserver when the system file is missing.
func init() {
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		return
	}
	conf := os.Getenv("PREFIX") + "/etc/resolv.conf"
	if firstNameserver(conf) == "" {
		return
	}
	var d net.Dialer
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: dialNameserver(conf, d.DialContext)}
}

// dialNameserver dials the first nameserver of conf as the file is at each
// lookup: the Android app rewrites it when the phone's network changes
// (Wi-Fi <-> mobile data), and a running nfltr follows without a restart.
func dialNameserver(conf string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		ns := firstNameserver(conf)
		if ns == "" {
			return nil, errors.New("no nameserver in " + conf)
		}
		return dial(ctx, network, net.JoinHostPort(ns, "53"))
	}
}

func firstNameserver(path string) string {
	f, err := os.Open(path) // #nosec G304 -- Termux's resolv.conf under $PREFIX
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fields := strings.Fields(sc.Text()); len(fields) >= 2 && fields[0] == "nameserver" {
			return fields[1]
		}
	}
	return ""
}

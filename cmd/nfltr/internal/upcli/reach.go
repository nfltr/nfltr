// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// How a tcp or udp service is used from another computer: the forward command
// with a local port picked from the target's, then what to open on it. The
// hosted dashboard holds the same table.

// localPortFor is the local port a forward of a service whose target
// listens on port listens on: the same one from 1024, else 8000 above it
// (80 -> 8080, 554 -> 8554, 22 -> 8022), so no root is needed; 0 when the
// target's port is unknown.
func localPortFor(port int) int {
	if port <= 0 || port > 65535 {
		return 0
	}
	if port < 1024 {
		return port + 8000
	}
	return port
}

// openHint is what to open on the forward's local port l of a service
// whose target listens on port: a browser, a video player, ssh or the
// database's client by the well-known port, else the user's own app.
func openHint(kind string, port, l int) string {
	at := "127.0.0.1:" + strconv.Itoa(l)
	if kind == "udp" {
		return "point your app at udp " + at
	}
	switch port {
	case 80, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000:
		return "open http://" + at + "/ in a browser"
	case 443, 8443:
		return "open https://" + at + "/ in a browser"
	case 554, 8554:
		return "open rtsp://" + at + "/<path> in a video player such as VLC"
	case 22:
		return "ssh -p " + strconv.Itoa(l) + " <user>@127.0.0.1"
	case 5432:
		return "psql -h 127.0.0.1 -p " + strconv.Itoa(l)
	case 3306:
		return "mysql -h 127.0.0.1 -P " + strconv.Itoa(l)
	case 6379:
		return "redis-cli -p " + strconv.Itoa(l)
	}
	return "point your app at " + at
}

// targetPort is the port of a tcp or udp service's host:port target, 0
// for none (a queue, a perf sink).
func targetPort(target string) int {
	_, p, err := net.SplitHostPort(target)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

// reachLine is a tcp or udp row's "from another computer" line: its
// forward command with the local port filled in, then what to open; ""
// for a row with no forward command or no known target port.
func reachLine(r Status) string {
	l := localPortFor(r.Port)
	if l == 0 || !strings.HasPrefix(r.Access, "nfltr forward ") || !strings.Contains(r.Access, "<local-port>") {
		return ""
	}
	return "  " + r.Service + ": " + strings.Replace(r.Access, "<local-port>", strconv.Itoa(l), 1) + ", then " + openHint(r.Type, r.Port, l)
}

// writeReach prints, after the table and a blank line, reachLine of each
// row that has one under "From another computer:".
func writeReach(out io.Writer, rows []Status) {
	var lines []string
	for _, r := range rows {
		if line := reachLine(r); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) > 0 {
		fmt.Fprintf(out, "\nFrom another computer (on this machine's own network the target is reachable directly):\n%s\n", strings.Join(lines, "\n"))
	}
}

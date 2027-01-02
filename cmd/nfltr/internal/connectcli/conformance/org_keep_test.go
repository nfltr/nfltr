// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// TestForwardKeepsItsOrgCertificate: a machine that only connects
// (nfltr forward, or nfltr up with only connect: mappings) keeps its
// organisation certificate renewed while it runs, so its e2ee sessions
// still open after the certificate it started with expired. box joined
// the organisation a certificate's life less 90 s ago (pastOrg), so its
// certificate is past its half life (due) and expires during the test;
// laptop serves the issuer (its daemon) and an e2ee echo.
func TestForwardKeepsItsOrgCertificate(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{"forward", "up"} {
		t.Run(cmd, func(t *testing.T) {
			t.Parallel() // its own relay, machines and ports
			o := orgRig{t: t, r: startRelay(t)}
			laptop := filepath.Join(t.TempDir(), "nfltr.json")
			o.login(laptop, "laptop")
			box := filepath.Join(t.TempDir(), "nfltr.json")
			boxID := o.login(box, "box")
			rootFP, recFP, laptopCode := pastOrg(t, filepath.Join(filepath.Dir(laptop), "org"), orgmachine.Dir(filepath.Dir(box)), "box", boxID, time.Now().Add(-orgpki.MachineLife+90*time.Second), "ops")
			boxPEM := filepath.Join(orgmachine.Dir(filepath.Dir(box)), orgmachine.CertFile)
			notAfter := func() time.Time {
				b, _ := os.ReadFile(boxPEM) // #nosec G304 -- the test's own file
				blk, _ := pem.Decode(b)
				if blk == nil {
					t.Fatalf("box's organisation certificate: %q", b)
				}
				c, err := x509.ParseCertificate(blk.Bytes)
				if err != nil {
					t.Fatal(err)
				}
				return c.NotAfter
			}
			first, _ := os.ReadFile(boxPEM) // #nosec G304 -- the test's own file
			expires := notAfter()
			issuerLog, _ := o.daemon("issuer", laptop)
			for deadline := time.Now().Add(time.Minute); ; time.Sleep(500 * time.Millisecond) {
				out, err := o.cmd(laptop, laptopCode, "nfltr", "org", "join", "--root", rootFP, "--recovery", recFP, "--token-file", "-").CombinedOutput()
				if err == nil {
					break
				}
				if !strings.Contains(string(out), "the relay holds none yet") || time.Now().After(deadline) {
					t.Fatalf("nfltr org join: %v\n%s\nissuer: %s", err, out, readFile(issuerLog))
				}
			}
			echoAddr := "127.0.0.1:" + strconv.Itoa(serve(t, echo).port())
			served, _ := o.background("serve-echo", laptop, "nfltr", "serve", "echo", "--forward", echoAddr, "--agent", "web", "--e2ee")

			var fwd *proc
			if cmd == "forward" {
				fwd = startProc(t, "forward", o.cmd(box, "", "nfltr", "forward", "--server", o.r.httpAddr(), "--log-format", "json", "--listen", "127.0.0.1:0", "laptop/echo"))
			} else {
				cfg := writeFile(t, t.TempDir(), "box.yaml", "connect:\n  forward: { target: laptop/echo, listen: \"127.0.0.1:0\" }\n")
				fwd = startProc(t, "up", o.cmd(box, "", "nfltr", "up", "-c", cfg, "--http-addr", "https://"+o.r.httpAddr(), "--log-format", "json"))
			}
			fwd.waitFor(t, 30*time.Second, func(string) bool { return len(fwd.events("listening")) > 0 })
			port := fwd.boundPort(t, "forward")
			if !strings.Contains(fwd.output(), "this process serves nothing") {
				t.Errorf("box's %s does not run the renew-only keeper:\n%s", cmd, fwd.output())
			}
			ping := func() error {
				c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
				if err != nil {
					return err
				}
				defer c.Close() //nolint:errcheck
				_ = stalltest.SetDeadline(c, 15*time.Second)
				if _, err := c.Write([]byte("ping\n")); err != nil {
					return err
				}
				got := make([]byte, 5)
				_, err = io.ReadFull(c, got)
				return err
			}
			for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
				err := ping()
				if err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("laptop/echo through box's %s: %v\n%s\nserve: %s\nissuer: %s", cmd, err, fwd.output(), readFile(served), readFile(issuerLog))
				}
			}
			time.Sleep(time.Until(expires.Add(5 * time.Second))) // box's first certificate expired
			if err := ping(); err != nil {
				t.Fatalf("laptop/echo through box's %s once its first organisation certificate expired (%s): %v\n%s\nserve: %s", cmd, expires, err, fwd.output(), readFile(served))
			}
			if now, _ := os.ReadFile(boxPEM); bytes.Equal(now, first) || !notAfter().After(expires) { // #nosec G304 -- the test's own file
				t.Fatalf("box's %s did not renew its organisation certificate\n%s", cmd, fwd.output())
			}
		})
	}
}

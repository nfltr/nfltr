// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// The nfltr Android app as the approver, end to end on an emulator (spec/phoneapprove ScopedOnly): the root enrols the app's
// Keystore key with --scope by the one-time link, the fingerprint the app
// shows is the one the root's machine asks about; bob's request approved
// on the phone (the screen lock unlocks the key for that one signature)
// is admitted by db-1, and revoked on the phone db-1 refuses it once it
// holds the issuer's CRL. Needs adb with one emulator running the debug
// APK and a screen lock PIN (NFLTR_APPROVE_EMULATOR_PIN); the app reaches
// the approvals API at the emulator's host loopback 10.0.2.2.

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// emulator drives the app over adb: taps by content description, types.
type emulator struct {
	t      *testing.T
	pin    string
	serial string // adb -s (connect by QR runs two); "" for adb's one device
}

func (d emulator) adb(args ...string) string {
	d.t.Helper()
	if d.serial != "" {
		args = append([]string{"-s", d.serial}, args...)
	}
	out, err := exec.Command("adb", args...).CombinedOutput()
	if err != nil {
		d.t.Fatalf("adb %q: %v %s", args, err, out)
	}
	return string(out)
}

var uiNode = regexp.MustCompile(`<node [^>]*>`)

// screen is the app's screen as uiautomator dumps it.
func (d emulator) screen() string {
	d.adb("shell", "uiautomator", "dump", "/sdcard/ui.xml")
	return d.adb("exec-out", "cat", "/sdcard/ui.xml")
}

// waitText waits until the screen holds s.
func (d emulator) waitText(s string) string {
	d.t.Helper()
	var ui string
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(time.Second) {
		if ui = d.screen(); strings.Contains(ui, s) {
			return ui
		}
	}
	d.t.Fatalf("the screen never showed %q; its texts: %q", s, regexp.MustCompile(`text="[^"]+"`).FindAllString(ui, -1))
	return ""
}

var bounds = regexp.MustCompile(`bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"`)

// tap taps the view whose content description is desc.
func (d emulator) tap(desc string) {
	d.t.Helper()
	for _, n := range uiNode.FindAllString(d.waitText(`content-desc="`+desc+`"`), -1) {
		if strings.Contains(n, `content-desc="`+desc+`"`) {
			b := bounds.FindStringSubmatch(n)
			x1, _ := strconv.Atoi(b[1])
			y1, _ := strconv.Atoi(b[2])
			x2, _ := strconv.Atoi(b[3])
			y2, _ := strconv.Atoi(b[4])
			d.adb("shell", "input", "tap", strconv.Itoa((x1+x2)/2), strconv.Itoa((y1+y2)/2))
			return
		}
	}
}

// wake unlocks the phone's screen with the PIN.
func (d emulator) wake() {
	d.t.Helper()
	d.adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
	d.adb("shell", "wm", "dismiss-keyguard")
	time.Sleep(2 * time.Second)
	if strings.Contains(d.screen(), "PIN") {
		d.adb("shell", "input", "text", d.pin)
		d.adb("shell", "input", "keyevent", "66")
		time.Sleep(2 * time.Second)
	}
}

// unlock answers the key's prompt with the screen lock's PIN.
func (d emulator) unlock() {
	d.t.Helper()
	d.waitText("nfltr approver key ") // the prompt names the act and the key; its PIN field shows no text
	time.Sleep(time.Second)
	d.adb("shell", "input", "text", d.pin)
	d.adb("shell", "input", "keyevent", "66")
}

func TestApprovalsOnTheAndroidApp(t *testing.T) {
	pin := os.Getenv("NFLTR_APPROVE_EMULATOR_PIN")
	if pin == "" {
		t.Skip("set NFLTR_APPROVE_EMULATOR_PIN (the emulator's screen lock PIN) with adb on PATH, one emulator, the nfltr Android debug APK installed")
	}
	d := emulator{t: t, pin: pin}
	h, relay := grantSetup(t)
	db := h.joinPerson(t, relay, "db-1", "")
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	h.accessOK("approvers", "db-1/web", "alice@example.com")
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 1 })
	page := httptest.NewServer(approvalsHandler(db.env, 20*time.Second)) // 127.0.0.1: the emulator's 10.0.2.2
	defer page.Close()
	api := "http://10.0.2.2:" + page.URL[strings.LastIndex(page.URL, ":")+1:]
	dm, err := orgmachine.Open(filepath.Join(db.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	d.adb("shell", "pm", "clear", "xyz.nfltr.android")
	d.wake()
	args := []string{"approvers", "--enrol", "alice@example.com", "--origin", testOrigin, "--scope", "db-1/web", "--wait", "90s"}
	var shown string
	code, out, asked := h.enrolWith(t, args, testOrigin, true, func(link string, _ []byte) {
		d.adb("shell", "am", "start", "-n", "xyz.nfltr.android/.ApproverActivity", "--es", "api", api)
		d.tap("enrol link")
		for i := 0; i < len(link); i += 20 { // Android 15's emulator loses characters of a long input text (android scripts/qa.sh)
			d.adb("shell", "input", "text", "'"+link[i:min(i+20, len(link))]+"'")
			time.Sleep(300 * time.Millisecond)
		}
		d.tap("enrol")
		ui := d.waitText("Approver key ")
		shown = regexp.MustCompile(`Approver key ([0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4})`).FindStringSubmatch(ui)[1]
	})
	if code != 0 || shown == "" || !strings.Contains(asked, shown) {
		t.Fatalf("enrol: exit %d %q; the root asked %q, the phone shows %q", code, out, asked, shown)
	}
	if _, err := dm.TakeSequenced(h.memberLines(t), h.memberCheckpoint(t)); err != nil {
		t.Fatal(err)
	}

	// Approve on the phone: db-1 admits bob.
	_, rout, _ := bob.access("request", "db-1/web", "--for", "1h")
	id := requestID.FindStringSubmatch(rout)[1]
	d.tap("refresh")
	d.tap("approve " + id)
	d.unlock()
	d.waitText("done, your issuer answered")
	at := func() time.Time { return time.Now().Add(5 * time.Second) }
	var granted []*x509.Certificate
	eventually(t, "db-1 admits bob by the phone's approval", func() (err error) { granted, err = admitsBob(t, h, bob, dm); return err })
	if g, _ := orgid.GrantOf(granted[2]); g.By != "alice@example.com" {
		t.Errorf("the grant is approved by %q", g.By)
	}

	// Revoke on the phone: db-1 refuses bob once it holds the CRL.
	d.tap("refresh")
	d.tap("revoke " + id)
	d.unlock()
	d.waitText("done, your issuer answered")
	eventually(t, "db-1 refuses the revoked grant", func() error {
		der, err := os.ReadFile(filepath.Join(h.env.dir, orgissuer.CRLFile))
		if err != nil {
			return err
		}
		if _, err := dm.TakeCRL(der, granted[1].Raw, at()); err != nil {
			return err
		}
		if _, err := dm.CheckClient(granted, []string{"web"}, at()); err == nil || !strings.Contains(err.Error(), "revoked") {
			return fmt.Errorf("db-1 on the revoked grant: %v", err)
		}
		return nil
	})
}

// admitsBob: bob's machine takes its grants, and db-1 (its log copy fresh)
// admits the chain bob's sessions to web present; that chain.
func admitsBob(t *testing.T, h, bob *harness, dm *orgmachine.Machine) ([]*x509.Certificate, error) {
	bob.access("grants")
	oid, err := orgid.Load(filepath.Join(bob.env.dir, "machine"))
	if err != nil {
		return nil, err
	}
	c, err := oid.ClientCertificate("web", "machine:db-1")(nil)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for _, der := range c.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) < 3 {
		return nil, errors.New("bob's machine holds no grant")
	}
	if _, err := dm.TakeSequenced(h.memberLines(t), h.memberCheckpoint(t)); err != nil {
		return nil, err
	}
	if _, err := dm.CheckClient(certs, []string{"web"}, time.Now().Add(5*time.Second)); err != nil {
		return nil, err
	}
	return certs, nil
}

// eventually retries f for 30 s.
func eventually(t *testing.T, what string, f func() error) {
	t.Helper()
	err := f()
	for end := time.Now().Add(30 * time.Second); err != nil && time.Now().Before(end); err = f() {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

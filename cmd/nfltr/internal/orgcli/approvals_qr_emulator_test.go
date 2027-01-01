// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// Connect by QR on two emulators
// (spec/phoneapprove ShowQr, Intro): phone A, alice's approver app, shows a
// QR; phone B's app reads it from A's screen (the emulator's camera cannot
// scan another emulator: the screenshot is handed to B's app, which decodes
// it) and makes the request command; bob's member machine (this harness:
// the in-process relay takes no phone) runs it; A shows the request as
// introduced by its QR, alice approves it there and db-1 admits bob by the
// grant (the chain to the root). The same QR again is refused; a request A
// first sees after the QR's 15 minutes (A's clock moved on) is refused
// on A with no Approve. Needs adb with two emulators running the debug APK
// with a screen lock PIN: NFLTR_QR_EMULATORS="A-serial B-serial",
// NFLTR_APPROVE_EMULATOR_PIN; A's adb may restart as root (its clock).

import (
	"html"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

var shownCommand = regexp.MustCompile(`This phone runs: nfltr (access request [^"]*)"`)

func TestConnectByQROnTwoEmulators(t *testing.T) {
	serials := strings.Fields(os.Getenv("NFLTR_QR_EMULATORS"))
	pin := os.Getenv("NFLTR_APPROVE_EMULATOR_PIN")
	if len(serials) != 2 || pin == "" {
		t.Skip(`set NFLTR_QR_EMULATORS="A-serial B-serial" and NFLTR_APPROVE_EMULATOR_PIN, two emulators with the nfltr Android debug APK`)
	}
	a, b := emulator{t: t, pin: pin, serial: serials[0]}, emulator{t: t, pin: pin, serial: serials[1]}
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

	// A: alice's approver app, enrolled for db-1/web.
	a.adb("shell", "pm", "clear", "xyz.nfltr.android")
	b.adb("shell", "pm", "clear", "xyz.nfltr.android")
	a.wake()
	args := []string{"approvers", "--enrol", "alice@example.com", "--origin", testOrigin, "--scope", "db-1/web", "--wait", "90s"}
	code, out, _ := h.enrolWith(t, args, testOrigin, true, func(link string, _ []byte) {
		a.adb("shell", "am", "start", "-n", "xyz.nfltr.android/.ApproverActivity", "--es", "api", api)
		a.tap("enrol link")
		for i := 0; i < len(link); i += 20 {
			a.adb("shell", "input", "text", "'"+link[i:min(i+20, len(link))]+"'")
			time.Sleep(300 * time.Millisecond)
		}
		a.tap("enrol")
		a.waitText("Approver key ")
	})
	if code != 0 {
		t.Fatalf("enrol: exit %d %q", code, out)
	}
	if _, err := dm.TakeSequenced(h.memberLines(t), h.memberCheckpoint(t)); err != nil {
		t.Fatal(err)
	}

	// scan: A shows a new QR, B reads A's screenshot and shows the command it runs.
	png := filepath.Join(t.TempDir(), "qr.png")
	scan := func() string {
		t.Helper()
		a.tap("refresh") // the list (and Show QR) opens once the root confirmed the key
		a.tap("show qr")
		a.waitText("It works once, until ")
		if err := os.WriteFile(png, []byte(a.adb("exec-out", "screencap", "-p")), 0o600); err != nil {
			t.Fatal(err)
		}
		b.adb("push", png, "/data/local/tmp/qr.png")
		b.adb("shell", "run-as", "xyz.nfltr.android", "mkdir", "-p", "files")
		b.adb("shell", "run-as", "xyz.nfltr.android", "cp", "/data/local/tmp/qr.png", "files/qr.png")
		b.adb("shell", "am", "start", "-S", "-n", "xyz.nfltr.android/.ScanActivity", "--es", "qr_image", "/data/data/xyz.nfltr.android/files/qr.png")
		b.waitText("QR of approver key ")
		b.tap("service")
		b.adb("shell", "input", "text", "db-1/web")
		b.tap("ask")
		m := shownCommand.FindStringSubmatch(html.UnescapeString(b.waitText("This phone runs: nfltr ")))
		a.tap("qr done")
		return m[1]
	}
	request := func(cmd string) (int, string, string) {
		f := strings.Fields(cmd) // access request db-1/web --for 1h --qr QR (the QR has no space)
		return bob.access(f[1:]...)
	}

	// The QR introduces bob's request; alice approves it on A; db-1 admits bob.
	cmd := scan()
	if !strings.Contains(cmd, "--qr nfltr-intro:v1?") {
		t.Fatalf("B's command: %q", cmd)
	}
	code, out, errs := request(cmd)
	if code != 0 {
		t.Fatalf("bob's request: %d %s", code, errs)
	}
	id := requestID.FindStringSubmatch(out)[1]
	a.tap("refresh")
	a.waitText("Introduced by your QR shown at ")
	a.tap("approve " + id)
	a.unlock()
	a.waitText("done, your issuer answered")
	eventually(t, "db-1 admits bob by the approval of the QR's request", func() error { _, err := admitsBob(t, h, bob, dm); return err })

	// The same QR again: refused, naming the next step.
	if code, _, errs := request(cmd); code == 0 || !strings.Contains(errs, "ask the approver to show a new one") {
		t.Fatalf("the QR used again: %d %s", code, errs)
	}

	// A request A first sees after its QR's 15 minutes: refused on A, no Approve.
	cmd = scan()
	if code, out, errs = request(cmd); code != 0 {
		t.Fatalf("bob's second request: %d %s", code, errs)
	}
	late := requestID.FindStringSubmatch(out)[1]
	a.adb("root")
	a.adb("wait-for-device")
	a.adb("shell", "settings", "put", "global", "auto_time", "0")
	a.adb("shell", "date", "@"+strconv.FormatInt(time.Now().Add(16*time.Minute).Unix(), 10))
	defer a.adb("shell", "settings", "put", "global", "auto_time", "1")
	a.tap("refresh")
	ui := a.waitText("Refused: your QR ended at ")
	if strings.Contains(ui, `content-desc="approve `+late+`"`) {
		t.Fatal("A offers Approve on a request that came after its QR's 15 minutes")
	}
}

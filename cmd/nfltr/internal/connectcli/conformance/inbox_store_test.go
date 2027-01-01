// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/adapters/s3/s3test"
)

// keysOf writes id and secret where m's service looks for a bucket's keys.
func (m *inboxMachine) keysOf(t *testing.T, id, secret string) {
	t.Helper()
	d := filepath.Join(m.home, ".aws")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "credentials"), []byte("[default]\naws_access_key_id = "+id+"\naws_secret_access_key = "+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// pid is m's service's.
func (m *inboxMachine) pid(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(m.config), "fake-daemon.pid"))
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n <= 0 {
		t.Fatalf("the service's pid: %q, %v", b, err)
	}
	return n
}

// folderOf is where the one item done with this name is in the bucket.
func (m *inboxMachine) folderOf(t *testing.T, name string) string {
	t.Helper()
	out, _ := m.ok(t, "inbox", "--json")
	var es []struct{ Name, Status, Folder string }
	if err := json.Unmarshal([]byte(out), &es); err != nil {
		t.Fatal(err)
	}
	folder := ""
	for _, e := range es {
		if e.Name == name && e.Status == "done" {
			if folder != "" {
				t.Fatalf("%s is listed twice: %s", name, out)
			}
			folder = path.Base(e.Folder)
		}
	}
	if folder == "" {
		t.Fatalf("%s is not listed: %s\nits service:\n%s", name, out, m.log())
	}
	return folder
}

// TestInboxStoreSurvivesKills: the inbox's process is killed at each kind of
// request to the bucket, before and after its effect. The same nfltr cp then
// goes on, and there is one whole file in the bucket and one item in the list.
func TestInboxStoreSurvivesKills(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	store := s3test.New(t, "files")
	r := startNF1Relay(t, "NF1_SOURCE_MAX=0", "NF1_SOURCE_RATE=0", "NF1_OPEN_RATE=0")
	cli, nas := newInboxMachine(t, r, "cli", "db"), newInboxMachine(t, r, "web", "web", "db")
	if code, _, errb := nas.run("inbox", "on", "--store", "s3://files/in", "--endpoint", store.URL); code != 1 || !strings.Contains(errb, "there are no keys for the bucket") {
		t.Fatalf("with no keys: exit %d\n%s", code, errb)
	}
	nas.keysOf(t, s3test.KeyID, s3test.Secret)
	out, errb := nas.ok(t, "inbox", "on", "--store", "s3://files/in", "--endpoint", store.URL)
	if !strings.Contains(out, "Inbox on: web/inbox receives nfltr cp transfers into s3://files/in,") {
		t.Fatalf("on: %s%s", out, errb)
	}
	src := t.TempDir()
	for i, c := range []struct {
		op    string
		after int  // so many requests of it
		lost  bool // the request has its effect
	}{{"Begin", 1, true}, {"Part", 2, false}, {"Part", 3, true}, {"Complete", 1, false}, {"Complete", 1, true}, {"Head", 1, true}} {
		name := fmt.Sprintf("file%d.bin", i)
		file := randomFile(t, src, name, 40<<20)
		var once sync.Once
		n, killed := 0, make(chan struct{})
		pid := nas.pid(t)
		store.OnRequest(func(op, key string) *s3test.Fault {
			if op != c.op || !strings.HasSuffix(key, name) {
				return nil
			}
			if n++; n != c.after {
				return nil
			}
			p, err := os.FindProcess(pid)
			if err == nil {
				err = p.Kill()
			}
			if err != nil {
				t.Error(err)
			}
			once.Do(func() { close(killed) })
			return &s3test.Fault{Cut: !c.lost, Lost: c.lost}
		})
		began := time.Now()
		restarted := make(chan struct{})
		go func() {
			defer close(restarted)
			select {
			case <-killed:
			case <-t.Context().Done():
				return
			}
			nas.stop(t)
			if code, out, errb := ran(nas.cmd("daemon", "install")); code != 0 {
				t.Errorf("start the service again: exit %d\n%s%s", code, out, errb)
			}
		}()
		code, errb := 1, ""
		for deadline := time.Now().Add(90 * time.Second); code != 0 && time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) { //realclock: real nfltr and relay processes
			code, _, errb = cli.run("cp", "--server", r.httpAddr(), file, "web/inbox")
		}
		if code != 0 {
			t.Fatalf("%+v: the cp did not end: exit %d\n%s\nthe inbox:\n%s", c, code, errb, nas.log())
		}
		select {
		case <-killed:
			<-restarted
		default:
			t.Fatalf("%+v: nothing was killed", c)
		}
		folder := nas.folderOf(t, name)
		copies := 0
		for k, b := range store.Files() {
			if !strings.HasSuffix(k, "/"+name) {
				continue
			}
			copies++
			got := filepath.Join(t.TempDir(), "got")
			if err := os.WriteFile(got, b, 0o600); err != nil {
				t.Fatal(err)
			}
			if k != "in/"+folder+"/"+name || sha256File(t, got) != sha256File(t, file) {
				t.Errorf("%+v: %s, %d bytes, is not the file, or not where the list says (%s)", c, k, len(b), folder)
			}
		}
		if copies != 1 || store.Under() != 0 {
			t.Errorf("%+v: %d copies and %d uploads in the bucket, want 1 and 0", c, copies, store.Under())
		}
		t.Logf("killed at %+v: whole after %s", c, time.Since(began).Round(100*time.Millisecond))
	}
	// The keys are in no log, list or file of nfltr's.
	list, _ := nas.ok(t, "inbox")
	conf, _ := os.ReadFile(nas.config)
	logs, _ := os.ReadFile(filepath.Join(filepath.Dir(nas.config), "daemon.log"))
	for where, s := range map[string]string{"the list": list, "the config": string(conf), "the service's log": string(logs), "inbox on": out + errb} {
		if strings.Contains(s, s3test.KeyID) || strings.Contains(s, s3test.Secret) {
			t.Errorf("a key is in %s", where)
		}
	}
	t.Logf("nfltr inbox:\n%s", list)
}

// inboxMemory is the most that nfltr up takes with an inbox in a bucket and
// four senders at once, whatever the files' size.
const inboxMemory = 300 << 20

// TestInboxStoreMemory: four senders at once, and a store slower than they are,
// while two links to a file in it are read, each ahead as far as it may.
// The files are smaller than the design's (1 GiB each) and together over twice
// the bound; NFLTR_TEST_INBOX_MIB sets their size, NFLTR_TEST_INBOX_SENDERS their
// number, and with NFLTR_TEST_INBOX_DIR it is an inbox in a directory.
func TestInboxStoreMemory(t *testing.T) {
	//serial: measures one process's memory and sends 1 GiB four times
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	mib := 160
	if n, err := strconv.Atoi(os.Getenv("NFLTR_TEST_INBOX_MIB")); err == nil {
		mib = n
	}
	store := s3test.New(t, "files")
	at, bucket, id, secret := store.URL, "files", s3test.KeyID, s3test.Secret
	if e := os.Getenv("NFLTR_TEST_S3_ENDPOINT"); e != "" {
		at, bucket, id, secret = e, os.Getenv("NFLTR_TEST_S3_BUCKET"), os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY")
	}
	r := startNF1Relay(t, "NF1_SOURCE_MAX=0", "NF1_SOURCE_RATE=0", "NF1_OPEN_RATE=0")
	cli, nas := newInboxMachine(t, r, "cli", "db"), newInboxMachine(t, r, "web", "web", "db")
	nas.keysOf(t, id, secret)
	if os.Getenv("NFLTR_TEST_INBOX_DIR") != "" { // to compare
		nas.ok(t, "inbox", "on", "--dir", t.TempDir())
	} else {
		nas.ok(t, "inbox", "on", "--store", "s3://"+bucket+"/memory", "--endpoint", at, "--links", "--link-from", "machine")
	}
	store.OnRequest(func(op, _ string) *s3test.Fault {
		switch op {
		case "Part":
			return &s3test.Fault{Late: 20 * time.Millisecond}
		case "Get": // the buffers are full for as long as anybody sends
			return &s3test.Fault{Late: 20 * time.Millisecond, Rate: 2 << 20}
		}
		return nil
	})
	src := t.TempDir()
	randomFile(t, src, "up", 1)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) { //realclock: real nfltr and relay processes
		code, _, errb := cli.run("cp", "--server", r.httpAddr(), filepath.Join(src, "up"), "web/inbox")
		if code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the inbox does not serve: %s\n%s", errb, nas.log())
		}
	}
	var link string
	if os.Getenv("NFLTR_TEST_INBOX_DIR") == "" {
		code, out, errb := cli.run("cp", "--server", r.httpAddr(), "--link", randomFile(t, src, "read.bin", 48<<20), "web/inbox")
		if link = strings.TrimSpace(out); code != 0 || link == "" {
			t.Fatalf("exit %d\n%s\n%s", code, errb, nas.log())
		}
	}
	store.Light()
	idle := peakRSS(t, nas.pid(t))
	began := time.Now()
	var all sync.WaitGroup
	for i := range 2 {
		dir := t.TempDir()
		all.Go(func() {
			if link == "" {
				return
			}
			c := exec.CommandContext(t.Context(), r.bin, "receive", "--yes", "--to", dir) // #nosec G204 -- the test's own binary
			for _, kv := range r.env("NFLTR_CONFIG="+filepath.Join(dir, ".device", "config.json"), "HOME="+dir) {
				if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
					c.Env = append(c.Env, kv)
				}
			}
			c.Stdin = strings.NewReader(link + "\n")
			if out, err := c.CombinedOutput(); err != nil {
				t.Errorf("reader %d: %v\n%s\n%s", i, err, out, nas.log())
			}
		})
	}
	senders := 4
	if n, err := strconv.Atoi(os.Getenv("NFLTR_TEST_INBOX_SENDERS")); err == nil {
		senders = n
	}
	for i := range senders {
		file := randomFile(t, src, fmt.Sprintf("big%d.bin", i), mib<<20)
		all.Go(func() {
			if code, _, errb := cli.run("cp", "--server", r.httpAddr(), file, "web/inbox"); code != 0 {
				t.Errorf("exit %d\n%s\n%s", code, errb, nas.log())
			}
		})
	}
	all.Wait()
	peak := peakRSS(t, nas.pid(t))
	t.Logf("nfltr up: %d MiB before, %d MiB at most with %d senders of %d MiB and two readers, in %s", idle>>20, peak>>20, senders, mib, time.Since(began).Round(time.Second))
	if peak > inboxMemory {
		t.Errorf("nfltr up took %d MiB, more than its bound of %d", peak>>20, inboxMemory>>20)
	}
	if s := store.Sizes(); os.Getenv("NFLTR_TEST_S3_ENDPOINT")+os.Getenv("NFLTR_TEST_INBOX_DIR") == "" && len(s) != senders+2 {
		t.Errorf("the bucket has %v", s)
	}
}

// peakRSS is the most memory that process pid had resident.
func peakRSS(t *testing.T, pid int) int {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	for l := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(l, "VmHWM:"); ok {
			kib, _ := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")))
			return kib << 10
		}
	}
	t.Fatal("no VmHWM")
	return 0
}

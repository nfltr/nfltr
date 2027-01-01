// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

// The conformance suite runs its processes as Unix processes (newRelay
// skips on Windows); this file reads Unix rusage and block counts.

package conformance

import (
	"bytes"
	crand "crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// TestToolParity is the tool parity gate:
// nfltr cp and pipe are never weaker than nfltr-send and
// nfltr-pipe. One private relay; every cell runs against nfltr (organisation
// mode) and against the standalone tool (built from the modules go.mod
// pins, nfltrtestbin.Standalone; or NFLTR_SEND_BIN, NFLTR_PIPE_BIN),
// timed cells interleaved, medians compared. It fails on a feature
// nfltr lacks, a sender's RSS over the tool's, and, only as the benchmark
// (TOOL_PARITY_BENCH=1, make bench-tool-parity: alone on an idle runner),
// a median slower beyond the runs' own spread. In make test the timed
// cells are reported, not judged: beside make ci's other
// jobs a 0.15 s cell's neighbours moved it by more than any gap it
// measures (743837bc5: 0.247 vs 0.151 s on a commit that touched no cp).
// TOOL_PARITY_OUT=<file> keeps the matrix (markdown).
func TestToolParity(t *testing.T) {
	sendBin, pipeBin := os.Getenv("NFLTR_SEND_BIN"), os.Getenv("NFLTR_PIPE_BIN")
	if sendBin == "" || pipeBin == "" {
		sendBin, pipeBin = nfltrtestbin.Standalone(t)
	}
	bench := os.Getenv("TOOL_PARITY_BENCH") == "1"
	rounds := 5
	if n, err := strconv.Atoi(os.Getenv("TOOL_PARITY_ROUNDS")); err == nil && n > 0 {
		rounds = n
	}
	// The per-source caps on connections with no credential off: every
	// tool receive and dial, and nfltr's on an address, come from 127.0.0.1
	// (a capped one read as "too many connections from this address").
	r := startNF1Relay(t, "NF1_ANON_ENABLED=true", "NF1_SOURCE_MAX=0", "NF1_SOURCE_RATE=0", "NF1_OPEN_RATE=0")
	web, cli := r.as(t, "web", "web"), r.as(t, "cli", "db")
	grpc := "127.0.0.1:" + strconv.Itoa(r.port)
	relayArgs := []string{"--relay", grpc}
	toolMachine := r.machineEnv(t, "tool")
	tool := func(env []string, bin string, args ...string) *exec.Cmd {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(append(os.Environ(), relaytrust.PinEnv+"="+r.pin), env...)
		return cmd
	}
	inbox := t.TempDir()
	serveCat := func(name string, stdin io.Reader, args ...string) *proc {
		cmd := web.nfltr(append([]string{"serve", name, "--agent", name, "--e2ee", "--server", grpc}, args...)...)
		cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr())
		cmd.Stdin = stdin
		p := startProc(t, "serve "+name, cmd)
		p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, name+"/"+name) })
		return p
	}
	serveCat("inbox", nil, "--recv", inbox)
	// serveAddr serves name under a capability address (no organisation:
	// the same work nfltr-send and nfltr-pipe do) and returns its file.
	serveAddr := func(name string, stdin io.Reader, args ...string) (*proc, string, error) {
		cmd := web.nfltr(append([]string{"serve", name, "--agent", name, "--address", "--server", grpc}, args...)...)
		cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr())
		cmd.Stdin = stdin
		p := startProc(t, "serve "+name, cmd)
		addr, err := nf1Address(t, p)
		return p, addr, err
	}
	addrInbox := t.TempDir()
	// --direct on, as nfltr-send's and nfltr-pipe's own default: an address
	// served with an account is relayed only unless it says so, and the
	// direct=on [address] cells would time nfltr's relay against the
	// tool's direct path.
	var addrInboxAddr string
	step(t, func() (err error) {
		_, addrInboxAddr, err = serveAddr("ainbox", nil, "--recv", addrInbox, "--direct=on")
		return err
	})
	// The cut and changed-source cells watch what lands: a directory each.
	cutbox, chgbox := t.TempDir(), t.TempDir()
	serveCat("cutbox", nil, "--recv", cutbox)
	serveCat("chgbox", nil, "--recv", chgbox)

	m := &matrix{bench: bench}
	src := t.TempDir()
	const size = 64 << 20
	big := randomFile(t, src, "big.bin", size)
	n := 0
	fresh := func(from string) string { // a fresh name per run: a hard link
		n++
		p := filepath.Join(src, fmt.Sprintf("f%d-%s", n, filepath.Base(from)))
		if err := os.Link(from, p); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// cp: one file, relayed and direct; seconds from the command to the
	// file in place (the tool: its sender's start, which hashes the file
	// first, to its receiver's exit).
	// Each try sends a fresh name: a second one of the same would resume.
	nfltrCp := func(direct, from string) (sec float64, p *proc) {
		step(t, func() error {
			file, start := fresh(from), time.Now()
			p = startProc(t, "cp --direct="+direct, cli.nfltr("cp", "--server", r.httpAddr(), "--direct="+direct, file, "web/inbox"))
			if err := p.ended(t, 5*time.Minute); err != nil {
				return err
			}
			sec = time.Since(start).Seconds()
			sameFile(t, file, filepath.Join(inbox, filepath.Base(file)))
			return nil
		})
		return sec, p
	}
	nfltrCpAddr := func(direct, from string) (sec float64) {
		step(t, func() error {
			file, start := fresh(from), time.Now()
			p := startProc(t, "cp --address-file --direct="+direct, cli.nfltr("cp", "--server", r.httpAddr(), "--direct="+direct, "--address-file", addrInboxAddr, file))
			if err := p.ended(t, 5*time.Minute); err != nil {
				return err
			}
			sec = time.Since(start).Seconds()
			sameFile(t, file, filepath.Join(addrInbox, filepath.Base(file)))
			return nil
		})
		return sec
	}
	toolSend := func(direct, file string) (sec float64, s *proc) {
		step(t, func() error {
			to := t.TempDir()
			start := time.Now()
			s = startProc(t, "nfltr-send send", tool(toolMachine, sendBin, append(append([]string{"send", "--once"}, relayArgs...), file)...))
			addr, err := nf1Address(t, s)
			if err != nil {
				return err
			}
			rp := startProc(t, "nfltr-send receive --direct "+direct, tool([]string{noCert(t)}, sendBin, "receive", "--direct", direct, "--json", "--to", to, "--address-file", addr))
			if err := rp.ended(t, 5*time.Minute); err != nil {
				return fmt.Errorf("%w\nsender:\n%s", err, tail(s.output(), 20))
			}
			sec = time.Since(start).Seconds()
			sameFile(t, file, filepath.Join(to, filepath.Base(file)))
			_ = s.exitCode(t, 30*time.Second)
			return nil
		})
		return sec, s
	}
	for i := 0; i < rounds; i++ {
		m.sampleLoad()
		for _, direct := range []string{"off", "on"} {
			cell := "cp 64 MiB, direct=" + direct
			sec, s := toolSend(direct, fresh(big))
			m.time(cell+" [address] (s)", "tool", sec)
			m.time(cell+" [org] (s)", "tool", sec)
			m.time("cp sender max RSS, direct="+direct+" (MiB)", "tool", maxRSS(s))
			m.time(cell+" [address] (s)", "nfltr", nfltrCpAddr(direct, big))
			sec, p := nfltrCp(direct, big)
			m.time(cell+" [org] (s)", "nfltr", sec)
			m.time("cp sender max RSS, direct="+direct+" (MiB)", "nfltr", maxRSS(p))
		}
	}

	// cp of a tree: 1000 files of 4 KiB, relayed.
	tree := filepath.Join(src, "tree")
	for i := range 1000 {
		randomFile(t, filepath.Join(tree, strconv.Itoa(i%10)), strconv.Itoa(i), 4<<10)
	}
	for i := 0; i < rounds; i++ {
		m.sampleLoad()
		d := filepath.Join(src, fmt.Sprintf("tree%d", i))
		if err := os.CopyFS(d, os.DirFS(tree)); err != nil {
			t.Fatal(err)
		}
		sec, _ := toolSend("off", d)
		m.time("cp 1000 x 4 KiB, relayed [org] (s)", "tool", sec)
		tries := 0
		step(t, func() error {
			tries++
			d2 := fmt.Sprintf("%sc%d", d, tries)
			if err := os.CopyFS(d2, os.DirFS(tree)); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			p := startProc(t, "cp tree", cli.nfltr("cp", "--server", r.httpAddr(), "--direct=off", d2, "web/inbox"))
			err := p.ended(t, 5*time.Minute)
			sec = time.Since(start).Seconds()
			return err
		})
		m.time("cp 1000 x 4 KiB, relayed [org] (s)", "nfltr", sec)
	}

	// cp of a tree larger than one 16 MiB manifest frame (send
	// docs/manifest.md; before it both failed on the frame):
	// 60,000 empty files at 230-character paths, a 21 MiB manifest,
	// relayed, once each; every file lands.
	{
		const files = 60_000
		long := strings.Repeat("d", 220)
		d := filepath.Join(src, "many", long)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := range files {
			if err := os.WriteFile(filepath.Join(d, fmt.Sprintf("f%06d", i)), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		landed := func(dir string) bool {
			es, err := os.ReadDir(filepath.Join(dir, "many", long))
			return err == nil && len(es) == files
		}
		cell := "cp a tree of 60,000 files, more than one manifest frame"
		many := func(impl string, dir func() string, run func(to string) (*proc, error)) {
			var ok bool
			var note string
			_ = stalltest.Try(t, func() error { // a failure is the cell's, below
				to := dir()
				p, err := run(to)
				if err == nil {
					err = p.ended(t, 10*time.Minute)
					note = "exit " + strconv.Itoa(p.cmd.ProcessState.ExitCode())
				} else {
					note = "no address"
				}
				ok = err == nil && landed(to)
				return err
			})
			m.feature(cell, impl, ok)
			m.note(cell, impl, note)
		}
		many("tool", t.TempDir, func(to string) (*proc, error) {
			s := startProc(t, "nfltr-send send many", tool(toolMachine, sendBin, append(append([]string{"send", "--once"}, relayArgs...), filepath.Join(src, "many"))...))
			addr, err := nf1Address(t, s)
			if err != nil {
				return nil, err
			}
			return startProc(t, "nfltr-send receive many", tool([]string{noCert(t)}, sendBin, "receive", "--direct", "off", "--to", to, "--address-file", addr)), nil
		})
		many("nfltr", func() string { return inbox }, func(string) (*proc, error) {
			return startProc(t, "cp many", cli.nfltr("cp", "--server", r.httpAddr(), "--direct=off", filepath.Join(src, "many"), "web/inbox")), nil
		})
	}

	// mtime: a file's modification time lands with it.
	{
		f := randomFile(t, filepath.Join(src, "old"), "old.txt", 1000)
		when := time.Date(2021, 1, 2, 3, 4, 5, 0, time.UTC)
		if err := os.Chtimes(f, when, when); err != nil {
			t.Fatal(err)
		}
		var to string
		step(t, func() error {
			to = t.TempDir()
			s := startProc(t, "nfltr-send send", tool(toolMachine, sendBin, append(append([]string{"send", "--once"}, relayArgs...), f)...))
			addr, err := nf1Address(t, s)
			if err != nil {
				return err
			}
			return startProc(t, "receive old.txt", tool([]string{noCert(t)}, sendBin, "receive", "--direct", "off", "--to", to, "--address-file", addr)).ended(t, time.Minute)
		})
		m.feature("cp keeps the file's mtime", "tool", mtimeIs(filepath.Join(to, "old.txt"), when))
		step(t, func() error {
			return startProc(t, "cp old.txt", cli.nfltr("cp", "--server", r.httpAddr(), f, "web/inbox")).ended(t, time.Minute)
		})
		m.feature("cp keeps the file's mtime", "nfltr", mtimeIs(filepath.Join(inbox, "old.txt"), when))
	}

	// Resume: the dialling end killed (SIGKILL) once a third arrived; the
	// next run of the same command moves less than the rest twice over.
	const cutSize = 256 << 20
	cutSrc := randomFile(t, src, "cut.bin", cutSize)
	{
		var to string
		var rp *proc
		f := fresh(cutSrc)
		step(t, func() error { // each try from nothing: what the second run moves is judged
			to = t.TempDir()
			s := startProc(t, "nfltr-send send", tool(toolMachine, sendBin, append(append([]string{"send", "--once"}, relayArgs...), f)...))
			addr, err := nf1Address(t, s)
			if err != nil {
				return err
			}
			recv := func() *proc {
				return startProc(t, "nfltr-send receive", tool([]string{noCert(t)}, sendBin, "receive", "--direct", "off", "--connections", "1", "--json", "--to", to, "--address-file", addr))
			}
			if err := killAt(recv(), to, cutSize/3); err != nil {
				return err
			}
			rp = recv()
			return rp.ended(t, 5*time.Minute)
		})
		sameFile(t, f, filepath.Join(to, filepath.Base(f)))
		var res struct {
			Written int64 `json:"written"`
		}
		for l := range strings.Lines(rp.output()) {
			if strings.HasPrefix(l, "{") {
				_ = json.Unmarshal([]byte(l), &res)
			}
		}
		m.feature("cp resumes after a cut (second run moves < 80 %)", "tool", res.Written < cutSize*8/10)
		m.note("cp resumes after a cut (second run moves < 80 %)", "tool", fmt.Sprintf("%d MiB written", res.Written>>20))
	}
	{
		var p *proc
		step(t, func() error {
			f, had := fresh(cutSrc), dirWritten(cutbox)
			cp := func() *proc {
				return startProc(t, "cp cut", cli.nfltr("cp", "--server", r.httpAddr(), "--direct=off", f, "web/cutbox"))
			}
			if err := killAt(cp(), cutbox, had+cutSize/3); err != nil {
				return err
			}
			p = cp()
			if err := p.ended(t, 5*time.Minute); err != nil {
				return err
			}
			sameFile(t, f, filepath.Join(cutbox, filepath.Base(f)))
			return nil
		})
		out := int64(-1)
		if c := p.events("close"); len(c) == 1 && c[0].BytesOut != nil {
			out = *c[0].BytesOut
		}
		m.feature("cp resumes after a cut (second run moves < 80 %)", "nfltr", out >= 0 && out < cutSize*8/10)
		m.note("cp resumes after a cut (second run moves < 80 %)", "nfltr", fmt.Sprintf("%d MiB sent", out>>20))
	}

	// Parallel sessions: the transfer on more than one session at once.
	{
		_, sp := toolSend("off", fresh(cutSrc))
		// The sender's last line: "sent 1 file, N bytes (M this session)":
		// M < N when other sessions carried the rest at once.
		mm := regexp.MustCompile(`, (\d+) bytes \((\d+) this session\)`).FindStringSubmatch(sp.output())
		m.feature("cp on parallel sessions", "tool", mm != nil && mm[1] != mm[2])
		_, p := nfltrCp("off", cutSrc)
		m.feature("cp on parallel sessions", "nfltr", len(p.events("open")) > 1)
	}

	// A source changed while it is sent never lands as a mix of the two.
	{
		check := func(impl, landed, f string, old []byte) {
			b, err := os.ReadFile(landed)
			now, _ := os.ReadFile(f)
			ok := err != nil || bytes.Equal(b, old) || bytes.Equal(b, now)
			m.feature("cp never lands a source changed mid-transfer as a mix", impl, ok)
		}
		change := func(f string) {
			fh, err := os.OpenFile(f, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = fh.WriteAt(bytes.Repeat([]byte{0xAA}, 1<<20), cutSize-(1<<20))
			_ = fh.Close()
		}
		f := randomFile(t, filepath.Join(src, "chg1"), "chg.bin", cutSize)
		old, _ := os.ReadFile(f)
		var to string
		var p *proc
		step(t, func() error {
			to = t.TempDir()
			s := startProc(t, "nfltr-send send", tool(toolMachine, sendBin, append(append([]string{"send", "--once"}, relayArgs...), f)...))
			addr, err := nf1Address(t, s)
			if err != nil {
				return err
			}
			p = startProc(t, "nfltr-send receive", tool([]string{noCert(t)}, sendBin, "receive", "--direct", "off", "--connections", "1", "--tries", "1", "--to", to, "--address-file", addr))
			return waitBytes(p, to, cutSize/4)
		})
		change(f)
		_ = p.exitCode(t, 5*time.Minute)
		check("tool", filepath.Join(to, "chg.bin"), f, old)
		f = randomFile(t, filepath.Join(src, "chg2"), "chg.bin", cutSize)
		old, _ = os.ReadFile(f)
		step(t, func() error { // a next try resumes: still short of the change, at the file's end
			p = startProc(t, "cp chg", cli.nfltr("cp", "--server", r.httpAddr(), "--direct=off", f, "web/chgbox"))
			return waitBytes(p, chgbox, cutSize/4)
		})
		change(f)
		_ = p.exitCode(t, 5*time.Minute)
		check("nfltr", filepath.Join(chgbox, "chg.bin"), f, old)
	}

	// pipe: 64 MiB from the serving end to the dialling end's stdout;
	// seconds and the first byte's time from the dial's start.
	nfltrServes := 0
	// The serving end logs its open line's cost (VERBOSE: the agent's
	// debug log), the one cost an [org] first byte is allowed.
	nfltrPipe := func(direct string, in io.Reader) (*proc, *firstByte, *proc) {
		nfltrServes++
		name := "pp" + strconv.Itoa(nfltrServes)
		cmd := web.nfltr("serve", name, "--agent", name, "--e2ee", "--server", grpc)
		cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), "VERBOSE=1")
		cmd.Stdin = in
		serving := startProc(t, "serve "+name, cmd)
		serving.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, name+"/"+name) })
		fb := newFirstByte()
		cmd = cli.dial("web/"+name, "--direct="+direct)
		cmd.Stdin = strings.NewReader("")
		cmd.Stdout = fb
		return startProc(t, "pipe", cmd), fb, serving
	}
	toolPipe := func(direct string, in io.Reader) (*proc, *firstByte, *proc, error) {
		lc := tool(toolMachine, pipeBin, append([]string{"listen"}, relayArgs...)...)
		lc.Stdin = in
		l := startProc(t, "nfltr-pipe listen", lc)
		addr, err := nf1Address(t, l)
		if err != nil {
			return nil, nil, nil, err
		}
		fb := newFirstByte()
		dc := tool([]string{noCert(t)}, pipeBin, "dial", "--direct", direct, "--address-file", addr)
		dc.Stdin = strings.NewReader("")
		dc.Stdout = fb
		return startProc(t, "nfltr-pipe dial", dc), fb, l, nil
	}
	nfltrPipeAddr := func(direct string, in io.Reader) (*proc, *firstByte, error) {
		nfltrServes++
		_, addr, err := serveAddr("pa"+strconv.Itoa(nfltrServes), in, "--direct="+direct)
		if err != nil {
			return nil, nil, err
		}
		fb := newFirstByte()
		cmd := cli.dial("--address-file", addr, "--direct="+direct)
		cmd.Stdin = strings.NewReader("")
		cmd.Stdout = fb
		return startProc(t, "pipe address", cmd), fb, nil
	}
	for i := 0; i < rounds; i++ {
		m.sampleLoad()
		for _, direct := range []string{"off", "on"} {
			cell := "pipe 64 MiB, direct=" + direct
			for _, impl := range []string{"tool", "nfltr", "nfltr-address"} {
				var p, serving *proc
				var fb *firstByte
				step(t, func() error {
					f, err := os.Open(big)
					if err != nil {
						t.Fatal(err)
					}
					defer f.Close() //nolint:errcheck
					switch impl {
					case "tool":
						p, fb, _, err = toolPipe(direct, f)
					case "nfltr":
						p, fb, serving = nfltrPipe(direct, f)
					default:
						p, fb, err = nfltrPipeAddr(direct, f)
					}
					if err != nil {
						return err
					}
					if err := p.ended(t, 5*time.Minute); err != nil || fb.n != size {
						return fmt.Errorf("%s %s: %d of %d bytes: %v", impl, cell, fb.n, size, err)
					}
					return nil
				})
				total, first := fb.last.Sub(fb.start).Seconds(), fb.first.Sub(fb.start).Seconds()
				switch impl {
				case "tool":
					for _, mode := range []string{" [org]", " [address]"} {
						m.time(cell+mode+" (s)", "tool", total)
						m.time(cell+mode+" first byte (s)", "tool", first)
						m.time(cell+mode+" after the first byte (s)", "tool", total-first)
					}
				case "nfltr":
					m.time(cell+" [org] (s)", "nfltr", total)
					m.time(cell+" [org] first byte (s)", "nfltr", first)
					m.allow(cell+" [org] first byte (s)", openLineCost(t, serving))
					m.time(cell+" [org] after the first byte (s)", "nfltr", total-first)
				default:
					m.time(cell+" [address] (s)", "nfltr", total)
					m.time(cell+" [address] first byte (s)", "nfltr", first)
					m.time(cell+" [address] after the first byte (s)", "nfltr", total-first)
				}
			}
		}
	}

	// Half close: the dialling end's stdin ends first; the serving end
	// still sends after it read that end, and both exit 0.
	{
		half := func(impl string) bool {
			return stalltest.Try(t, func() (err error) {
				pr, pw := io.Pipe()
				defer pr.Close() //nolint:errcheck
				var p *proc
				var fb *firstByte
				if impl == "tool" {
					p, fb, _, err = toolPipe("off", pr)
				} else {
					p, fb, _ = nfltrPipe("off", pr)
				}
				if err != nil {
					return err
				}
				time.Sleep(time.Second)
				go func() { // ends with pr when the serving end is gone
					_, _ = pw.Write([]byte("after"))
					_ = pw.Close()
				}()
				if err := p.ended(t, time.Minute); err != nil || fb.n != 5 {
					return fmt.Errorf("%d of 5 bytes: %v", fb.n, err)
				}
				return nil
			}) == nil
		}
		m.feature("pipe half close: the other direction goes on", "tool", half("tool"))
		m.feature("pipe half close: the other direction goes on", "nfltr", half("nfltr"))
	}

	// The serving end killed (SIGKILL) mid-stream: the dialling end exits
	// non-zero (reset) within 30 s, never 0.
	{
		killed := func(impl string) (bool, string) {
			pr, pw := io.Pipe()
			go func() { // a stream that never ends
				b := make([]byte, 32<<10)
				for {
					if _, err := pw.Write(b); err != nil {
						return
					}
				}
			}()
			var p, l *proc
			var fb *firstByte
			if impl == "tool" {
				step(t, func() (err error) {
					p, fb, l, err = toolPipe("off", pr)
					return err
				})
			} else {
				nfltrServes++
				name := "pp" + strconv.Itoa(nfltrServes)
				l = serveCat(name, pr)
				fb = newFirstByte()
				cmd := cli.dial("web/"+name, "--direct=off")
				cmd.Stdin = strings.NewReader("")
				cmd.Stdout = fb
				p = startProc(t, "pipe", cmd)
			}
			for deadline := time.Now().Add(30 * time.Second); fb.count() < 4<<20 && time.Now().Before(deadline); {
				time.Sleep(20 * time.Millisecond)
			}
			l.kill()
			_ = pw.Close()
			code := p.exitCode(t, 30*time.Second)
			return code != 0, "exit " + strconv.Itoa(code)
		}
		ok, note := killed("tool")
		m.feature("pipe: the serving end killed mid-stream is a non-zero exit", "tool", ok)
		m.note("pipe: the serving end killed mid-stream is a non-zero exit", "tool", note)
		ok, note = killed("nfltr")
		m.feature("pipe: the serving end killed mid-stream is a non-zero exit", "nfltr", ok)
		m.note("pipe: the serving end killed mid-stream is a non-zero exit", "nfltr", note)
	}

	// Delivery: the dialling end sends 1 MiB to a serving end that never
	// reads its stdout, and is killed once the dial read all of its stdin;
	// the dial must not exit 0 (the bytes never arrived).
	{
		undelivered := func(impl string) (bool, string) {
			never, stuck, err := os.Pipe() // never read: the serving end's stdout blocks
			if err != nil {
				t.Fatal(err)
			}
			defer never.Close() //nolint:errcheck
			defer stuck.Close() //nolint:errcheck
			var serving *proc
			var cmd *exec.Cmd
			if impl == "tool" {
				var addr string
				step(t, func() (err error) {
					lc := tool(toolMachine, pipeBin, append([]string{"listen"}, relayArgs...)...)
					lc.Stdin, lc.Stdout = strings.NewReader(""), stuck
					serving = startProc(t, "nfltr-pipe listen", lc)
					addr, err = nf1Address(t, serving)
					return err
				})
				cmd = tool([]string{noCert(t)}, pipeBin, "dial", "--direct", "off", "--address-file", addr)
			} else {
				nfltrServes++
				name := "pp" + strconv.Itoa(nfltrServes)
				c := web.nfltr("serve", name, "--agent", name, "--e2ee", "--server", grpc)
				c.Env = append(c.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr())
				c.Stdin, c.Stdout = strings.NewReader(""), stuck
				serving = startProc(t, "serve "+name, c)
				serving.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, name+"/"+name) })
				cmd = cli.dial("web/"+name, "--direct=off")
			}
			in := &eofReader{r: bytes.NewReader(make([]byte, 1<<20)), eof: make(chan struct{})}
			cmd.Stdin = in
			p := startProc(t, impl+" dial undelivered", cmd)
			select {
			case <-in.eof:
			case <-time.After(30 * time.Second):
			}
			time.Sleep(300 * time.Millisecond)
			serving.kill()
			code := p.exitCode(t, 40*time.Second)
			return code != 0, "exit " + strconv.Itoa(code)
		}
		cell := "pipe exits 0 only once the other end took every byte"
		ok, note := undelivered("tool")
		m.feature(cell, "tool", ok)
		m.note(cell, "tool", note)
		ok, note = undelivered("nfltr")
		m.feature(cell, "nfltr", ok)
		m.note(cell, "nfltr", note)
	}

	table := m.table()
	t.Log("\n" + table)
	if out := os.Getenv("TOOL_PARITY_OUT"); out != "" {
		_ = os.WriteFile(out, []byte(table), 0o600)
	}
	failures := m.failures()
	for _, f := range failures {
		t.Error(f)
	}
	// Every failure a busy runner's slower time: no verdict, not red
	// (hosted vm-run.sh: a failed job's CI_NO_VERDICT mark is exit 75,
	// nothing recorded, run it again).
	if mark := os.Getenv("CI_NO_VERDICT"); mark != "" && onlyNoVerdict(failures) {
		_ = os.WriteFile(mark, []byte(failures[0]), 0o600)
	}
}

// onlyNoVerdict: failures, and every one a busy runner's slower time (one
// red cell of any other kind makes the run red).
func onlyNoVerdict(failures []string) bool {
	return len(failures) > 0 && !slices.ContainsFunc(failures, func(f string) bool { return !strings.HasPrefix(f, noVerdict) })
}

// matrix is the parity table: per cell, the tool's and nfltr's runs.
type matrix struct {
	bench  bool // the timed cells are judged (TOOL_PARITY_BENCH=1)
	cells  []string
	times  map[string]map[string][]float64
	allows map[string][]float64 // per nfltr run, seconds the cell allows it (openLineCost)
	feats  map[string]map[string]bool
	notes  map[string]map[string]string
	load   float64 // the highest 1-minute load average per CPU seen at a timed round (sampleLoad)
}

// busyLoad is the load per CPU over which the runner is not the idle one
// the benchmark needs: a slower time there is no verdict (2026-12-09:
// pipe 64 MiB direct=on 0.31 vs 0.20 s at load 10-15 on 16 CPUs, green
// when rerun). On an idle runner the test's own
// processes keep it near 3/16.
const busyLoad = 0.5

const noVerdict = "no verdict, the runner was busy"

// sampleLoad keeps the highest 1-minute load average per CPU (Linux
// /proc/loadavg; elsewhere none is read and every time is judged).
func (m *matrix) sampleLoad() {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return
	}
	if l, err := strconv.ParseFloat(f[0], 64); err == nil {
		m.load = max(m.load, l/float64(runtime.NumCPU()))
	}
}

func (m *matrix) add(cell string) {
	if !slices.Contains(m.cells, cell) {
		m.cells = append(m.cells, cell)
	}
	if m.times == nil {
		m.times, m.feats, m.notes = map[string]map[string][]float64{}, map[string]map[string]bool{}, map[string]map[string]string{}
	}
}

func (m *matrix) time(cell, impl string, v float64) {
	m.add(cell)
	if m.times[cell] == nil {
		m.times[cell] = map[string][]float64{}
	}
	m.times[cell][impl] = append(m.times[cell][impl], v)
}

// allow is what the cell's last nfltr run may take over the tool's: the
// organisation path's durable open line, measured by the serving end for
// that session (the access record is durable
// before the first byte; every other cost must match nfltr-pipe).
func (m *matrix) allow(cell string, v float64) {
	if m.allows == nil {
		m.allows = map[string][]float64{}
	}
	m.allows[cell] = append(m.allows[cell], v)
}

// openLineCost is the serving end's own measure of its session's durable
// open line (relay/client agent's "audit open line durable" debug line),
// in seconds; the test fails without it (an allowance must be measured).
func openLineCost(t *testing.T, serving *proc) float64 {
	t.Helper()
	var mm []string
	serving.waitFor(t, 10*time.Second, func(out string) bool {
		mm = openLineRE.FindStringSubmatch(out)
		return mm != nil
	})
	d, err := time.ParseDuration(mm[1])
	if err != nil {
		t.Fatalf("open line cost %q: %v", mm[1], err)
	}
	return d.Seconds()
}

var openLineRE = regexp.MustCompile(`msg="e2ee tcp: audit open line durable" .*took=(\S+)`)

func (m *matrix) feature(cell, impl string, ok bool) {
	m.add(cell)
	if m.feats[cell] == nil {
		m.feats[cell] = map[string]bool{}
	}
	m.feats[cell][impl] = ok
}

func (m *matrix) note(cell, impl, s string) {
	m.add(cell)
	if m.notes[cell] == nil {
		m.notes[cell] = map[string]string{}
	}
	m.notes[cell][impl] = s
}

func median(v []float64) float64 {
	s := slices.Clone(v)
	sort.Float64s(s)
	if len(s) == 0 {
		return 0
	}
	return s[len(s)/2]
}

func spread(v []float64) float64 { return slices.Max(v) - slices.Min(v) }

// noiseFloor is the smallest difference read as slower: a loaded shared
// machine's scheduling moves a process start by milliseconds.
const noiseFloor = 0.005

// slower: nfltr's median above the tool's by more than either's spread,
// 15 % of the tool's median (RSS cells: 25 %) and noiseFloor. An [org] cell
// is held to the same bound as every other, with one exception: an [org]
// first byte's runs each less that session's durable open line, measured
// by its serving end (allow). Nothing else is
// allowed (the nfltr speed work removed the 50 ms orgOpenAllowance).
func (m *matrix) slower(cell string) bool {
	tv, cv := m.times[cell]["tool"], m.lessAllowed(cell)
	if len(tv) == 0 || len(cv) == 0 {
		return false
	}
	frac := 0.15
	if strings.Contains(cell, "RSS") {
		frac = 0.25
	}
	return median(cv)-median(tv) > max(spread(tv), spread(cv), frac*median(tv), noiseFloor)
}

// lessAllowed is nfltr's runs of cell, each less its allowance.
func (m *matrix) lessAllowed(cell string) []float64 {
	cv := slices.Clone(m.times[cell]["nfltr"])
	for i, a := range m.allows[cell] {
		if i < len(cv) {
			cv[i] -= a
		}
	}
	return cv
}

// expectedFail is the cell's known gap, "" for a strict cell: none now.
// The [org] first byte carried org-open-name-resolve (nfltr's
// organisation open about 10 ms over nfltr-pipe's) until nfltr-pipe's own
// dial began to race QUIC against TCP: against this harness's relay,
// which answers no QUIC on the port its clients dial (the test's held
// front is TCP), the tool's first byte waits the race's head start
// (0.32 s where it was 0.01), so the cell reads closed in every round and
// is strict again. As the demo smoke's rows: a marked cell that passes
// fails, so the change that closes a gap removes its marker.
func expectedFail(string) string { return "" }

// closed: in every round, nfltr's run less its allowance within noiseFloor
// of the same round's tool run (the rounds interleave the two, so a
// round shares its load). Medians alone flipped in one noisy run: r97
// prepare #8's make ci read 23 vs 19 ms as closed, where earlier runs
// measured 10 and 32 ms and the product had not changed.
func (m *matrix) closed(cell string) bool {
	tv, cv := m.times[cell]["tool"], m.lessAllowed(cell)
	if len(tv) == 0 || len(tv) != len(cv) {
		return false
	}
	for i := range tv {
		if cv[i]-tv[i] > noiseFloor {
			return false
		}
	}
	return true
}

// judged: a cell of seconds is judged only in the benchmark (bench);
// every other cell (features, RSS) always.
func (m *matrix) judged(cell string) bool {
	return m.bench || !strings.HasSuffix(cell, "(s)")
}

func (m *matrix) failures() (out []string) {
	for _, c := range m.cells {
		if !m.judged(c) {
			continue
		}
		if f, ok := m.feats[c]; ok && f["tool"] && !f["nfltr"] {
			out = append(out, "nfltr lacks: "+c)
		}
		if f, ok := m.feats[c]; ok && !f["tool"] {
			out = append(out, "the tool lacks "+c+": the cell measures nothing (a broken cell, not a nfltr result)")
		}
		if lane := expectedFail(c); lane != "" {
			if m.closed(c) {
				out = append(out, fmt.Sprintf("expected-fail (%s) passed: %s: median %.3f vs %.3f; remove its marker (expectedFail)", lane, c,
					median(m.lessAllowed(c)), median(m.times[c]["tool"])))
			}
			continue
		}
		if m.slower(c) {
			f := fmt.Sprintf("nfltr slower: %s: median %.3f vs %.3f (runs %v vs %v; allowed per run %v)", c,
				median(m.lessAllowed(c)), median(m.times[c]["tool"]), m.times[c]["nfltr"], m.times[c]["tool"], m.allows[c])
			if m.load > busyLoad && strings.HasSuffix(c, "(s)") {
				f = fmt.Sprintf("%s (load %.2f per CPU, over %.2f): %s; run it again alone on an idle machine", noVerdict, m.load, busyLoad, f)
			}
			out = append(out, f)
		}
	}
	return out
}

func (m *matrix) table() string {
	var b strings.Builder
	b.WriteString("| cell | nfltr-send / nfltr-pipe | nfltr | verdict |\n|---|---|---|---|\n")
	cellOf := func(c, impl string) string {
		if v, ok := m.times[c][impl]; ok {
			s := fmt.Sprintf("%.3f (%.3f-%.3f, n=%d)", median(v), slices.Min(v), slices.Max(v), len(v))
			if a := m.allows[c]; impl == "nfltr" && len(a) > 0 {
				s += fmt.Sprintf("; open line %.4f (%.4f-%.4f), less it %.3f", median(a), slices.Min(a), slices.Max(a), median(m.lessAllowed(c)))
			}
			return s
		}
		s := "no"
		if m.feats[c][impl] {
			s = "yes"
		}
		if n := m.notes[c][impl]; n != "" {
			s += " (" + n + ")"
		}
		return s
	}
	for _, c := range m.cells {
		verdict := "parity"
		if f, ok := m.feats[c]; ok && f["tool"] && !f["nfltr"] {
			verdict = "**nfltr weaker**"
		} else if ok && f["nfltr"] && !f["tool"] {
			verdict = "nfltr stronger"
		}
		if m.slower(c) {
			verdict = "**nfltr slower**"
			if m.load > busyLoad && strings.HasSuffix(c, "(s)") {
				verdict = "**nfltr slower** (no verdict: load per CPU over " + strconv.FormatFloat(busyLoad, 'f', 2, 64) + ")"
			}
		}
		if lane := expectedFail(c); lane != "" {
			verdict = "expected-fail (" + lane + ")"
			if m.closed(c) {
				verdict = "**expected-fail (" + lane + ") passed**"
			}
		}
		if !m.judged(c) {
			verdict = "not judged (make bench-tool-parity)"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", c, cellOf(c, "tool"), cellOf(c, "nfltr"), verdict)
	}
	return b.String()
}

func randomFile(t *testing.T, dir, name string, size int) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, size)
	_, _ = crand.Read(b)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func sameFile(t *testing.T, a, b string) {
	t.Helper()
	if fi, err := os.Stat(a); err == nil && fi.IsDir() {
		if x, y := dirBytes(a), dirBytes(b); x != y {
			t.Fatalf("%s landed as %s with %d bytes, not %d", a, b, y, x)
		}
		return
	}
	x, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := os.ReadFile(b)
	if err != nil || !bytes.Equal(x, y) {
		t.Fatalf("%s did not land as %s: %v", a, b, err)
	}
}

func mtimeIs(p string, when time.Time) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.ModTime().Unix() == when.Unix()
}

func maxRSS(p *proc) float64 {
	<-p.done
	ru, ok := p.cmd.ProcessState.SysUsage().(*syscall.Rusage)
	if !ok {
		return 0
	}
	rss := float64(ru.Maxrss) // bytes on darwin, KiB on linux
	if runtime.GOOS == "linux" {
		rss *= 1024
	}
	return rss / (1 << 20)
}

// nf1Address waits for an nf1 address on p's output and writes it to a
// 0600 file.
func nf1Address(t *testing.T, p *proc) (string, error) {
	t.Helper()
	for deadline := stalltest.NewDeadline(time.Minute); !deadline.Passed(); {
		for l := range strings.Lines(p.output()) {
			if strings.HasPrefix(l, "nf1") {
				return writeFile(t, t.TempDir(), "addr", strings.TrimSpace(l)+"\n"), nil
			}
		}
		select {
		case <-p.done:
			return "", fmt.Errorf("%s exited before its address:\n%s", p.name, tail(p.output(), 20))
		case <-time.After(20 * time.Millisecond):
		}
	}
	return "", fmt.Errorf("%s: no address within 60 s\n%s", p.name, tail(p.output(), 20))
}

// step runs a step of the test that must succeed. A command's own bounds on
// a dial, an open or a handshake pass when the machine stalls: such a try is
// made again, whole, so what it measured is the last try's.
func step(t *testing.T, try func() error) {
	t.Helper()
	if err := stalltest.Try(t, try); err != nil {
		t.Fatal(err)
	}
}

// ended waits for p's exit within d, and is an error unless its status is 0.
func (p *proc) ended(t *testing.T, d time.Duration) error {
	t.Helper()
	if code := p.exitCode(t, d); code != 0 {
		return fmt.Errorf("%s: exit %d\n%s", p.name, code, tail(p.output(), 20))
	}
	return nil
}

// dirBytes is the size of the regular files under dir.
func dirBytes(dir string) (n int64) {
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// dirWritten is the bytes written under dir, by 256 KiB chunk: a chunk
// counts once its first 16 bytes are not all zero (the cells send random
// bytes). A file's size or blocks say nothing: a striped receive writes
// at several offsets at once, and nfltr-send preallocates on Linux.
func dirWritten(dir string) (n int64) {
	const chunk = 256 << 10
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		f, err := os.Open(p) // #nosec G304 -- a file of the test's own directory
		if err != nil {
			return nil
		}
		defer f.Close() //nolint:errcheck
		fi, err := f.Stat()
		if err != nil {
			return nil
		}
		var b [16]byte
		for off := int64(0); off < fi.Size(); off += chunk {
			if k, _ := f.ReadAt(b[:], off); k > 0 && !bytes.Equal(b[:k], make([]byte, k)) {
				n += min(chunk, fi.Size()-off)
			}
		}
		return nil
	})
	return n
}

func waitBytes(p *proc, dir string, n int64) error {
	for deadline := stalltest.NewDeadline(2 * time.Minute); dirWritten(dir) < n; {
		select {
		case <-p.done:
			if dirWritten(dir) >= n {
				return nil
			}
			return fmt.Errorf("%s exited (%v) at %d of %d bytes written\n%s", p.name, p.err, dirWritten(dir), n, tail(p.output(), 20))
		default:
		}
		if deadline.Passed() {
			return fmt.Errorf("%s: %d bytes written, not %d, within 2 min", dir, dirWritten(dir), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return nil
}

// killAt kills p (SIGKILL) once dir holds n bytes.
func killAt(p *proc, dir string, n int64) error {
	if err := waitBytes(p, dir, n); err != nil {
		return err
	}
	p.kill()
	return nil
}

// firstByte counts what a dial writes to its stdout and when.
type firstByte struct {
	start, first, last time.Time
	n                  int64
	mu                 chan struct{}
}

func newFirstByte() *firstByte {
	f := &firstByte{start: time.Now(), mu: make(chan struct{}, 1)}
	return f
}

func (f *firstByte) Write(p []byte) (int, error) {
	f.mu <- struct{}{}
	now := time.Now()
	if f.n == 0 && len(p) > 0 {
		f.first = now
	}
	f.n += int64(len(p))
	f.last = now
	<-f.mu
	return len(p), nil
}

func (f *firstByte) count() int64 {
	f.mu <- struct{}{}
	defer func() { <-f.mu }()
	return f.n
}

// eofReader closes eof when r is read to its end.
type eofReader struct {
	r   io.Reader
	eof chan struct{}
	end bool
}

func (e *eofReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err == io.EOF && !e.end {
		e.end = true
		close(e.eof)
	}
	return n, err
}

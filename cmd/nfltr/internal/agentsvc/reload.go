// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentsvc

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// After an upgrade replaces nfltr's binary, a launchd job whose program is
// that binary fails with exit 78 (EX_CONFIG, "needs LWCR update" in
// launchctl print) and logs nothing; launchctl kickstart -k does not clear
// it, launchctl bootout and bootstrap do (seen after the v2.1.117 upgrade). So
// the upgrade reloads every loaded job that runs the binary: nfltr
// daemon's own and any the user wrote (`nfltr forward ...` LaunchAgents).

// LaunchJob is one launchd job file as the reload plan reads it.
type LaunchJob struct {
	Path    string // the plist
	Label   string
	Program string // Program, else ProgramArguments[0], symlinks resolved
	Loaded  bool   // launchctl print <domain>/<label> found it
}

// Reload is one job to bootout and bootstrap again in domain.
type Reload struct {
	Label, Path        string
	Bootout, Bootstrap []string
}

// Fix is the shell line that reloads r by hand.
func (r Reload) Fix(sudo bool) string {
	p := ""
	if sudo {
		p = "sudo "
	}
	return p + strings.Join(r.Bootout, " ") + " ; " + p + strings.Join(r.Bootstrap, " ")
}

// ReloadPlan is the jobs of domain ("gui/<uid>" or "system") to reload
// because their program is exe: loaded jobs only (one the user unloaded
// stays unloaded), nfltr daemon's own first (it may serve the
// organisation's issuer), then by label.
func ReloadPlan(jobs []LaunchJob, exe, domain string) []Reload {
	var out []Reload
	for _, j := range jobs {
		if !j.Loaded || j.Label == "" || filepath.Clean(j.Program) != filepath.Clean(exe) {
			continue
		}
		out = append(out, Reload{
			Label: j.Label, Path: j.Path,
			Bootout:   []string{"launchctl", "bootout", domain + "/" + j.Label},
			Bootstrap: []string{"launchctl", "bootstrap", domain, j.Path},
		})
	}
	slices.SortFunc(out, func(a, b Reload) int {
		if (a.Label == Label) != (b.Label == Label) {
			if a.Label == Label {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Label, b.Label)
	})
	return out
}

// PlistPath is the service's own launchd job, for the user of home.
func PlistPath(home string) string {
	return filepath.Join(home, "Library", "LaunchAgents", Label+".plist")
}

// ParsePlist reads a launchd job's Label and program (Program, else
// ProgramArguments[0]) from an XML property list.
func ParsePlist(body []byte) (label, program string, err error) {
	var doc struct {
		Dict struct {
			Items []struct {
				XMLName xml.Name
				Text    string   `xml:",chardata"`
				Strings []string `xml:"string"`
			} `xml:",any"`
		} `xml:"dict"`
	}
	if err := xml.Unmarshal(body, &doc); err != nil {
		return "", "", err
	}
	items := doc.Dict.Items
	var args []string
	for i := 0; i+1 < len(items); i++ {
		if items[i].XMLName.Local != "key" {
			continue
		}
		v := items[i+1]
		switch items[i].Text {
		case "Label":
			label = strings.TrimSpace(v.Text)
		case "Program":
			program = strings.TrimSpace(v.Text)
		case "ProgramArguments":
			args = v.Strings
		}
	}
	if program == "" && len(args) > 0 {
		program = args[0]
	}
	if label == "" {
		return "", "", errors.New("no Label")
	}
	return label, program, nil
}

// reloadEnv is the edge ReloadAfterUpgrade acts through; tests replace it.
type reloadEnv struct {
	uid, euid int
	home      string
	systemDir string // /Library/LaunchDaemons
	run       func(argv []string) (string, error)
	sleep     func(time.Duration)
}

// ReloadAfterUpgrade reloads, after exe was replaced, every loaded launchd
// job that runs it (macOS); elsewhere it restarts nfltr daemon (Restart).
func ReloadAfterUpgrade(stderr io.Writer, exe string) {
	e := defaultEnv()
	if e.goos != "darwin" {
		Restart(stderr)
		return
	}
	home, _ := os.UserHomeDir()
	reloadLaunchd(stderr, exe, reloadEnv{uid: os.Getuid(), euid: os.Geteuid(), home: home, systemDir: filepath.Join("/Library", "LaunchDaemons"), run: e.run, sleep: time.Sleep})
}

func reloadLaunchd(w io.Writer, exe string, e reloadEnv) {
	for _, d := range []struct {
		domain, dir string
		mine        bool // this process may reload it
	}{
		{fmt.Sprintf("gui/%d", e.uid), filepath.Join(e.home, "Library", "LaunchAgents"), e.euid == e.uid},
		{"system", e.systemDir, e.euid == 0},
	} {
		for _, r := range ReloadPlan(readJobs(d.dir, d.domain, exe, e), exe, d.domain) {
			if !d.mine {
				fmt.Fprintf(w, "nfltr update: %s still runs the old binary; reload it: %s\n", r.Label, r.Fix(true))
				continue
			}
			// Printed first: an interrupted reload leaves the job unloaded,
			// and this line loads it.
			fmt.Fprintf(w, "nfltr update: reloading %s on the new binary: %s\n", r.Label, r.Fix(false))
			if err := reloadOne(r, e); err != nil {
				fmt.Fprintf(w, "Warning: %s is not running the new binary: %v\n  reload it: %s\n", r.Label, err, r.Fix(false))
				continue
			}
			fmt.Fprintf(w, "nfltr update: reloaded %s on the new binary (%s)\n", r.Label, r.Path)
		}
	}
}

// reloadOne boots r out and in again; launchd may refuse the bootstrap
// for a moment while the old job is still going away (error 5), so it is
// retried.
func reloadOne(r Reload, e reloadEnv) error {
	_, _ = e.run(r.Bootout) // not loaded any more is fine
	var err error
	for range 10 {
		var out string
		if out, err = e.run(r.Bootstrap); err == nil {
			return nil
		}
		err = fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
		e.sleep(500 * time.Millisecond)
	}
	return err
}

// readJobs is the jobs in dir: each plist parsed (a binary one converted
// by plutil), its program's symlinks resolved, and whether domain has it
// loaded (asked only for a job that runs exe). A file that is no job is
// skipped.
func readJobs(dir, domain, exe string, e reloadEnv) []LaunchJob {
	paths, _ := filepath.Glob(filepath.Join(dir, "*.plist"))
	var jobs []LaunchJob
	for _, p := range paths {
		body, err := os.ReadFile(p) // #nosec G304 -- a launchd job file in a launchd directory
		if err != nil {
			continue
		}
		if bytes.HasPrefix(body, []byte("bplist")) {
			out, err := exec.Command("plutil", "-convert", "xml1", "-o", "-", p).Output() // #nosec G204 -- fixed plutil arguments and a file in a launchd directory // nosemgrep: dangerous-exec-command -- same reason
			if err != nil {
				continue
			}
			body = out
		}
		label, program, err := ParsePlist(body)
		if err != nil || program == "" {
			continue
		}
		if r, err := filepath.EvalSymlinks(program); err == nil {
			program = r
		}
		j := LaunchJob{Path: p, Label: label, Program: program}
		if filepath.Clean(program) == filepath.Clean(exe) {
			_, err := e.run([]string{"launchctl", "print", domain + "/" + label})
			j.Loaded = err == nil
		}
		jobs = append(jobs, j)
	}
	return jobs
}

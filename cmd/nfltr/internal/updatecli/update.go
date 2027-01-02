// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/internal/platform/releasesig"
)

const defaultDownloadBase = "https://storage.googleapis.com/nfltr-downloads"

// maxBinary is the most bytes a release's binary may have (the largest is
// under a tenth of it): a download that goes on is given up there.
const maxBinary = 512 << 20

// The binaries nfltr update keeps current. Each is released in its own
// directory, <base>/<name>/<version>/, with its own signed manifest.json,
// and <base>/<name>/manifest.json is the latest version's.
const (
	componentNfltr = "nfltr"
	componentRelay = "nfltr-relay"
	// componentBrowser is nfltr up and serve with browser direct paths
	// (`nfltr browser`), which nfltr does not link.
	componentBrowser = "nfltr-browser"
	// componentMailbox is the mailbox service a relay with mailbox.service
	// routes to: it comes and updates with nfltr-relay.
	componentMailbox = "nfltr-mailbox"
	// componentAccounts is the accounts service a relay with accounts.service
	// routes to: it comes and updates with nfltr-relay.
	componentAccounts = "nfltr-accounts"
)

// withComponents maps a --with name to its binary.
var withComponents = map[string]string{"relay": componentRelay, "browser": componentBrowser}

// updateDownloadBaseURL is the GCS bucket root; tests override with httptest URLs.
var updateDownloadBaseURL = defaultDownloadBase

// updateResolveExecutable returns the path used for self-update; tests inject a read-only path.
var updateResolveExecutable = os.Executable

// updateReplaceExecutable performs the durable binary swap; tests may inject failures.
var updateReplaceExecutable = atomicfile.WriteFrom

// updateSiblingVersion reports the version an installed nfltr-relay or
// nfltr-browser prints (`<binary> version`); tests replace it.
var updateSiblingVersion = siblingVersion

// updateRestartService restarts an installed nfltr daemon once nfltr's
// binary was replaced, so it runs the new one
// (spec/identity/Keep.tla RunsTheInstalledBinary), and on macOS reloads
// every launchd job that runs the binary; tests replace it.
var updateRestartService = agentsvc.ReloadAfterUpgrade

// component is one binary this update looks at.
type component struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// Current is its version; empty when it is not installed (--with
	// installs it next to nfltr).
	Current         string `json:"current,omitempty"`
	Latest          string `json:"latest,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	Error           string `json:"error,omitempty"`
	// manifest is the verified latest release manifest.
	manifest releasesig.Manifest
}

// UpdateCmd implements "nfltr update" — update nfltr and every nfltr-*
// binary installed beside it to the latest release.
func UpdateCmd(args []string) int {
	return updateCmdIO(args, os.Stdout, os.Stderr, http.DefaultClient)
}

func updateCmdIO(args []string, stdout, stderr io.Writer, client *http.Client) int {
	if len(args) > 0 && (args[0] == flagHelpChar || args[0] == flagHelpAlt || args[0] == flagHelp) {
		printUpdateUsage(stderr)
		return 0
	}

	fs := flag.NewFlagSet("nfltr update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	check := fs.Bool("check", false, "check for updates without installing")
	apply := fs.Bool("apply", false, "download and install the latest version")
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON")
	allowOlder := fs.Bool("allow-older", false, "install the latest release even when it is older than the installed version, or that version is no release's (a dev build)")
	allowStale := fs.Bool("allow-stale", false, "accept a release manifest signed more than 30 days ago (an offline mirror)")
	with := fs.String("with", "", "also install these if they are not installed: relay (nfltr-relay), browser (nfltr-browser); comma separated")
	if err := cliutil.ParseFlags(fs, args); err != nil {
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "nfltr update: unexpected argument %q\n", fs.Arg(0))
		printUpdateUsage(stderr)
		return 1
	}
	want := map[string]bool{}
	for w := range strings.SplitSeq(*with, ",") {
		if w = strings.TrimSpace(w); w == "" {
			continue
		}
		name, ok := withComponents[w]
		if !ok {
			fmt.Fprintf(stderr, "nfltr update: --with %s: want relay or browser\n", w)
			return 1
		}
		want[name] = true
	}
	if client == nil {
		client = http.DefaultClient
	}

	exe, err := updateResolveExecutable()
	if err != nil {
		fmt.Fprintf(stderr, "Cannot determine executable path: %v\n", err)
		return 1
	}
	exe, err = resolveSymlink(exe)
	if err != nil {
		fmt.Fprintf(stderr, "Cannot resolve symlink: %v\n", err)
		return 1
	}
	comps := installedComponents(exe, want)

	// The release downloads are nfltr's, never the relay's: with your own
	// relay say so before the request.
	if !cliutil.RelayIsHosted(os.Getenv) {
		fmt.Fprintf(stderr, "nfltr update: checking %s for the latest nfltr release (nfltr's download server, not your relay)\n", updateDownloadBaseURL)
	}
	failed := false
	for i := range comps {
		c := &comps[i]
		m, err := fetchManifest(client, c.Name)
		if err != nil {
			c.Error = err.Error()
			failed = true
			continue
		}
		c.manifest, c.Latest = m, m.Version
		// A manifest the release machine has not re-signed for longer than
		// the bound is a mirror freezing this machine on an old release
		// (TUF's freeze attack).
		if now := time.Now(); m.Stale(now) {
			signed, days := m.Date.UTC().Format(time.DateOnly), int(now.Sub(m.Date).Hours()/24)
			if !*allowStale {
				c.Error = fmt.Sprintf("the signed release manifest for %s %s was signed %s (%d days ago; the limit is %d): a mirror or network may be hiding newer releases, or this machine's clock is wrong. Check the clock and retry; for an offline mirror you trust, --allow-stale skips this check", c.Name, m.Version, signed, days, int(releasesig.MaxManifestAge.Hours()/24))
				failed = true
				continue
			}
			fmt.Fprintf(stderr, "nfltr update: --allow-stale: not refusing %s %s's manifest, signed %s (%d days ago): a newer release may exist\n", c.Name, m.Version, signed, days)
		}
		c.UpdateAvailable = updateAvailable(c.Current, m.Version)
		// An older signed release posing as the latest is a rollback or a
		// frozen mirror: refused unless asked for.
		if isOlder(m.Version, c.Current) {
			if !*allowOlder {
				c.Error = fmt.Sprintf("the signed release manifest offers %s, older than the installed %s (a rollback or a stale mirror; --allow-older installs it)", m.Version, c.Current)
				failed = true
				continue
			}
			c.UpdateAvailable = true
		}
	}

	if *jsonOut {
		self := comps[0]
		payload := map[string]any{
			"current":          self.Current,
			"latest":           self.Latest,
			"update_available": self.UpdateAvailable,
			"components":       comps,
		}
		if self.Error != "" {
			payload["error"] = self.Error
		}
		b, _ := json.Marshal(payload)
		_, _ = fmt.Fprintln(stdout, string(b))
	} else {
		for _, c := range comps {
			printStatus(stdout, stderr, c)
		}
	}
	if failed && !*apply {
		return 1
	}
	if !*apply {
		if !*jsonOut && !*check && anyUpdate(comps) {
			fmt.Fprintln(stderr, "nfltr update: use --apply to install")
		}
		return 0
	}

	rc := 0
	if failed {
		rc = 1
	}
	for _, c := range comps {
		if c.Error != "" || !c.UpdateAvailable {
			continue
		}
		// Whether this is a downgrade cannot be told: asked for, or refused.
		if c.Current != "" && parseVersion(c.Current) == nil && !*allowOlder {
			fmt.Fprintf(stderr, "Not updating %s to %s: the installed version (%s) is not a release's, so %s may be older; to install it anyway: nfltr update --apply --allow-older\n", c.Name, c.Latest, c.Current, c.Latest)
			rc = max(rc, 1)
			continue
		}
		// Each binary is verified on its own: a bad one leaves only itself
		// untouched.
		code := doUpdateIO(c, stdout, stderr, client)
		if code > rc {
			rc = code
		}
		if code == 0 && c.Name == componentNfltr {
			updateRestartService(stderr, c.Path)
		}
	}
	printStale(stderr, comps)
	return rc
}

// installedComponents is nfltr itself, every nfltr-* binary installed next
// to it, and those --with asks for.
func installedComponents(exe string, want map[string]bool) []component {
	comps := []component{{Name: componentNfltr, Path: exe, Current: buildVersion}}
	dir := filepath.Dir(exe)
	relay := false
	for _, name := range []string{componentBrowser, componentRelay, componentMailbox, componentAccounts} {
		path := filepath.Join(dir, name+exeSuffix())
		if _, err := os.Stat(path); err == nil {
			comps = append(comps, component{Name: name, Path: path, Current: updateSiblingVersion(path)})
		} else if want[name] || ((name == componentMailbox || name == componentAccounts) && relay) {
			comps = append(comps, component{Name: name, Path: path})
		} else {
			continue
		}
		relay = relay || name == componentRelay
	}
	return comps
}

// siblingVersion is the version `<path> version` prints first ("nfltr-relay
// v1.0.700"), or "unknown".
func siblingVersion(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if f := strings.Fields(strings.SplitN(string(out), "\n", 2)[0]); err == nil && len(f) >= 2 {
		return f[1]
	}
	return "unknown"
}

// updateAvailable reports whether latest should replace current ("" = not
// installed, "dev" = a local build, "unknown" = it did not say).
func updateAvailable(current, latest string) bool {
	switch current {
	case latest:
		return false
	case "", "dev", "unknown":
		return true
	}
	return isNewer(latest, current)
}

func anyUpdate(comps []component) bool {
	for _, c := range comps {
		if c.UpdateAvailable {
			return true
		}
	}
	return false
}

func printStatus(stdout, stderr io.Writer, c component) {
	switch {
	case c.Error != "":
		fmt.Fprintf(stderr, "Error checking for updates of %s: %s\n", c.Name, c.Error)
	case c.Current == "":
		fmt.Fprintf(stdout, "%s: not installed. Latest: %s\n", cliutil.Bold(c.Name), cliutil.Green(c.Latest))
	case !c.UpdateAvailable:
		fmt.Fprintf(stdout, "%s %s is already the latest version.\n", cliutil.Bold(c.Name), cliutil.Green(c.Current))
	case c.Current == "dev":
		fmt.Fprintf(stdout, "%s: running a %s build. Latest release is %s.\n", cliutil.Bold(c.Name), cliutil.Yellow("dev"), cliutil.Green(c.Latest))
		fmt.Fprintf(stdout, "  Release notes: %s\n", releaseNotesURL(c.Latest))
	default:
		fmt.Fprintf(stdout, "%s: Current: %s → Latest: %s\n", cliutil.Bold(c.Name), cliutil.Dim(c.Current), cliutil.Green(c.Latest))
		fmt.Fprintf(stdout, "  Release notes: %s\n", releaseNotesURL(c.Latest))
	}
}

// releaseNotesURL is version's section of the public release notes
// (web/docs/guides/release-notes.md: "## vX.Y.Z {#vX-Y-Z}", which release
// preflight requires for every published version).
func releaseNotesURL(version string) string {
	return "https://nfltr.xyz/docs/guides/release-notes#" + strings.ReplaceAll(version, ".", "-")
}

// fetchManifest fetches <base>/<name>/manifest.json and its signature and
// returns the manifest once it verifies against the release keys trusted
// now and names component name.
func fetchManifest(client *http.Client, name string) (releasesig.Manifest, error) {
	dir := fmt.Sprintf("%s/%s/", strings.TrimRight(updateDownloadBaseURL, "/"), name)
	// The query defeats a CDN cache, so the manifest and its signature are
	// the same release's.
	fresh := fmt.Sprintf("?t=%d", time.Now().Unix())
	body, err := fetchSmall(client, dir+releasesig.ManifestFile+fresh, 1<<20)
	if err != nil {
		return releasesig.Manifest{}, fmt.Errorf("no release manifest: %w", err)
	}
	sig, err := fetchSmall(client, dir+releasesig.ManifestSigFile+fresh, 1<<10)
	if err != nil {
		return releasesig.Manifest{}, fmt.Errorf("the release is not signed (%w)", err)
	}
	keys := updateTrustedKeys()
	var pqSig []byte
	if releasesig.RequiresMLDSA(keys) {
		// Missing is refused in VerifyManifest, never a fall back to Ed25519.
		pqSig, _ = fetchSmall(client, dir+releasesig.ManifestMLDSASigFile+fresh, 8<<10)
	}
	m, err := releasesig.VerifyManifest(keys, time.Now(), body, sig, pqSig)
	if err != nil {
		return releasesig.Manifest{}, fmt.Errorf("release manifest signature check failed: %w", err)
	}
	if m.Component != name {
		return releasesig.Manifest{}, fmt.Errorf("the signed release manifest at %s is for %s", dir, m.Component)
	}
	return m, nil
}

// manifestEntry is m's file for name on goos/goarch: its os, arch and name
// must all match, so a binary cannot move to another platform's name.
func manifestEntry(m releasesig.Manifest, name, goos, goarch string) (releasesig.File, error) {
	want := assetNameFor(name, goos, goarch)
	for _, f := range m.Files {
		if f.Name != want && (f.OS != goos || f.Arch != goarch) {
			continue
		}
		if f.Name != want || f.OS != goos || f.Arch != goarch {
			return releasesig.File{}, fmt.Errorf("the signed manifest lists %s as %s/%s; this is %s/%s, whose file is %s", f.Name, f.OS, f.Arch, goos, goarch, want)
		}
		return f, nil
	}
	return releasesig.File{}, fmt.Errorf("the signed manifest has no %s for %s/%s", want, goos, goarch)
}

func exeSuffix() string {
	if runtime.GOOS == osWindows {
		return ".exe"
	}
	return ""
}

// assetNameFor is the release's file name for name on goos/goarch, as the
// Makefile's release_binaries names it.
func assetNameFor(name, goos, goarch string) string {
	suffix := ""
	if goos == osWindows {
		suffix = ".exe"
	}
	return fmt.Sprintf("%s-%s-%s%s", name, goos, goarch, suffix)
}

// updateTrustedKeys are the release keys whose signature on a release
// manifest `nfltr update` accepts; tests swap in their own.
var updateTrustedKeys = releasesig.TrustedKeys

// refusal is a download that did not become c.Path; its text is for a person.
type refusal struct {
	text string
	err  error // the network's or the disk's (nil: what came is not what was signed)
}

func (r refusal) Error() string { return r.text }
func (r refusal) Unwrap() error { return r.err }

// fetchInto downloads c's binary for this platform from its verified
// manifest and replaces c.Path (or creates it),
// returning its size. A platform mismatch or a checksum mismatch (a refusal)
// leaves it untouched.
func fetchInto(c component, stdout io.Writer, client *http.Client) (int64, error) {
	version := c.Latest
	entry, err := manifestEntry(c.manifest, c.Name, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return 0, refusal{fmt.Sprintf("Not updating %s to %s: %v", c.Name, version, err), nil}
	}
	asset, want := entry.Name, entry.SHA256
	url := fmt.Sprintf("%s/%s/%s/%s", strings.TrimRight(updateDownloadBaseURL, "/"), c.Name, version, asset)
	fmt.Fprintf(stdout, "Downloading %s ...\n", url)

	dl := *client
	dl.Timeout = 5 * time.Minute
	resp, err := dl.Get(url)
	if err != nil {
		return 0, refusal{fmt.Sprintf("Download of %s failed: %v", c.Name, err), err}
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return 0, refusal{fmt.Sprintf("Download of %s failed: HTTP %d", c.Name, resp.StatusCode), nil}
	}

	// The new binary is written aside, fsynced, renamed over c.Path and the
	// directory fsynced: a crash leaves the old or the
	// new binary, never a missing or torn one.
	var n int64
	err = updateReplaceExecutable(c.Path, 0o755, func(w io.Writer) error {
		h := sha256.New()
		var err error
		if n, err = io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, maxBinary+1)); err != nil {
			return refusal{fmt.Sprintf("Download of %s failed: %v", c.Name, err), err}
		}
		if n > maxBinary {
			return refusal{fmt.Sprintf("Not updating %s to %s: the download of %s is larger than any nfltr release (%d MB), so it is not one; the installed %s is unchanged. Check the network, then run `nfltr update --apply` again.", c.Name, version, asset, maxBinary>>20, c.Name), nil}
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != want {
			return refusal{fmt.Sprintf("Not updating %s to %s: checksum mismatch for %s: the signed manifest says %s, the download is %s (corrupted or tampered)", c.Name, version, asset, want, got), nil}
		}
		return nil
	})
	return n, err
}

// doUpdateIO is fetchInto, said to a person: its exit status.
func doUpdateIO(c component, stdout, stderr io.Writer, client *http.Client) int {
	n, err := fetchInto(c, stdout, client)
	var no refusal
	switch {
	case errors.As(err, &no):
		fmt.Fprintln(stderr, no.text)
		return 1
	case errors.Is(err, atomicfile.ErrDirNotSynced):
		fmt.Fprintf(stderr, "Warning: %s is replaced but its directory could not be synced (%v); a machine crash may bring back the old version: after a restart, run `nfltr update --apply` again.\n", c.Path, err)
	case err != nil:
		fmt.Fprintf(stderr, "Cannot replace %s: %v\n", c.Path, err)
		fmt.Fprintf(stderr, "The install path may not be writable; the old binary is unchanged. Fix the permissions (or run as its owner), then run `nfltr update --apply` again.\n")
		return 2
	}
	fmt.Fprintf(stdout, "Downloaded %.1f MB\n", float64(n)/(1024*1024))

	verb := "✓ Updated"
	if c.Current == "" {
		verb = "✓ Installed"
	}
	fmt.Fprintf(stdout, "%s %s to %s\n", cliutil.Green(verb), c.Name, cliutil.Bold(c.Latest))
	return 0
}

// fetchSmall GETs url (200 only), reading at most limit bytes.
func fetchSmall(client *http.Client, url string, limit int64) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// resolveSymlink resolves a path through symlinks to the actual file.
func resolveSymlink(path string) (string, error) {
	resolved, err := os.Readlink(path)
	if err != nil {
		return path, nil
	}
	if !strings.HasPrefix(resolved, "/") {
		dir := path[:strings.LastIndex(path, "/")+1]
		resolved = dir + resolved
	}
	return resolveSymlink(resolved)
}

// isOlder reports whether candidate is a lower semver than current; false
// when either is not one ("dev", "unknown", not installed).
func isOlder(candidate, current string) bool {
	return parseVersion(candidate) != nil && parseVersion(current) != nil && isNewer(current, candidate)
}

// isNewer returns true if candidate is a newer semver than current.
func isNewer(candidate, current string) bool {
	cp := parseVersion(candidate)
	cv := parseVersion(current)
	if cp == nil || cv == nil {
		return candidate != current
	}
	for i := range 3 {
		if cp[i] > cv[i] {
			return true
		}
		if cp[i] < cv[i] {
			return false
		}
	}
	return false
}

// parseVersion parses "v1.2.3" into [1, 2, 3]. Returns nil on failure.
func parseVersion(v string) []int {
	v = strings.TrimPrefix(v, "v")
	parts := strings.SplitN(v, ".", 3)
	if len(parts) != 3 {
		return nil
	}
	nums := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		nums[i] = n
	}
	return nums
}

func printUpdateUsage(w io.Writer) {
	if generateCommandUsage(w, "update") {
		return
	}
}

// UpdateCommandHelpDoc returns the registry help doc for "nfltr update".
func UpdateCommandHelpDoc() commandHelpDoc {
	return commandHelpDoc{
		UsageLine: "nfltr update [flags]",
		Sections: []helpSection{{
			Title: "Flags",
			Lines: []string{
				"--check       Check for updates without installing",
				"--apply       Download and install the latest versions",
				"--allow-older Install a latest release older than the installed version, or over a dev build",
				"--allow-stale Accept a release manifest signed more than 30 days ago (an offline mirror)",
				"--with LIST   Also install relay (nfltr-relay) and/or browser (nfltr-browser): --with relay,browser",
				"--json        Machine-readable output",
			},
		}, {
			Title: "What it updates",
			Lines: []string{
				"nfltr itself and every nfltr-relay or nfltr-browser installed next to it,",
				"each from its own release directory.",
			},
		}, {
			Title: "Verification",
			Lines: []string{
				"Each binary comes from its release's manifest.json, signed by an nfltr",
				"release key that has not expired; a build that pins an ML-DSA-65 key",
				"also needs the manifest's ML-DSA-65 signature, and both must verify.",
				"The manifest names the component, the version and each file's",
				"platform and SHA-256, and the date it was signed; the latest is",
				"re-signed weekly. An unsigned or older release (unless --allow-older),",
				"a manifest signed more than 30 days ago (unless --allow-stale),",
				"a bad signature, a file listed for",
				"another platform or a checksum mismatch leaves that binary in place",
				"(the others still update).",
			},
		}, {
			Title: "Where it goes",
			Lines: []string{
				"Every run asks " + defaultDownloadBase + " (nfltr's",
				"release downloads), never the relay. With your own relay configured it",
				"says so before the request. Nothing else in nfltr checks for updates.",
			},
		}},
		Examples: []string{
			"nfltr update --check",
			"nfltr update --apply",
			"nfltr update --apply --with relay",
			"nfltr update --check --json",
		},
	}
}

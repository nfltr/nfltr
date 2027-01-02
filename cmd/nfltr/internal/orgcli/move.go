// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr org move: the organisation's issuer to another machine
// (orgissuer/bundle.go).

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// maxMailboxBundle: the relay's mailbox message limit (1 MiB); a bigger
// bundle goes as a file (send --out, receive --from).
const maxMailboxBundle = 1 << 20

func cmdMove(args []string, e env) error {
	sub := map[string]func([]string, env) error{"receive": moveReceive, "send": moveSend, "finish": moveFinish}
	if len(args) == 0 || sub[args[0]] == nil {
		return usageError{errors.New("usage: nfltr org move receive|send|finish")}
	}
	return sub[args[0]](args[1:], e)
}

func (e env) confDir() string { return filepath.Dir(e.dir) }

// moveReceive is the new machine's side: its receive key (made once, kept
// until an import deletes it), then the bundle from the relay or a file.
func moveReceive(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org move receive", flag.ContinueOnError)
	root := fs.String("root", os.Getenv("NFLTR_ORG_ROOT"), "the organisation root's `fingerprint`, sha256:... (nfltr org status on the old machine; default $NFLTR_ORG_ROOT, then the root of the organisation this machine is in)")
	from := fs.String("from", "", "import the sealed bundle from `FILE` (nfltr org move send --out) instead of the relay")
	wait := fs.Duration("wait", time.Hour, "how long to wait for the bundle on the relay; run again to wait again (the receive key is kept)")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if *root == "" { // a member checks the bundle against the root it holds
		if m, err := orgmachine.Open(filepath.Join(e.dir, "machine")); err == nil {
			if r, err := m.Root(); err == nil {
				*root = orgid.Fingerprint(r)
			}
		}
	}
	if *root == "" || fs.NArg() != 0 {
		return usageError{errors.New("--root is required on a machine that is in no organisation")}
	}
	keyPath := filepath.Join(e.confDir(), orgissuer.ReceiveKeyFile)
	k, err := orgissuer.LoadReceiveKey(keyPath)
	if err != nil {
		return err
	}
	rk := orgissuer.ReceiveKey{Pub: k.PublicKey()}
	fmt.Fprintf(e.stdout, "receive key  %s\nfingerprint  %s\n", rk, rk.Fingerprint())
	fmt.Fprintf(e.stderr, "On the old machine: nfltr org move send --to %s\n", rk)
	import1 := func(sealed []byte) error {
		im, err := orgissuer.Import(e.confDir(), keyPath, sealed, *root, e.now())
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "imported organisation %s (root %s), CRL #%d: this machine is its issuer; nfltr up serves it.\nOnce nfltr org status here shows it served, run nfltr org move finish on the old machine.\n", im.OrgID, im.Root, im.CRL)
		return nil
	}
	if *from != "" {
		sealed, err := readLimited(*from, orgissuer.MaxBundle)
		if err != nil {
			return err
		}
		return import1(sealed)
	}
	mb, err := e.mailbox()
	if err != nil {
		return err
	}
	mb = transportcli.DeclareOrg(mb, mailboxclient.ShareHolder)
	ctx, cancel := context.WithTimeout(context.Background(), *wait)
	defer cancel()
	var cursor uint64
	for {
		envs, _, err := mb.Pull(ctx, rk.Mailbox(), cursor, 0, 25*time.Second)
		if ctx.Err() != nil {
			return fmt.Errorf("no bundle within %s; run nfltr org move receive again (same receive key), or carry it as a file (send --out, receive --from)", *wait)
		}
		if err != nil {
			fmt.Fprintf(e.stderr, "waiting for the bundle: %v\n", err)
			time.Sleep(5 * time.Second)
			continue
		}
		for _, env := range envs {
			cursor = env.Seq
			if err := import1(env.Payload); err != nil {
				fmt.Fprintf(e.stderr, "a bundle on the relay was refused: %v\n", err)
				continue
			}
			_ = mb.Ack(ctx, rk.Mailbox(), cursor)
			return nil
		}
	}
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the owner names the file
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// moveSend is the old machine's side: the fresh CRL, the fence and the
// sealed bundle (orgissuer.Send), sent through the relay (and written to
// --out). Run again, it sends the same bundle again. With --restored (a
// copy restored from a backup) the copy first takes what the lost issuer
// last published (takePublished).
func moveSend(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org move send", flag.ContinueOnError)
	to := fs.String("to", "", "the new machine's receive `key`, nfltr-move1:... (nfltr org move receive prints it; required)")
	out := fs.String("out", "", "also write the sealed bundle to `FILE`, for nfltr org move receive --from")
	restored := fs.Bool("restored", false, "this directory is a copy restored from a backup: first take what the lost issuer last published (its CRL, signed status and member log), so what was revoked since the backup stays revoked; codes made before are void")
	var memberCRLs []string
	fs.Func("crl", "with --restored: a member's crl.der (`FILE`, copied from <config dir>/org/machine with the status.json and log.jsonl beside it; repeat for several): the restore takes the newest of these, this machine's own and the relay's, so a relay that withholds a newer CRL is outvoted", func(v string) error {
		memberCRLs = append(memberCRLs, v)
		return nil
	})
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if *to == "" || fs.NArg() != 0 {
		return usageError{errors.New("--to is required")}
	}
	rk, err := orgissuer.ParseReceiveKey(*to)
	if err != nil {
		return err
	}
	if !orgissuer.Exists(e.dir) {
		return orgissuer.ErrNoOrganisation
	}
	if len(memberCRLs) > 0 && !*restored {
		return usageError{errors.New("--crl is for --restored")}
	}
	if *restored {
		if err := takePublished(e, memberCRLs, *to); err != nil {
			return err
		}
	}
	sealed, err := orgissuer.Send(e.confDir(), rk, e.now())
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "fenced: this machine's issuer acts no more; the organisation goes to receive key %s\n", rk.Fingerprint())
	if refs, _ := filepath.Glob(filepath.Join(e.dir, "root-*.enclave")); len(refs) > 0 {
		fmt.Fprintln(e.stdout, "The root stays in this Mac's Secure Enclave, which no copy carries: its rule changes and renewals are still approved here. If this Mac is lost, the two recovery keys make a new root on the machine the issuer moves to: nfltr org rotate --recovery-key-file FILE")
	}
	if *out != "" {
		if err := atomicfile.Write(*out, sealed, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "sealed bundle written to %s (%d bytes): nfltr org move receive --from %s on the new machine\n", *out, len(sealed), *out)
	}
	mb, err := e.mailbox()
	if err != nil {
		return err
	}
	if err := releaseHolds(e, mb); err != nil {
		return err
	}
	if len(sealed) > maxMailboxBundle {
		if *out != "" {
			return nil
		}
		return fmt.Errorf("the sealed bundle (%d bytes) is more than the relay carries in one message: run again with --out FILE and carry the file", len(sealed))
	}
	sum := sha256.Sum256(sealed)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := transportcli.DeclareOrg(mb, mailboxclient.ShareMember).Append(ctx, rk.Mailbox(), sealed,
		mailboxclient.AppendOptions{IdempotencyKey: hex.EncodeToString(sum[:16]), ContentType: "application/octet-stream"}); err != nil {
		return fmt.Errorf("the bundle is sealed and kept, not sent (run again to send it, or --out FILE): %w", err)
	}
	fmt.Fprintf(e.stdout, "sent the sealed bundle (%d bytes) through the relay; run again to send it again\n", len(sealed))
	return nil
}

// takePublished is a restore from a backup's first step (relay
// spec/orgmove/OrgMove.tla Revive): the copy takes what the lost issuer
// last published (its CRL, its signed status and the member log), the
// newest of what the relay holds, what the members' files beside each
// --crl hold and this machine's own member directory (orgissuer.Restore
// refuses it, nothing written, unless it is all this issuer's, of one CRL,
// quiet and not older than the copy's own; OrgMove.tla OfferAny). A copy
// fenced already (send run again) takes nothing: Send resends its bundle.
func takePublished(e env, memberCRLs []string, to string) error {
	var root *x509.Certificate
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	iss, err := s.Open()
	if err == nil {
		root = iss.Root()
	}
	s.Unlock()
	if errors.Is(err, orgpki.ErrMoved) {
		return nil
	}
	if err != nil {
		return err
	}
	var fleet []orgpki.Published
	for _, f := range memberCRLs {
		p, err := orgissuer.MemberPublished(filepath.Dir(f))
		if err == nil {
			p.CRL, err = os.ReadFile(f) // #nosec G304 -- the owner names the file
		}
		if err != nil {
			return fmt.Errorf("restored: --crl: %w", err)
		}
		fleet = append(fleet, p)
	}
	mb, err := e.mailbox()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	now := e.now()
	relay, relayErr := orgenrol.Published(ctx, transportcli.DeclareOrg(mb, mailboxclient.ShareMember), root, now)
	took, err := orgissuer.Restore(e.confDir(), relay, now, fleet...)
	if errors.Is(err, orgpki.ErrIncomplete) {
		if relayErr != nil {
			err = fmt.Errorf("%w (the relay: %w)", err, relayErr)
		}
		return fmt.Errorf("restored: %w\nNothing was changed. The restored issuer would forget a revocation, so give it what a member holds. From a machine of the organisation that was running after the old issuer stopped:\n  mkdir member; for f in crl.der status.json log.jsonl; do scp MACHINE:.config/nfltr/org/machine/$f member/; done\n  nfltr org move send --restored --crl member/crl.der --to %s", err, to)
	}
	if err != nil {
		return fmt.Errorf("restored: %w", err)
	}
	from := "the published CRL"
	if crl, err := x509.ParseRevocationList(relay.CRL); err != nil {
		from = "a member's CRL (the relay holds none)"
	} else if crl.Number.Cmp(big.NewInt(took.CRL)) != 0 {
		from = fmt.Sprintf("a member's CRL, newer than the relay's #%s", crl.Number)
	}
	fmt.Fprintf(e.stdout, "restored: took %s #%d; codes made before the restore are void\n", from, took.CRL)
	if len(took.Revoked) > 0 {
		fmt.Fprintf(e.stdout, "revoked since the backup, and still revoked: %s\n", strings.Join(took.Revoked, ", "))
	}
	return nil
}

// serveStopWait: how long move send waits for this machine's issuer
// service (nfltr node, nfltr up) to stop at the fence: one round of
// its loop (a long-poll and its answers) at most.
const serveStopWait = 2 * time.Minute

// releaseHolds gives this machine's relay holds of the organisation's
// shared mailboxes up, after the fence, once no issuer service runs here
// (it holds the serve lock meanwhile): the new machine's issuer takes
// them (relay spec/orgmove/OrgHolds.tla Lock, Release).
func releaseHolds(e env, mb orgenrol.Mailbox) error {
	t, err := readTombstone(e)
	if err != nil {
		return err
	}
	wait := e.serveWait
	if wait <= 0 {
		wait = serveStopWait
	}
	lctx, lcancel := context.WithTimeout(context.Background(), wait)
	defer lcancel()
	unlock, err := orgenrol.HoldServeLock(lctx, e.dir)
	if err != nil {
		return fmt.Errorf("an issuer service on this machine still serves the organisation after %s (nfltr up stops at the fence): stop it and run send again; the bundle is sealed and kept, not sent: %w", wait, err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := orgenrol.ReleaseHolds(ctx, transportcli.DeclareOrg(mb, orgenrol.ShareRelease), t.orgID); err != nil {
		return fmt.Errorf("this machine's holds of the organisation's mailboxes are not given up, so the new machine could not publish (run send again; a relay older than the release refuses it); the bundle is sealed and kept, not sent: %w", err)
	}
	fmt.Fprintln(e.stdout, "gave up this machine's holds of the organisation's mailboxes: the new machine's issuer takes them")
	return nil
}

// moveFinish deletes the old machine's copies of the moved keys once the
// new machine publishes a CRL past the one signed at the fence.
func moveFinish(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org move finish", flag.ContinueOnError)
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{errors.New("usage: nfltr org move finish")}
	}
	t, err := readTombstone(e)
	if err != nil {
		return err
	}
	if t.fence.Act != orgpki.ActMoved {
		return errors.New("this organisation has not moved (nfltr org move send fences it first)")
	}
	pub, _, err := publishedCRL(e, t.root, e.now())
	if err != nil {
		return fmt.Errorf("the new machine's CRL is not known (%w): finish once it serves", err)
	}
	if pub <= t.crl {
		return fmt.Errorf("the published CRL is #%d, the one signed at the fence: the new machine does not serve yet (nfltr org status there); finish deletes the keys here", pub)
	}
	removed, err := orgissuer.Finish(e.confDir())
	for _, p := range removed {
		fmt.Fprintf(e.stdout, "deleted %s\n", p)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "the fenced log stays at %s. Wipe this disk's free space or the disk itself: a copy taken before holds the keys.\n", filepath.Join(e.dir, orgissuer.LogFile))
	return nil
}

type tombstone struct {
	orgID string
	root  *x509.Certificate // the organisation's current root, as the log names it
	crl   int64             // the last CRL Number the log has
	fence orgpki.Entry      // the log's last line
}

// readTombstone reads this machine's log, verified, with no key.
func readTombstone(e env) (tombstone, error) {
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return tombstone{}, err
	}
	defer s.Unlock()
	lines, err := s.Lines()
	if err != nil {
		return tombstone{}, err
	}
	entries, _, err := orgpki.VerifyLog(lines)
	if err != nil {
		return tombstone{}, err
	}
	pins, err := orgpki.ReadPins(lines)
	if err != nil {
		return tombstone{}, err
	}
	t := tombstone{orgID: pins.OrgID, root: pins.Root, fence: entries[len(entries)-1]}
	for _, en := range entries {
		if en.Act == orgpki.ActCRL {
			t.crl = en.Number
		}
	}
	return t, nil
}

// statusMoved is nfltr org status on the old machine after a move.
func statusMoved(e env) error {
	t, err := readTombstone(e)
	if err != nil {
		return err
	}
	keys := "deleted (nfltr org move finish)"
	if _, err := os.Stat(filepath.Join(e.dir, orgissuer.IssuerKeyFile)); err == nil {
		keys = "still here: nfltr org move finish once the new machine serves"
	}
	fmt.Fprintf(e.stdout, "organisation %s\nmoved to receive key %s at %s; not served here (CRL #%d was the last signed here)\nkeys: %s\n",
		t.orgID, t.fence.Key, t.fence.Time.UTC().Format(time.RFC3339), t.crl, keys)
	return nil
}

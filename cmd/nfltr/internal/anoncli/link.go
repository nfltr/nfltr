// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/internal/platform/filelock"
)

// A pass link (an app's "Link a computer") is an
// ordinary share whose one file is PassLinkName holding JSON []HeldPass:
// the relay sees a share like any other. A receiver keeps the passes in
// its own data, never as a file in the user's folder: Accept declines a
// pass link (ErrPassLink); AcceptPasses takes one.
const PassLinkName = ".nfltr-plus-passes.json" // #nosec G101 -- a file name, not a credential

// maxLinkBytes bounds a pass link (a small batch: re-link to top up).
const maxLinkBytes = 64 << 10

// HeldPass is an unspent Plus pass as an app keeps it and a link carries
// it: its tier and when its key expires. Any listed relay takes it (the
// issuer holds the one spent set); a "relay" stored by an older app is
// ignored.
type HeldPass struct {
	Tier    string    `json:"tier"`
	Expires time.Time `json:"expires"`
	Pass    []byte    `json:"pass"`
	// Refused: a relay refused it, on its word alone, so it is used only
	// once no other pass is left (Passes.Retake). No link carries one.
	Refused bool `json:"refused,omitempty"`
	// For is the transfer (its offer's manifest) it was last used for, and
	// Arrived the bytes of that one's files that came complete by the
	// relay: past the free plan's (Bound), it is For's alone.
	For     string `json:"for,omitempty"`
	Arrived int64  `json:"arrived,omitempty"`

	release func() // of filePasses: another run may take it again
}

// Bound: the pass counts as used: only the transfer it is For goes on with it.
func (p HeldPass) Bound() bool { return p.Arrived > MaxShare }

// ErrPassLink is a pass link received as files: declined, nothing written.
var ErrPassLink = errors.New("this code links Plus passes to a computer, it shares no files; nothing was written and the sender keeps its passes: on a computer, run nfltr receive <code> to link it")

// IsPassLink is whether the offer is a pass link.
func (o offer) IsPassLink() bool { return slices.Contains(o.Names, PassLinkName) }

// AcceptPasses receives a pass link (into a private temporary directory
// in dir, removed after) and returns its passes; an offer that is no pass
// link is declined.
func (in *Incoming) AcceptPasses(ctx context.Context, dir string) ([]HeldPass, error) {
	o := in.Offer
	if !o.IsPassLink() || o.Files != 1 || o.Dirs != 0 || o.Bytes > maxLinkBytes {
		in.Decline(ctx)
		return nil, errors.New("this code shares files, it links no Plus passes; nothing was received and the sender was told: ask for the code on the phone's Plus, Link a computer")
	}
	tmp, err := os.MkdirTemp(dir, "plus-link-")
	if err != nil {
		in.Decline(ctx)
		return nil, err
	}
	defer os.RemoveAll(tmp)
	in.passLink = true
	if _, err := in.Accept(ctx, tmp, nil); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(tmp, PassLinkName)) // #nosec G304 -- the temporary directory made above
	var ps []HeldPass
	if err == nil {
		err = json.Unmarshal(b, &ps)
	}
	if err != nil || len(ps) == 0 {
		return nil, errors.New("the phone's pass link did not read; update the app and nfltr, then link again")
	}
	return ps, nil
}

// PassFile is the CLI's Plus passes: plus-passes.json in its config dir.
func PassFile() string {
	return filepath.Join(filepath.Dir(cliconfig.ConfigPath()), "plus-passes.json")
}

// ReadPasses is the unexpired passes in file (none, or a file that does
// not read: nil).
func ReadPasses(file string) []HeldPass {
	ps, _ := readPasses(file)
	return ps
}

// readPasses is ReadPasses; a file that is there and does not read is an
// error (an empty one, a crash's, holds none).
func readPasses(file string) ([]HeldPass, error) {
	b, err := os.ReadFile(file) // #nosec G304 -- the app's own pass file
	if errors.Is(err, os.ErrNotExist) || err == nil && len(b) == 0 {
		return nil, nil
	}
	var ps []HeldPass
	if err == nil {
		err = json.Unmarshal(b, &ps)
	}
	if err != nil {
		return nil, fmt.Errorf("the pass file %s does not read: %w", file, err)
	}
	now := time.Now()
	return slices.DeleteFunc(ps, func(p HeldPass) bool { return !now.Before(p.Expires) }), nil
}

// UpdatePasses makes the passes in file what change returns of them, under
// a lock across processes (file.lock), so runs that take and give back
// passes at once lose none. The file is replaced whole (0600, its temp
// file too); on an error it is as it was, and one that does not read is
// never replaced, as it may hold passes.
func UpdatePasses(file string, change func([]HeldPass) []HeldPass) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	unlock, err := filelock.Lock(file + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	ps, err := readPasses(file)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(change(ps)) // #nosec G117 -- the passes themselves, written 0600 to the app's own dir
	if err := atomicfile.Write(file, b, 0o600); err != nil && !errors.Is(err, atomicfile.ErrDirNotSynced) {
		return err
	}
	return nil // not synced: every process reads the new file already
}

// AddPass is ps with p, once: a pass ps holds already stays as it is.
func AddPass(ps []HeldPass, p HeldPass) []HeldPass {
	if slices.ContainsFunc(ps, func(h HeldPass) bool { return bytes.Equal(h.Pass, p.Pass) }) {
		return ps
	}
	return append(ps, p)
}

// SetPass is ps with p in place of the pass it is, else added.
func SetPass(ps []HeldPass, p HeldPass) []HeldPass {
	if i := slices.IndexFunc(ps, func(h HeldPass) bool { return bytes.Equal(h.Pass, p.Pass) }); i >= 0 {
		ps[i] = p
		return ps
	}
	return append(ps, p)
}

// DropPass is ps without p.
func DropPass(ps []HeldPass, p HeldPass) []HeldPass {
	return slices.DeleteFunc(ps, func(h HeldPass) bool { return bytes.Equal(h.Pass, p.Pass) })
}

// PickPass is the pass of ps for transfer, of tier ("": any), one a relay
// refused or not as refused says, that free (nil: any) takes: the one
// transfer used before, else one no transfer used, else one whose transfer
// did not use it up. ps holds it on, as For transfer. nil: none.
func PickPass(ps []HeldPass, tier, transfer string, refused bool, free func(HeldPass) bool) *HeldPass {
	for _, may := range []func(HeldPass) bool{
		func(p HeldPass) bool { return p.For == transfer },
		func(p HeldPass) bool { return p.For == "" },
		func(p HeldPass) bool { return !p.Bound() },
	} {
		for i, p := range ps {
			if p.Refused == refused && (tier == "" || p.Tier == tier) && may(p) && (free == nil || free(p)) {
				if p.For != transfer {
					ps[i].For, ps[i].Arrived = transfer, 0
				}
				p = ps[i]
				return &p
			}
		}
	}
	return nil
}

// filePasses is the CLI's Passes: those in file, which other nfltr
// processes use too. A pass in use is locked (a file of its own beside
// file), so a run that dies frees its pass.
type filePasses struct{ file string }

func (f *filePasses) lock(p HeldPass) string {
	h := sha256.Sum256(p.Pass)
	return f.file + "." + hex.EncodeToString(h[:6]) + ".lock"
}

func (f *filePasses) take(transfer string, refused bool) (p *HeldPass, err error) {
	if _, err := os.Stat(f.file); errors.Is(err, os.ErrNotExist) { // never linked
		return nil, nil
	}
	var release func()
	if err := UpdatePasses(f.file, func(ps []HeldPass) []HeldPass {
		p = PickPass(ps, "", transfer, refused, func(p HeldPass) (ok bool) {
			release, err = filelock.TryLock(f.lock(p))
			return err == nil
		})
		return ps
	}); err != nil {
		if release != nil {
			release()
		}
		return nil, err // not offered twice
	}
	if p == nil {
		return nil, ErrNoPass{NoPassRefused, errors.New("no linked Plus pass is left; link this computer again")}
	}
	p.release = release
	return p, nil
}

func (f *filePasses) Take(_ context.Context, transfer string) (*HeldPass, error) {
	return f.take(transfer, false)
}

func (f *filePasses) Retake(transfer string) *HeldPass { p, _ := f.take(transfer, true); return p }

func (f *filePasses) Return(p *HeldPass) error {
	if p.release != nil {
		defer p.release()
	}
	return UpdatePasses(f.file, func(ps []HeldPass) []HeldPass { return SetPass(ps, *p) })
}

func (f *filePasses) Drop(p *HeldPass) {
	// Not written, it is offered again; the issuer refuses it then.
	_ = UpdatePasses(f.file, func(ps []HeldPass) []HeldPass { return DropPass(ps, *p) })
	if p.release != nil {
		p.release()
		_ = os.Remove(f.lock(*p))
	}
}

// WithFilePasses is ctx whose inbox may open a share for its own person's device
// with the passes in file, those there as it opens (InboxPass.Own).
func WithFilePasses(ctx context.Context, file string) context.Context {
	return WithPasses(ctx, &filePasses{file: file})
}

// WithLinkedPasses is ctx whose shares use the passes in file, when it
// holds any: at any listed relay, up to the largest cap of their tiers'
// keys (nfltr send's, and a computer app's that linked).
func WithLinkedPasses(ctx context.Context, file string) context.Context {
	ps := ReadPasses(file)
	if len(ps) == 0 {
		return ctx
	}
	max := MaxShareOf(ctx)
	for _, k := range PlusKeys(ctx) {
		if k.Cap > max && time.Now().Before(k.Expires) && slices.ContainsFunc(ps, func(p HeldPass) bool { return p.Tier == k.Tier }) {
			max = k.Cap
		}
	}
	return WithPasses(WithMaxShare(ctx, max), &filePasses{file: file})
}

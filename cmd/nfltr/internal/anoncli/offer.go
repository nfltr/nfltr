// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nfltr/nfltr/internal/platform/proxyurl"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/xfer"
)

// The control words on the box's session (anonshare.Session.Pair: each a
// sealed WORD), before and after the transfer on nf1.
const (
	recOffer   = "OFFER"
	recAccept  = "ACCEPT"
	recDecline = "DECLINE"
	recEnd     = "END"     // the sender's end word, after the receiver's OK
	recPath    = "PATH"    // the receiver's path changed: pathDirect, pathDirectLAN, pathPunched or pathRelayed, then why relayed (an accepted nf1 session knows only direct or relayed)
	recUsed    = "USED"    // of a device at an inbox's share: its transfer used the share's pass up (inboxVia.end)
	recKept    = "KEPT"    // the receiver has every file: said when a pause cut the session its answer goes on (pause.go)
	recBusy    = "BUSY"    // the receiver is at work on what it holds (the check of a resumed stage, the verify and commit): sent every busyEvery while that lasts, when no session moves a byte
	recArrived = "ARRIVED" // 8 bytes: those of the files that came complete by the relay in this receive (Incoming.sayArrived); to a sender whose offer says Plus
	recMoving  = "MOVING"  // the transfer moves where the relay sees none of it (Incoming.sayMoving); to a sender whose offer says Moving
)

// sessKept is the receiver's answer on the transfer's final nf1 session,
// behind its OK: it keeps what it committed (the names are the offer's).
// The sender says sent only once it read it, and reads it before it
// closes the session or says END (Outgoing.sayEnd); xfer reads nothing on
// a session after its answer.
const sessKept = 'K'

// A PATH record's first byte: the receiver's path now.
const (
	pathRelayed   = 0
	pathDirect    = 1 // direct over the internet
	pathDirectLAN = 2 // direct over the local network
	pathPunched   = 3 // at an address only the relay named (ReasonPunched)
)

// A PATH record's second byte: why the receiver is relayed (0: not known,
// or direct), as the end-of-share report says it.
var pathWhy = []string{1: ReasonRelayOnly, 2: ReasonPeerRelayOnly, 3: ReasonNoRoute, 4: ReasonUDPBlocked, 5: ReasonDirectLost, 6: ReasonRelayFaster}

// whyByte is why's PATH byte (0: none).
func whyByte(why string) byte {
	for i, w := range pathWhy {
		if w != "" && w == why {
			return byte(i)
		}
	}
	return 0
}

// DefaultRelay is the hosted relay's host.
func DefaultRelay() string {
	return strings.TrimSuffix(proxyurl.HostedRelayServer, ":443")
}

// offer is the OFFER record: what the receiver is asked to accept.
type offer struct {
	Names []string `json:"names"` // the top-level names, as they will land
	Files int      `json:"files"`
	Dirs  int      `json:"dirs"`
	Bytes int64    `json:"bytes"`
	// Manifest is xfer's manifest SHA-256 (hex): the transfer id, the one
	// transfer the sender's nf1 address serves (share.go), and the name
	// of the receiver's stage.
	Manifest string `json:"manifest"`
	// Marks are what a list of names does not show; nil: the sender's version
	// does not say it.
	Marks *Marks `json:"marks,omitempty"`
	// Direct, when not 0, says that the share is over the Direct bytes the
	// relay carries of it and goes only directly (directonly.go).
	Direct int64 `json:"direct,omitempty"`
	// Paused, when not "", says that the relay's free relay is paused, so
	// that the share goes only directly too, whatever its size: pausedMonth
	// until the 1st, else pausedNow.
	Paused string `json:"paused,omitempty"`
	// Plus: the share has a Plus pass, and the sender takes the word
	// recArrived.
	Plus bool `json:"plus,omitempty"`
	// Moving: the sender takes the word recMoving.
	Moving bool `json:"moving,omitempty"`
}

// Marks counts an offer's files that a person may not expect in it.
type Marks struct {
	Hidden int `json:"hidden"` // under a name that starts with a dot
	Runs   int `json:"runs"`   // programs, by their mode or their name's end
}

// runs are the ends of the names of files that a double click runs.
var runs = []string{".app", ".apk", ".bat", ".cmd", ".com", ".command", ".cpl", ".desktop", ".exe", ".hta", ".jar", ".js", ".jse", ".lnk", ".msi", ".pif", ".pkg", ".ps1", ".reg", ".scr", ".sh", ".url", ".vbe", ".vbs", ".wsf"}

func (m *Marks) count(e xfer.Entry) {
	if e.Dir {
		return
	}
	if strings.HasPrefix(e.Path, ".") || strings.Contains(e.Path, "/.") {
		m.Hidden++
	}
	if e.Mode&0o111 != 0 || slices.Contains(runs, strings.ToLower(path.Ext(e.Path))) {
		m.Runs++
	}
}

// Dotted are the offered names that start with a dot: one of them, put in a
// home directory, may be a program's settings (.bashrc).
func (o offer) Dotted() (names []string) {
	for _, n := range o.Names {
		if strings.HasPrefix(n, ".") {
			names = append(names, termtext.Safe(n))
		}
	}
	return names
}

// Notes are the lines between the offer and its question. Nothing is refused
// for what they say.
func (o offer) Notes() string {
	var b strings.Builder
	b.WriteString(o.directLine())
	switch m := o.Marks; {
	case m == nil:
		b.WriteString("The sender's version does not say whether some are hidden or are programs.\n")
	case m.Hidden > 0 || m.Runs > 0:
		fmt.Fprintf(&b, "Among the files: %d hidden (a name that starts with a dot), %d that can run as a program.\n", m.Hidden, m.Runs)
	}
	if d := o.Dotted(); len(d) > 0 {
		fmt.Fprintf(&b, "Careful: %s would be hidden where it lands, and a program may read such a file as its settings.\n", xfer.NameList(d))
	}
	return b.String()
}

// ErrBadOffer is an OFFER whose name Name is no plain file name (a path, a
// parent, a stage of xfer's), or is given twice: Claim refuses it, since
// whoever receives joins the names to a directory.
type ErrBadOffer struct{ Name string }

func (e ErrBadOffer) Error() string {
	n := []rune(e.Name)
	return fmt.Sprintf("the sender offers %q, which is not a plain file name or is given twice; nothing was received and the sender was told: ask the sender to update nfltr or Ferryit, then share again", string(n[:min(len(n), 80)]))
}

// checkNames: the offered names are plain file names, each once.
func (o offer) checkNames() error {
	seen := make(map[string]bool, len(o.Names))
	for _, n := range o.Names {
		if n == "." || strings.ContainsAny(n, "/\\\x00") || !filepath.IsLocal(n) || strings.HasPrefix(n, xfer.StagePrefix) || seen[n] {
			return ErrBadOffer{n}
		}
		if err := xfer.NameHere(n); err != nil {
			return err
		}
		seen[n] = true
	}
	return nil
}

// of reports whether m is the transfer o words: the same names, counts and
// bytes, and nothing under a name o does not say.
func (o offer) of(m xfer.Manifest) bool {
	is := summarize(m)
	if !slices.Equal(is.Names, o.Names) || is.Files != o.Files || is.Dirs != o.Dirs || is.Bytes != o.Bytes || o.Marks != nil && *o.Marks != *is.Marks {
		return false
	}
	names := make(map[string]bool, len(o.Names))
	for _, n := range o.Names {
		names[n] = true
	}
	for _, e := range m.Entries {
		if top, _, _ := strings.Cut(e.Path, "/"); !names[top] {
			return false
		}
	}
	return true
}

func (o offer) String() string { return o.Over(o.Bytes) }

// Over is String beside limit, which the share is over (anonshare.Over).
func (o offer) Over(limit int64) string {
	names := make([]string, len(o.Names)) // the sender's words, read right before "Accept?"
	for i, n := range o.Names {
		names[i] = termtext.Safe(n)
	}
	what := xfer.NameList(names)
	kind := fmt.Sprintf("%d file", o.Files)
	if o.Files != 1 {
		kind += "s"
	}
	if o.Dirs > 0 {
		kind = fmt.Sprintf("%d director%s, %s", o.Dirs, map[bool]string{true: "y", false: "ies"}[o.Dirs == 1], kind)
	}
	return fmt.Sprintf("%s (%s, %s)", what, kind, size(anonshare.Over(o.Bytes, limit)))
}

// size is n in the one unit that every text of a share uses: decimal, as the
// relay's limits are (5 GB is 5,000,000,000 bytes).
func size(n int64) string { return anonshare.Size(n) }

func summarize(m xfer.Manifest) offer {
	o := offer{Marks: new(Marks)}
	for _, e := range m.Entries {
		o.Marks.count(e)
		if !strings.Contains(e.Path, "/") {
			o.Names = append(o.Names, e.Path)
		}
		if e.Dir {
			o.Dirs++
		} else {
			o.Files++
			o.Bytes += e.Size
		}
	}
	return o
}

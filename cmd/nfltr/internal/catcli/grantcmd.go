// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bufio"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/dustin/go-humanize"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/push"
	"golang.org/x/term"
)

// bytesFlag is a size as people write it: 50GiB, 500MB.
type bytesFlag struct {
	n    *int64
	zero bool // 0 is a value
}

func (b bytesFlag) String() string {
	if b.n == nil {
		return ""
	}
	return humanize.IBytes(uint64(max(*b.n, 0))) // #nosec G115 -- not negative
}

func (b bytesFlag) Set(s string) error {
	n, err := humanize.ParseBytes(s)
	if err != nil || n > math.MaxInt64 || n == 0 && !b.zero {
		return errors.New("want a size, as 50GiB or 500MB")
	}
	*b.n = int64(n)
	return nil
}

// grantFlags adds the limits of a new grant, g's own the defaults, and how
// long it is good for.
func grantFlags(fs *flag.FlagSet, g *inboxd.Grant, life time.Duration) (days *int) {
	fs.Var(bytesFlag{&g.Transfer, false}, "max-transfer", "the most one transfer brings, a `size`")
	fs.Var(bytesFlag{&g.Space, false}, "space", "the most that lies in the inbox from it at once, a `size`; taking files out makes room")
	fs.Var(bytesFlag{&g.RelayDay, true}, "relay-day", "the most that comes through the relay in a day (UTC), a `size`; 0: direct paths only")
	fs.IntVar(&g.Senders, "senders", g.Senders, "the most transfers at once, a `number`")
	return fs.Int("days", int(life/(24*time.Hour)), "how many `days` it is good for")
}

func grantOf(g *inboxd.Grant, days int, now time.Time) error {
	switch {
	case days < 1 || days > 3650:
		return errors.New("--days: want 1 to 3650")
	case g.Senders < 1 || g.Senders > 100:
		return errors.New("--senders: want 1 to 100")
	case g.Transfer > g.Space:
		return errors.New("--max-transfer is more than --space: no such transfer would fit")
	case inboxgrant.CheckName(g.Name) != nil:
		return fmt.Errorf("the name: want 1 to %d bytes of printable text", inboxgrant.MaxName)
	}
	g.Expires = now.Add(time.Duration(days) * 24 * time.Hour).Unix()
	return nil
}

// inboxServed refuses a new grant that nothing on this machine would serve.
func inboxServed() error {
	if inboxDir() == "" {
		return errors.New("the inbox is off: turn it on first (nfltr inbox on), then run this again")
	}
	if _, _, up := agenthold.Holder(inboxRelay(), linksHold); !up {
		return errors.New("nothing on this machine would serve it: nfltr up does, as this machine's service. Start it (nfltr daemon install; nfltr daemon status), then run this again")
	}
	return nil
}

func newGrant(holder string) inboxd.Grant {
	return inboxd.Grant{Holder: holder, Transfer: inboxd.MaxTransfer, Space: inboxd.MaxSpace, Senders: inboxd.MaxSenders, RelayDay: inboxd.MaxRelayDay}
}

// inboxLinkCmd is nfltr inbox link: a link that lets whoever has it put files
// here.
func inboxLinkCmd(args []string, stdout, stderr io.Writer) int {
	g := newGrant(inboxd.HolderLink)
	fs := flag.NewFlagSet("nfltr inbox link", flag.ContinueOnError)
	days := grantFlags(fs, &g, inboxd.GrantLinkLife)
	plain := fs.Bool("address", false, "print the bare address (nf1...) instead of the https link, for scripts")
	name, code := grantArgs(fs, args, "name", stderr)
	if code >= 0 {
		return code
	}
	fail := func(err error) int { fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error())); return 1 }
	g.Name = name
	if name == "" {
		g.Name = unnamedLink
	}
	if err := grantOf(&g, *days, time.Now()); err != nil {
		return fail(err)
	}
	g, link, relay, err := newLink(g)
	if err != nil {
		return fail(err)
	}
	if *plain {
		link = g.Address
	}
	fmt.Fprintln(stdout, link)
	fmt.Fprintf(stderr, "Above is the link %s. Whoever has it can send files here until %s, and nothing else: up to %s a transfer, %s in all.\n%s\nWhat comes: nfltr inbox. End it: nfltr inbox revoke %[1]s\n",
		g.ID, time.Unix(g.Expires, 0).Local().Format("2006-01-02"), inboxd.Size(g.Transfer), inboxd.Size(g.Space), sendsWith(relay, *plain))
	return 0
}

// errLinksMany is as many links as the inbox serves at once.
type errLinksMany int

func (n errLinksMany) Error() string {
	return fmt.Sprintf("%d links into the inbox are good now, the most at once: end one (nfltr inbox grants lists them; nfltr inbox revoke <g...>)", int(n))
}

// newLink stores g with an address of its own and returns it and its link once
// the relay serves it: a link that is not served is ended again.
func newLink(g inboxd.Grant) (_ inboxd.Grant, link, relay string, err error) {
	if err := inboxServed(); err != nil {
		return g, "", "", err
	}
	s := grantsBeside(inboxLogPath())
	if n := liveLinks(s, time.Now()); n >= inboxd.GrantDoors-1 { // one door is the devices'
		return g, "", "", errLinksMany(n)
	}
	if relay, err = linkHost(); err != nil {
		return g, "", "", err
	}
	d, err := inboxd.NewDoor(relay)
	if err != nil {
		return g, "", "", err
	}
	g.Address, g.Key = d.Address, d.Key
	if g, err = s.Make(g, time.Now()); err != nil {
		return g, "", "", err
	}
	if err := s.Served(g.ID, d, linkWait); err != nil {
		_, _, rerr := s.Revoke(g.ID, time.Now())
		return g, "", "", errors.Join(fmt.Errorf("no link: %w. Check nfltr daemon status, then run this again", err), rerr)
	}
	link, err = push.LinkInto(g.Address)
	return g, link, relay, err
}

// sendsWith says how whoever has a link on relay sends by it. A browser opens
// neither a bare address nor a link whose relay the page may not reach.
func sendsWith(relay string, plain bool) string {
	run := "nfltr-send send '<the link>' <file>"
	switch {
	case plain:
		return "They run: nfltr-send send '<the address>' <file>"
	case connectcli.PageReaches(relay):
		return "They open it in a browser and choose files, or run: " + run
	}
	return "They run: " + run + " (a browser cannot: its relay is " + relay + ")"
}

var grantHelp = map[string]string{
	"nfltr inbox link": `nfltr inbox link: a link that lets whoever has it send files here, and nothing else

Usage:
  nfltr inbox link [<name>] [flags]

They need no account: they open the link in a browser and choose files, or run
nfltr-send send '<link>' <file>. The name is for you, in
nfltr inbox and in the directory their files land in. End it with
nfltr inbox revoke.

Examples:
  nfltr inbox link Support
  nfltr inbox link "Ana's scans" --days 7 --space 5GiB

Flags:
`,
	"nfltr inbox pair": `nfltr inbox pair: a QR that lets one device send files here, and nothing else

Usage:
  nfltr inbox pair [<name>] [flags]

The QR works once, for 10 minutes; a computer gives the text under it to
nfltr-send pair. A phone with Ferryit asks its person whether this machine may
send to it too (nfltr inbox send --to). Press Enter here only when your own device says to confirm on
this computer; what you type before the question does not count. End it with
nfltr inbox revoke.

Examples:
  nfltr inbox pair
  nfltr inbox pair "Ana's laptop" --days 90

Flags:
`,
	"nfltr inbox grants": `nfltr inbox grants: who outside the organisation can send files here

Usage:
  nfltr inbox grants [--json]

Examples:
  nfltr inbox grants

Flags:
`,
}

// grantArgs parses args with at most one argument; code >= 0 ends the
// command.
func grantArgs(fs *flag.FlagSet, args []string, what string, stderr io.Writer) (arg string, code int) {
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, grantHelp[fs.Name()]); fs.PrintDefaults() }
	pos, err := cliutil.ParseInterspersed(fs, args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return "", 0
	case err != nil:
		return "", 1
	case len(pos) > 1:
		fmt.Fprintf(stderr, "Error: unexpected argument %q: one %s at most, in quotes when it has spaces (%s -h)\n", pos[1], what, fs.Name())
		return "", 1
	case len(pos) == 1:
		return pos[0], -1
	}
	return "", -1
}

func liveLinks(s inboxd.Grants, now time.Time) (n int) {
	for _, g := range s.All() {
		if g.Holder == inboxd.HolderLink && g.Over(now) == nil {
			n++
		}
	}
	return n
}

// openPair opens a pairing's session and names its relay for the QR (a test's
// own). The hosted service carries one at a share relay, as nfltr send's; a
// relay of one's own carries it itself.
var openPair = func(ctx context.Context) (anonshare.Opened, string, error) {
	relay, cfg, err := linkRelay()
	if err != nil {
		return anonshare.Opened{}, "", err
	}
	if relay == anoncli.DefaultRelay() {
		return anoncli.OpenPair(ctx)
	}
	hc := http.DefaultTransport.(*http.Transport).Clone() //nolint:forcetypeassert // the standard library's
	hc.TLSClientConfig = cfg.RelayTLS
	o, err := anoncli.OpenPairAt(ctx, &anonshare.Client{Base: "https://" + relay, HTTP: relaytrust.Client(&http.Client{Transport: hc})}, relay)
	if errors.As(err, new(anoncli.ErrNotShareRelay)) {
		err = fmt.Errorf("the relay %s does no pairing: whoever runs it sets ANON_SHARE_ENABLED=true for nfltr-relay. A link needs nothing of it: nfltr inbox link <name>", relay)
	}
	return o, relay, err
}

// enters reads this terminal from now on (a test's own).
var enters = func() asker { return entersOn(os.Stdin) }

// asker shows a question on w and is whether Enter, and nothing before it, was
// pressed after that and before ctx ended.
type asker func(ctx context.Context, question string, w io.Writer) (bool, error)

// entersOn reads in from now on, for a question that comes later: whatever was
// typed or pasted before the question is dropped, and answers nothing.
func entersOn(in io.Reader) asker {
	var mu sync.Mutex
	asked, said := false, make(chan bool, 1)
	answer := func(yes bool) {
		mu.Lock()
		defer mu.Unlock()
		if asked {
			select {
			case said <- yes:
			default: // it was answered
			}
		}
	}
	over := make(chan struct{})
	go func() {
		defer close(over)
		r := bufio.NewReader(in)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			answer(strings.TrimRight(line, "\r\n") == "")
		}
	}()
	return func(ctx context.Context, question string, w io.Writer) (bool, error) {
		mu.Lock() // an Enter pressed at the sight of the question waits until it counts
		_, err := io.WriteString(w, question)
		asked = true
		mu.Unlock()
		if err != nil {
			return false, err
		}
		select {
		case yes := <-said:
			return yes, nil
		case <-over:
			select {
			case yes := <-said: // the last line
				return yes, nil
			default:
				return false, nil
			}
		case <-ctx.Done():
			return false, nil
		}
	}
}

var onTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) } // #nosec G115 -- a file descriptor

// inboxPair is nfltr inbox pair: a QR that lets one device, and no copy of
// what it read, send here from now on.
func inboxPair(args []string, stdout, stderr io.Writer) int {
	g := newGrant(inboxd.HolderDevice)
	fs := flag.NewFlagSet("nfltr inbox pair", flag.ContinueOnError)
	days := grantFlags(fs, &g, inboxd.GrantDevLife)
	name, code := grantArgs(fs, args, "name", stderr)
	if code >= 0 {
		return code
	}
	fail := func(err error) int { fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error())); return 1 }
	if g.Name = name; name == "" {
		g.Name = "device" // until it says its own
	}
	if err := grantOf(&g, *days, time.Now()); err != nil {
		return fail(err)
	}
	if err := inboxServed(); err != nil {
		return fail(err)
	}
	if !onTerminal() {
		return fail(errors.New("pairing asks you to press Enter, and this is no terminal: run nfltr inbox pair in one"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return pairAsking(ctx, g, name == "", stdout, stderr)
}

// pairAsking is inboxPair's pairing, asked on this terminal.
func pairAsking(ctx context.Context, g inboxd.Grant, named bool, stdout, stderr io.Writer) int {
	var ask asker
	g, unserved, err := pairDevice(ctx, g, named,
		func(q inboxgrant.QR) error {
			ask = enters()
			fmt.Fprintf(stderr, "Read this QR with the device that is to send files here. It works once, for 10 minutes.\nA computer runs nfltr-send pair, then pastes the line under the QR.\n")
			if err := anoncli.DrawQR(stderr, q.URL()); err != nil {
				return err
			}
			fmt.Fprintln(stdout, q.URL())
			return nil
		},
		func(ctx context.Context, device, me string) (bool, error) {
			return ask(ctx, fmt.Sprintf("%q read the QR. Does your own device say now: confirm on %s? Then press Enter. If it does not, somebody else read the QR: press Ctrl-C.\n", device, me), stderr)
		})
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	if unserved != nil {
		fmt.Fprintf(stderr, "Paired, but this machine is not reachable for it yet: %v. Check nfltr daemon status\n", unserved)
	}
	if g.Back != "" {
		fmt.Fprintf(stderr, "Paired: %s (%s) and this machine can send files to each other until %s. Send to it: nfltr inbox send --to %[2]s <file>. End both: nfltr inbox revoke %[2]s\n", termtext.Safe(g.Name), g.ID, time.Unix(g.Expires, 0).Local().Format("2006-01-02"))
		return 0
	}
	fmt.Fprintf(stderr, "Paired: %s (%s) can send files here until %s, and nothing else. End it: nfltr inbox revoke %[2]s\n", termtext.Safe(g.Name), g.ID, time.Unix(g.Expires, 0).Local().Format("2006-01-02"))
	return 0
}

// pairDevice pairs one device with this machine's inbox under g, which takes
// the device's own name when named by it: show has the QR to show, enter asks
// the person whether their device says to confirm on me, this machine. Nothing
// is stored before a yes, and nothing good stays when the device did not hear
// that it is paired. unserved: it is paired, and the relay does not serve the
// devices' address yet.
func pairDevice(ctx context.Context, g inboxd.Grant, named bool, show func(inboxgrant.QR) error, enter func(ctx context.Context, device, me string) (bool, error)) (_ inboxd.Grant, unserved, err error) {
	relay, err := linkHost()
	if err != nil {
		return g, nil, err
	}
	s := grantsBeside(inboxLogPath())
	d, err := s.Devices(relay)
	if err != nil {
		return g, nil, err
	}
	if g, err = pairAt(s, ctx, g, named, machineName(), d, inboxd.DevicesDoor, openPair, show, enter); err != nil {
		return g, nil, err
	}
	return g, s.Served(inboxd.DevicesDoor, d, linkWait), nil
}

// unsure is how long a grant is good that a device was told of, until the device
// said that it kept the pairing: one of a process that died between the two
// (send/spec/InboxPair.tla unsure-kept).
const unsure = 5 * time.Minute

// pairAt is pairDevice at door d, called door in the store, by the name me,
// over a session that open opens. A device that takes files too is paired both
// ways. What it had here from an earlier pairing ends.
func pairAt(s inboxd.Grants, ctx context.Context, g inboxd.Grant, named bool, me string, d inboxd.Door, door string, open func(context.Context) (anonshare.Opened, string, error), show func(inboxgrant.QR) error, enter func(ctx context.Context, device, me string) (bool, error)) (inboxd.Grant, error) {
	return pairBy(s, ctx, g, named, me, d, door, func(ctx context.Context, own inboxgrant.Door, key ed25519.PrivateKey, decide decidePair) error {
		return push.Show(ctx, open, own, key, show, decide)
	}, enter)
}

type decidePair = func(context.Context, inboxgrant.Device) (inboxgrant.Terms, error)

// pairBy is pairAt by exchange, which carries the two sides' words.
func pairBy(s inboxd.Grants, ctx context.Context, g inboxd.Grant, named bool, me string, d inboxd.Door, door string, exchange func(ctx context.Context, own inboxgrant.Door, key ed25519.PrivateKey, decide decidePair) error, enter func(ctx context.Context, device, me string) (bool, error)) (_ inboxd.Grant, err error) {
	if len(d.Key) != ed25519.SeedSize {
		return g, errors.New("the key of the address for devices is not one")
	}
	key := ed25519.NewKeyFromSeed(d.Key)
	own := key.Public().(ed25519.PublicKey) //nolint:forcetypeassert // an Ed25519 key's
	back, until := "", g.Expires
	err = exchange(ctx, inboxgrant.Door{Name: me, Kind: inboxgrant.KindComputer, Address: d.Address, Key: own, Device: own}, key,
		func(ctx context.Context, dev inboxgrant.Device) (inboxgrant.Terms, error) {
			none := inboxgrant.Terms{}
			if named {
				g.Name = dev.Name
			}
			yes, err := enter(ctx, dev.Name, me)
			if err != nil {
				return none, err
			}
			if !yes || ctx.Err() != nil {
				return none, push.ErrNotPressed
			}
			g.Device, g.Kind = dev.Key, inboxgrant.KindOf(dev.Kind)
			if back = dev.Back; back != "" {
				g.Expires = min(until, time.Now().Add(unsure).Unix())
			}
			if g, err = s.Make(g, time.Now()); err != nil {
				return none, err
			}
			return inboxgrant.Terms{Grant: g.ID, Expires: until, Transfer: g.Transfer, Space: g.Space, Senders: g.Senders, RelayDay: g.RelayDay}, nil
		})
	if err == nil && back != "" {
		g.Expires, g.Back, g.Door = until, back, door
		_, err = s.Keep(g.ID, time.Now(), func(o *inboxd.Grant) { *o = g })
	}
	switch {
	case err != nil && g.ID != "": // stored, and the device may not know
		_, _, rerr := s.Revoke(g.ID, time.Now())
		return g, errors.Join(fmt.Errorf("the device did not hear that it was paired (%w): nothing is paired. Run nfltr inbox pair again", err), rerr)
	case err != nil && ctx.Err() != nil:
		return g, errors.New("stopped: not paired")
	case err != nil:
		return g, err
	}
	return g, onlyPairing(s, g)
}

// onlyPairing ends the earlier permissions of g's device: else a removal would
// leave one good. That it had ended there needs no word any more; a computer may
// have a new key by then.
func onlyPairing(s inboxd.Grants, g inboxd.Grant) error {
	for _, o := range s.All() {
		if o.There && (o.Device.Equal(g.Device) || o.Name == g.Name) {
			if err := s.Told(o.ID); err != nil {
				return err
			}
		}
		if o.ID != g.ID && o.Device.Equal(g.Device) && o.Over(time.Now()) == nil {
			if err := endDevice(s, o.ID); err != nil {
				return fmt.Errorf("paired, but its earlier permission is still good: %w. End it: nfltr inbox revoke %s", err, o.ID)
			}
		}
	}
	return nil
}

// grantLine is a grant as nfltr inbox grants --json has it: never its
// address.
type grantLine struct {
	ID       string    `json:"grant"`
	Holder   string    `json:"holder"`
	Kind     string    `json:"kind,omitempty"` // a device's, when it said: phone, computer
	BothWays bool      `json:"both_ways"`      // this machine can send to it (nfltr inbox send --to)
	Name     string    `json:"name"`
	State    string    `json:"state"` // good, revoked, expired
	Expires  time.Time `json:"expires"`
	Holds    int64     `json:"holds"`
	Space    int64     `json:"space"`
	Transfer int64     `json:"max_transfer"`
	Senders  int       `json:"senders"`
	RelayDay int64     `json:"relay_day"`
}

func grantLines(s inboxd.Grants, root string, now time.Time) []grantLine {
	out := []grantLine{}
	for _, g := range s.All() {
		l := grantLine{ID: g.ID, Holder: g.Holder, Kind: g.Kind, BothWays: g.Back != "", Name: g.Name, State: "good", Expires: time.Unix(g.Expires, 0).UTC(), Space: g.Space, Transfer: g.Transfer, Senders: g.Senders, RelayDay: g.RelayDay}
		if why := g.Over(now); why != nil {
			l.State = why.Word
		}
		if st, err := s.State(g.ID); err == nil && root != "" {
			l.Holds, _ = st.Held(inboxd.PlaceOf(root, s.Dir), g, "")
		}
		out = append(out, l)
	}
	return out
}

// inboxGrants is nfltr inbox grants: who outside the organisation can send
// here.
func inboxGrants(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nfltr inbox grants", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the grants as JSON")
	arg, code := grantArgs(fs, args, "argument", stderr)
	if code >= 0 {
		return code
	}
	if arg != "" {
		fmt.Fprintf(stderr, "Error: unexpected argument %q (nfltr inbox grants [--json])\n", arg)
		return 1
	}
	ls := grantLines(grantsBeside(inboxLogPath()), inboxDir(), time.Now())
	if *asJSON {
		b, _ := json.MarshalIndent(ls, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	if len(ls) == 0 {
		fmt.Fprintln(stdout, "Nobody outside the organisation can send here. A link: nfltr inbox link <name>. One device of yours: nfltr inbox pair")
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "GRANT\tFOR\tNAME\tSTATE\tUNTIL\tHOLDS\tBOTH WAYS")
	for _, l := range ls {
		both := "no"
		if l.BothWays {
			both = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s of %s\t%s\n", l.ID, termtext.Safe(cmp.Or(l.Kind, l.Holder)), termtext.Safe(l.Name), l.State, l.Expires.Local().Format("2006-01-02"), inboxd.Size(l.Holds), inboxd.Size(l.Space), both)
	}
	_ = tw.Flush()
	sayWaits(stdout)
	if inboxDir() == "" {
		fmt.Fprintln(stdout, "The inbox is off, so none of them can send now: nfltr inbox on")
	}
	return 0
}

// inboxRevoke is nfltr inbox revoke: the end of an item's link, or of a grant.
func inboxRevoke(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || !inboxd.IsGrantID(args[0]) {
		return inboxRevokeLink(args, stdout, stderr)
	}
	g, was, err := grantsBeside(inboxLogPath()).Revoke(args[0], time.Now())
	switch {
	case errors.Is(err, inboxd.ErrNoGrant):
		fmt.Fprintf(stderr, "Error: there is no %s: nfltr inbox grants lists who can send here\n", args[0])
		return 1
	case err != nil:
		fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	case was:
		fmt.Fprintf(stdout, "%s had ended already.\n", g.Label())
		return 0
	}
	next := "A new link: nfltr inbox link <name>"
	if g.Holder == inboxd.HolderDevice {
		next = "To let it send again: nfltr inbox pair"
	}
	fmt.Fprintf(stdout, "Ended: %s puts nothing more here, and a transfer under way stops within a second or two. What arrived stays. %s\n", g.Label(), next)
	for _, x := range WaitsForPhones() {
		if !x.Device.Equal(g.Device) {
			continue
		}
		fmt.Fprintf(stdout, "%d item%s that others sent to it wait%s here, locked, and it gets none now. Paired again before their time ends, it does: nfltr inbox pair\n", x.Items, plural(x.Items), map[bool]string{true: "s"}[x.Items == 1])
	}
	return 0
}

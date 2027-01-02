// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

const cpUsage = `nfltr cp — copy files and directories to a remote serve --recv

Usage:
  nfltr cp <file|dir>... <target> [flags]

Sends the files and directories (each under its base name) to <target>,
a service of nfltr serve <service> --recv DIR, with nfltr-send's
transfer engine (github.com/nfltr/nfltr/send/xfer): each file's BLAKE3 root is
taken before the first byte goes, every chunk is verified against it as
it arrives, and nothing lands in DIR until every file on disk there is
its root; modes and modification times land with the files. Large
transfers run on up to 4 sessions at once. A cp that was cut (or
stopped) leaves only verified parts, in a stage inside DIR: the next cp
of the same files sends only what is missing. A name that already
exists in DIR refuses the whole transfer: nothing is written there and
cp exits 4. Only regular files and directories are sent; a symbolic
link or device in a source is a usage error; a source that changes
while it is sent is never landed.

The session is end to end encrypted in organisation mode (this machine
enrolled: nfltr join), or to a capability address nf1... (no account
needed: serve --recv DIR --address prints it; given with
--address-file <file>, or - for stdin, never on the command line, where
every user of the machine sees it): cp refuses plain
sessions, so the relay can neither read nor alter what lands on disk.
There is no --plain.

stderr carries nfltr pipe's JSON events (an open event per
session with its path, relayed; a path event at each move, direct or
relayed with its reason; a progress event every second: bytes_out of
total); on a terminal, only the progress, what the service answered
landed (nfltr: delivered: ...) and errors, as text (nfltr: <code>:
<message>). The exit status is pipe's (see nfltr pipe --help), 4 also
for a refused transfer or a target that is not a serve --recv service. 0 means the service
answered that the whole transfer landed. A cp that was cut or stopped
(SIGINT, SIGTERM) before that answer exits 6: nothing was delivered, or,
when every byte had gone already, the files may have landed, and the
message says so: run the same cp again to know. A machine that is not
online is waited for once, --open-timeout, also in the middle of a
transfer; an inbox switched off during one says so at once.

--link ends with a link to what was sent, served by the machine that
received it: this one can be switched off then. It goes to stdout, alone;
stderr says how long it is good for and how to end it. Whoever has it can
download, with no account, in a browser or with nfltr receive (nfltr-send
receive takes it too). With --once it is for one device: the first that
accepts it, which can go on after a lost connection; for everybody else it
was used. --address prints the link as its plain nf1... address. The other machine's inbox must allow it (nfltr
inbox on --links, there) and serve this version; one that does not is
said before the first byte goes.

Where that inbox keeps its files in a bucket, the link to one file may come
straight from the bucket: it works with both machines off, for 7 days, the
storage provider sees the downloads and could read the file, and it is not
counted. The inbox's owner chooses (nfltr inbox on --link-from, there), and
stderr says which kind it is. A link with --once always goes through the
machine.

--code ends with a code in place of a link, and the same code as a link, a
line each on stdout: for one device and 10 minutes, to read out or to open on
a phone. It is a code as nfltr send makes, so the Ferryit apps, a browser and
nfltr receive open it, and it gives at most 5 GB (a share's limit without an
account; said before anything is sent). The machine that received the files
shares them: this one can be switched off. nfltr inbox on --links, there,
allows codes too.

Examples:
  nfltr cp report.pdf laptop/inbox
  nfltr cp report.pdf nas/inbox --link    (end with a link nas serves)
  nfltr cp report.pdf nas/inbox --link --once    (a link for one device)
  nfltr cp report.pdf nas/inbox --code    (end with a code for a phone)
  nfltr cp build/ notes.txt ops/inbox
  nfltr cp release.tar.gz --address-file ~/inbox.addr

Flags:
`

// CpCmd implements `nfltr cp`.
func CpCmd(args []string) int { return cpCmd(args, nil, os.Stdout) }

// CpSource is nfltr cp of src to the one target in args (and cp's flags):
// what a caller has already, exactly (nfltr inbox send).
func CpSource(src *xfer.Source, args []string) int { return cpCmd(args, src, os.Stdout) }

func cpCmd(args []string, given *xfer.Source, stdout io.Writer) int {
	ev := &Events{W: os.Stderr, Format: StderrFormat(os.Stderr)}
	fs := flag.NewFlagSet("nfltr cp", flag.ContinueOnError)
	sf := addSessionFlags(fs)
	sf.stdin = os.Stdin
	sf.addClientCert(fs)
	exitWithParent := fs.Bool("exit-with-parent", false, "end the transfer and exit 8 when the process that started cp exits")
	plain := fs.Bool("address", false, "with --link: print the link as its plain nf1... address, for a script")
	once := fs.Bool("once", false, "with --link: a link for one device, the first that accepts it")
	link := fs.Bool("link", false, "end with a link to what was sent, on stdout, that the receiving machine serves (its inbox: nfltr inbox on --links)")
	code := fs.Bool("code", false, "end with a code for one device, good for 10 minutes, and the same as a link: the receiving machine shares what was sent (its inbox: nfltr inbox on --links)")
	fs.Lookup("plain").Usage = "refused: what lands on disk must not be alterable by the relay"
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, cpUsage)
		fs.PrintDefaults()
	}
	pos, err := cliutil.ParseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		_, code := usageError(ev, err)
		return code
	}
	srcs, target := pos, []string(nil) // --address-file names the target
	if *sf.addressFile == "" && len(pos) > 0 {
		srcs, target = pos[:len(pos)-1], pos[len(pos)-1:]
	}
	if given != nil && len(srcs) > 0 {
		_, code := usageError(ev, fmt.Errorf("unexpected argument %q", srcs[0]))
		return code
	}
	if len(srcs) == 0 && given == nil {
		_, code := usageError(ev, errors.New("want <file|dir>... <target>"))
		return code
	}
	if *sf.plain {
		_, code := usageError(ev, errors.New("cp refuses plain sessions: what lands on disk must not be alterable by the relay"))
		return code
	}
	if _, err := sf.target(target); err != nil && *sf.addressFile == "" {
		if _, ferr := os.Stat(target[0]); ferr == nil && len(srcs) > 0 {
			if _, terr := sf.target(srcs[:1]); terr == nil {
				err = fmt.Errorf("the target comes last: nfltr cp <file|dir>... <target> (%q is a file here, %q a target)", target[0], srcs[0])
			}
		}
		_, code := usageError(ev, err)
		return code
	}
	if *link && *code {
		_, code := usageError(ev, errors.New("--link and --code are two ways to pass on what was sent: give one (a link lasts 7 days, a code 10 minutes)"))
		return code
	}
	o, exit := sf.options(target, ev)
	if exit >= 0 {
		return exit
	}
	if !o.E2EE {
		_, code := usageError(ev, errors.New("cp needs this machine in an organisation (nfltr join), or an nf1... address: it refuses plain sessions"))
		return code
	}
	o.ExitWithParent = *exitWithParent
	src := given
	if src == nil {
		if src, err = xfer.NewSource(srcs); err != nil { // each file's root, before anything is sent
			_, code := usageError(ev, err)
			return code
		}
	}
	if *code {
		if err := codeTooBig(src); err != nil {
			_, code := usageError(ev, err)
			return code
		}
	}
	if (*once || *plain) && !*link {
		_, code := usageError(ev, errors.New("--once and --address say what link to end with: give --link too"))
		return code
	}
	o.link, o.once, o.plainLink, o.code, o.stdout = *link, *once, *plain, *code, stdout
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runCp(ctx, o, src)
}

// cpProgress is the pause between progress events: a program's progress bar
// moves.
var cpProgress = time.Second

// cpProgressEvent is cp's progress event: n of total file bytes sent.
func cpProgressEvent(target string, n, total int64) Event {
	return Event{Event: "progress", Target: target, BytesOut: &n, Total: &total, Message: fmt.Sprintf("%d of %d bytes sent", n, total)}
}

// cpCloseEvent is cp's close event: the files and bytes of the service's
// answer a, which cp has only inside the end-to-end encryption (it refuses
// plain sessions). They landed, and a terminal reads delivered, only when
// the service said OK; a refused transfer, or one a changed source ended
// (err), landed nothing, and the error event that follows says why.
func cpCloseEvent(session string, sent int64, a xfer.Answer, err error) Event {
	return Event{Event: "close", Session: session, BytesOut: &sent, Message: fmt.Sprintf("%d files, %d bytes", a.Files, a.Bytes),
		landed: err == nil && a.OK}
}

// errNotRecv is a target that is not a serve --recv service.
var errNotRecv = &nfnet.Error{Code: nfnet.CodeRefused, Message: "the target is not a serve --recv service"}

// errRecvVersion is a serve --recv service of another version (its hello
// names another nfltr-recv/N): one end's nfltr is older (F3).
var errRecvVersion = &nfnet.Error{Code: nfnet.CodeRefused, Message: "the target's serve --recv speaks another version: update nfltr on both ends (nfltr update), then cp again"}

// errNoLinks is a serve --recv service from before links: it ended the
// session on the Transfer that asks for one. No file byte has gone.
var errNoLinks = &nfnet.Error{Code: nfnet.CodeRefused, Message: "the other machine's nfltr is too old to make a link, and nothing was sent: update it there (nfltr update), or send without --link"}

// recvHello is the error of a recv service's first bytes b (nil: ours).
func recvHello(b []byte) error {
	switch {
	case string(b) == push.RecvHello:
		return nil
	case strings.HasPrefix(string(b), push.RecvHello[:strings.LastIndexByte(push.RecvHello, '/')+1]):
		return errRecvVersion
	}
	return errNotRecv
}

// mayHaveLandedSaid is the message of such an end, why its cause.
func mayHaveLandedSaid(target, why string) string {
	look := ""
	if machine, svc, ok := strings.Cut(target, "/"); ok && svc == "inbox" {
		look = " (or see what arrived, on " + machine + ": nfltr inbox; a link to it: nfltr inbox send <item>)"
	}
	return "the transfer ended while " + target + " had yet to say whether the files arrived: they may have landed there, or not. To know, run the same nfltr cp again" + look + ": it sends only what is missing, and says that a name exists when they are there. What happened: " + why
}

func runCp(ctx context.Context, o SessionOptions, src *xfer.Source) int {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	fail := func(err error, fallback nfnet.Code) int {
		ev := o.errorEvent(err, fallback)
		o.Events.Emit(ev)
		return ExitCodes[ev.Code]
	}
	// Only the service's answer says the transfer landed; without it cp
	// says nothing was delivered only when that is sure.
	var said push.Said
	maybe := func(why Event) int {
		o.Events.Emit(Event{Event: "error", Target: o.target(), Code: nfnet.CodeReset.String(), Reason: reasonMayHaveLanded, Message: mayHaveLandedSaid(o.target(), why.Message)})
		return ExitCodes[nfnet.CodeReset.String()]
	}
	stopped := func() int {
		if said.MayHaveLanded(false) {
			return maybe(Event{Message: "this nfltr cp was stopped"})
		}
		return fail(errors.New("stopped before the service's answer: nothing was delivered (a cp of the same files resumes)"), nfnet.CodeReset)
	}
	if o.ExitWithParent {
		WatchParent(ctx, cancel)
	}
	d, err := o.newDialer(func(e nfnet.Event) { o.Events.Emit(pathEvent(o.target(), e)) })
	if err != nil {
		return fail(err, nfnet.CodeUsage)
	}
	defer d.Close() //nolint:errcheck
	k := push.AtOnce(src)
	manifest, err := json.Marshal(src.Manifest)
	if err != nil {
		return fail(err, nfnet.CodeUsage)
	}
	t := push.Transfer{ID: push.TransferID(manifest), Sessions: byte(k), Link: o.link, Once: o.once, Code: o.code} // #nosec G115 -- k <= push.MaxAtOnce
	_, _ = rand.Read(t.Run[:])
	var mu sync.Mutex
	open := map[*nfnet.Conn]bool{}
	defer func() { // a stop never waits for the peer (as RunSession)
		mu.Lock()
		defer mu.Unlock()
		for s := range open {
			_ = s.Reset()
		}
	}()
	var again atomic.Bool // the first session had the service's hello
	// session opens one session of the transfer up to the service's
	// hello and the Transfer written.
	session := func() (*nfnet.Conn, error) {
		s, err := openSession(ctx, d, o)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		open[s] = true
		mu.Unlock()
		o.Events.Emit(Event{Event: "open", Target: o.target(), Session: s.Info().Session, Path: s.Info().Path, E2EE: new(o.E2EE)})
		hello := make(chan error, 1)
		go func() {
			b := make([]byte, len(push.RecvHello))
			_, err := io.ReadFull(s, b)
			if err == nil {
				err = recvHello(b)
			}
			if err == nil {
				err = push.WriteTransfer(s, t)
			}
			if err == nil && t.Link {
				err = linkHello(s, again.Load())
			}
			if err == nil && t.Code {
				err = codeHello(s, again.Load())
			}
			hello <- err
		}()
		select {
		case err = <-hello:
		case <-time.After(o.OpenTimeout):
			err = errNotRecv
		case <-ctx.Done():
			err = ctx.Err()
		}
		if err != nil {
			_ = s.Reset()
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				err = errNotRecv
			}
			if again.Load() && err == errNotRecv { //nolint:errorlint // set above: this cp had its hello before
				err = &nfnet.Error{Code: nfnet.CodeReset, Message: "the session ended before the service's first word"}
			}
			return nil, err
		}
		return s, nil
	}
	first, err := session()
	if err != nil {
		if ctx.Err() != nil {
			return stopped()
		}
		if refused := (*nfnet.Error)(nil); errors.As(err, &refused) {
			return fail(refused, 0) // e.g. e2ee_client_refused: not in the service's groups
		}
		return fail(err, nfnet.CodeUnreachable)
	}
	again.Store(true)
	var progress atomic.Int64
	_, total := src.Files()
	tick := time.NewTicker(cpProgress)
	defer tick.Stop()
	end := func(s *nfnet.Conn, ok bool) {
		mu.Lock()
		delete(open, s)
		mu.Unlock()
		if ok {
			_ = s.Close()
		} else {
			_ = s.Reset()
		}
	}
	final, sent, last := push.Stripe(ctx, src, k, first, session, end, &said, &progress, tick.C, func() {
		o.Events.Emit(cpProgressEvent(o.target(), progress.Load(), total))
	})
	if ctx.Err() != nil && final == nil {
		return stopped()
	}
	if final == nil {
		if push.Offline(last) { // the relay's word: why, and the next command
			if said.MayHaveLanded(false) {
				return maybe(o.errorEvent(last, 0))
			}
			return fail(last, 0)
		}
		if said.MayHaveLanded(false) {
			return maybe(o.errorEvent(sessionsEnded(last), nfnet.CodeReset))
		}
		return fail(sessionsEnded(last), nfnet.CodeReset)
	}
	end(final.S, true)
	a := final.Answer
	o.Events.Emit(cpCloseEvent(first.Info().Session, sent, a, final.Err))
	switch {
	case errors.Is(final.Err, xfer.ErrUnread): // what is there stays, for the same command
		return fail(fmt.Errorf("%w. Run the same command again then: it sends what is missing", final.Err), nfnet.CodeReset)
	case final.Err != nil:
		return fail(fmt.Errorf("%w: nothing was delivered; send it again", final.Err), nfnet.CodeReset)
	case a.OK && o.link:
		return sayLink(o, a.Link)
	case a.OK && o.code:
		return sayCode(o, a.Link)
	case a.OK:
		return 0
	case said.MayHaveLanded(true):
		return maybe(Event{Message: "a connection was lost, and then the transfer was refused: " + a.Message})
	}
	return fail(errors.New(a.Message), nfnet.CodeRefused)
}

// linkHello reads the service's word that it knows links. An end in its
// place is a service from before them, unless this cp (again) had the word
// on an earlier session: then it is a cut.
func linkHello(r io.Reader, again bool) error {
	return wordOn(r, push.LinkHello, errNoLinks, again)
}

// wordOn reads the service's word want; old is a service that ends the
// session in its place.
func wordOn(r io.Reader, want string, old error, again bool) error {
	b := make([]byte, len(want))
	_, err := io.ReadFull(r, b)
	switch {
	case err == nil && string(b) != want:
		return errRecvVersion
	case errors.Is(err, io.EOF) && !again:
		return old
	}
	return err
}

// sayLink ends a cp --link whose files landed: the link on stdout, what it
// is on stderr. An answer with none is an error (the files are there): what
// ran cp waits for a link.
func sayLink(o SessionOptions, l *xfer.Link) int {
	machine, _, _ := strings.Cut(o.target(), "/")
	fail := func(why string) int {
		next := "to try again, run there: nfltr inbox send"
		if l != nil && l.Item > 0 {
			next = fmt.Sprintf("%s %d", next, l.Item)
		}
		o.Events.Emit(Event{Event: "error", Target: o.target(), Code: nfnet.CodeRefused.String(), Reason: reasonNoLink, Message: "the files arrived, but there is no link to them: " + why + "; " + next})
		return ExitCodes[nfnet.CodeRefused.String()]
	}
	if l == nil {
		return fail("the other machine sent none")
	}
	if l.Error != "" {
		return fail(l.Error)
	}
	if _, _, err := signedURL(l.Address); err == nil && o.plainLink {
		return fail(fmt.Sprintf("its inbox gave one straight from its bucket, which has no plain address; for one that has, run there: nfltr inbox send %d --address", l.Item))
	}
	if l.Once != o.once { // a link for more than was asked
		return fail("the other machine made another kind of link")
	}
	if err := PrintLink(o.stdout, os.Stderr, *l, o.plainLink, machine, "there", fmt.Sprintf("on %s with: nfltr inbox revoke %d", machine, l.Item)); err != nil {
		return fail("the other machine sent something else")
	}
	return 0
}

// PrintLink prints link l, served by where, alone on stdout, and on stderr
// what a person needs to know of it: as an https link that a browser opens,
// or as its plain address. there is where nfltr inbox lists it ("" here);
// end is the command that ends it.
func PrintLink(stdout, stderr io.Writer, l xfer.Link, plain bool, where, there, end string) error {
	if isURL(l.Address) {
		return printSigned(stdout, stderr, l, where, there)
	}
	a, err := capaddr.Parse(l.Address)
	if err != nil {
		return err
	}
	text, how := l.Address, "with nfltr receive, then paste it"
	if !plain {
		if text, err = capaddr.Link(capaddr.LinkGet, a); err != nil {
			return err
		}
		if PageReaches(a.Relay) {
			how = "in a browser, or " + how
		} else {
			how += " (a browser cannot: its relay is " + a.Relay + ")"
		}
	}
	who, keep := fmt.Sprintf("or %d downloads. Whoever has it can download", l.Downloads), "Keep it as you would a password."
	if l.Once {
		if there != "" {
			there = " " + there
		}
		who = "for one device. The first that accepts it downloads"
		keep = "Nobody else can then: nfltr inbox" + there + " says when it was used, so a stranger who was first is seen. Keep it as you would a password until then."
	}
	fmt.Fprintln(stdout, text)
	fmt.Fprintf(stderr, "Above is the link, served by %s until %s, %s, with no account: %s. %s\nIt goes through %s, end to end encrypted, and downloads are counted: keep that machine on. End it %s\n",
		where, time.Unix(l.Expires, 0).Local().Format("2006-01-02 15:04"), who, how, keep, where, end)
	return nil
}

// isURL is whether a link is one straight from a bucket, a signed URL of the
// store, and no address of a machine.
func isURL(link string) bool {
	return strings.HasPrefix(link, "https://") || strings.HasPrefix(link, "http://")
}

// signedURL reads the store's host and the end out of a signed URL: the
// store goes by the URL, whatever was said beside it.
func signedURL(s string) (host string, ends time.Time, err error) {
	bad := errors.New("no signed link")
	if strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) { // it goes to a terminal
		return "", ends, bad
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return "", ends, bad
	}
	q := u.Query()
	from, err := time.Parse("20060102T150405Z", q.Get("X-Amz-Date"))
	life, lerr := strconv.Atoi(q.Get("X-Amz-Expires"))
	if err != nil || lerr != nil || life < 1 || life > 7*24*3600 || q.Get("X-Amz-Signature") == "" {
		return "", ends, bad
	}
	return u.Host, from.Add(time.Duration(life) * time.Second), nil
}

// printSigned is PrintLink for a link straight from the bucket.
func printSigned(stdout, stderr io.Writer, l xfer.Link, where, there string) error {
	host, ends, err := signedURL(l.Address)
	if err != nil {
		return err
	}
	on := ""
	if there != "" {
		on = "on " + where + ": "
	}
	fmt.Fprintln(stdout, l.Address)
	fmt.Fprintf(stderr, "Above is the link, straight from the bucket until %s: it works in any browser, also with %s off. Whoever has it can download.\n", ends.Local().Format("2006-01-02 15:04"), where)
	fmt.Fprintf(stderr, "The storage provider (%s) sees each download and could read the file. Downloads are not counted, and the link cannot be ended on its own before then (%snfltr inbox revoke %d says what ends it).\n", termtext.Safe(host), on, l.Item)
	if strings.HasPrefix(l.Address, "http://") {
		fmt.Fprintln(stderr, "Careful: it is plain HTTP: whoever is on the way can read the file and the link.")
	}
	fmt.Fprintf(stderr, "For one through the machine, end to end encrypted: %snfltr inbox send %d --link-from machine\n", on, l.Item)
	return nil
}

// PageReaches is whether the page that opens links may connect to relay: its
// Content-Security-Policy names the page's own domain and the relays under it alone.
func PageReaches(relay string) bool {
	page, err := url.Parse(capaddr.LinkBase)
	if err != nil {
		return false
	}
	_, domain, ok := strings.Cut(page.Host, ".")
	return ok && (relay == domain || strings.HasSuffix(relay, "."+domain))
}

// reasonNoLink is the error event's reason when the files of a cp --link
// landed and no link came back.
const reasonNoLink = "no_link"

// reasonMayHaveLanded is the error event's reason when cp cannot know
// whether its files landed.
const reasonMayHaveLanded = "may_have_landed"

// sessionsEnded is a cp's error when its sessions ended without the
// service's answer: last, the error of the last cut one, may be nil.
func sessionsEnded(last error) error {
	if last == nil {
		return errors.New("every session ended before the service's answer")
	}
	return fmt.Errorf("every session ended before the service's answer: %w", last)
}

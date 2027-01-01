// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/internal/platform/filelock"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// inboxService is the inbox's service name: senders run nfltr cp <file>
// <machine>/inbox.
const inboxService = "inbox"

// inboxLogMax bounds the inbox log: its newest entries.
const inboxLogMax = 1000

const inboxUsage = `nfltr inbox — receive files from your organisation's machines

Usage:
  nfltr inbox [--json]          List what arrived, newest first; without --json
                                also what became of files sent to a phone
                                while Ferryit was closed there
  nfltr inbox on [--dir DIR] [--links]
                                Receive nfltr cp transfers into DIR
  nfltr inbox on --store s3://BUCKET/PREFIX [--endpoint URL]
                                Receive them into a bucket (S3 storage)
  nfltr inbox on --link-from bucket|machine
                                Where links to files in the bucket come from
  nfltr inbox off               Stop receiving (what arrived stays)
  nfltr inbox send <item>... <machine>
                                Send what arrived on to <machine>/inbox
  nfltr inbox send <item>... [--once] [--address]
                                Make one link to it all: whoever has it
                                downloads from this machine, or a file in a
                                bucket from there
  nfltr inbox send <item> --link-from bucket|machine
                                The same, from there
  nfltr inbox send <item>... --code
                                Make a code to it, for one device and 10
                                minutes: read it out, or open it on a phone
  nfltr inbox link [<name>]     Make a link that lets whoever has it send files here
  nfltr inbox pair [<name>]     Show a QR that lets one device of yours send here
  nfltr inbox grants [--json]   List who outside the organisation can send here
  nfltr inbox revoke <item or grant>
                                End the link and the code to an item, or a grant
  nfltr inbox revoke <item> --rename
                                End its link straight from the bucket too

Receiving files is off until you turn it on. nfltr inbox on makes nfltr up
(the daemon too) serve <machine>/inbox: the receive of nfltr serve inbox
--recv DIR --e2ee, end to end in organisation mode, admitting only those
the organisation's access rules allow (nfltr access allow). DIR defaults
to the one it had last, else ~/Downloads/nfltr, created mode 0700. A name that exists in DIR refuses
the whole transfer (nothing is overwritten); a cut transfer's verified
part waits in DIR for the sender's next cp. nfltr inbox on installs this
machine's service (nfltr daemon install) when it is not installed; a
running nfltr up starts or stops the inbox within 5 seconds, with no
restart.

The inbox is served as this machine's own agent, and one process serves
an agent on a machine: while another one here serves that name without
the inbox (nfltr serve with no --agent), nfltr inbox on is refused and
changes nothing. Start that one under an agent of its own (nfltr serve
<service> --agent <service> ...), then run nfltr inbox on again.

With --store the files go into a bucket of any storage with the S3
interface, for a machine with little disk and memory: Amazon S3, or with
--endpoint Cloudflare R2, Hetzner, MinIO and others. This machine holds the
bucket's keys, and senders never learn of it. The keys come from where every
S3 tool looks: ~/.aws/credentials (which the service reads too),
AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or the role of a cloud machine;
never from a flag. The bucket is tested before the inbox changes. Each
transfer gets a folder of its own there, and shows only once it is whole.
In the bucket the files are as they were sent: the storage provider can
read them. Up to 8 transfers run at once, each up to 1 TiB and 25,000 files.

nfltr inbox lists each transfer's number (its item, which stays), time,
sender (the machine as the relay names it), name, size, status: done,
partial (cut: a cp of the same files resumes) or refused (why in --json's
message), and where it was sent on; the newest 1000.

nfltr inbox send sends exactly what that transfer brought, as nfltr cp
does: the same resume, messages and exit statuses, and cp's flags after
the machine. A file that was moved or changed since is refused. Nothing
is deleted here.

Choose several items, or files inside them, and they go together: nfltr
inbox send 3/photo.jpg 5 7 makes one link to that file and to all of items
5 and 7, and nfltr inbox send 3/photo.jpg 5 7 laptop sends them on. 3/photos
is a folder that item 3 brought. The rest of an item is not given. Each
file keeps its name; where two have the same one, each goes into a folder
of its item, item-3/photo.jpg and item-5/photo.jpg. The list shows what was
chosen as an item of its own, with one link and one end; its limits are for
all the files together. A number is always an item, and the machine comes
last: one that is named 5 is written 5/inbox (a file named inbox in item 5
is #5/inbox).

A link to a file in a bucket comes straight from the bucket, where others can
reach the bucket's address over HTTPS: a signed address of the storage, good
for 7 days, for one file of any size. It works with this machine off. The
storage provider sees each download and could read the file, nothing counts
the downloads, the address names the bucket and the id of its key (never the
secret), and nobody can call it back: it ends by its time, when the file is
deleted or renamed in the bucket, or when the key is replaced. nfltr inbox
revoke <item> --rename renames the file there and checks that the link is
over. --link-from machine makes a link through this machine instead, and
nfltr inbox on --link-from machine makes that the default, also for the links
that senders ask for. A folder, several files, what you choose from items, --once, --address and --code
always go through this machine. What is printed says which kind a link is.

A link through this machine is end to end encrypted, is good for 7 days or 20
downloads, for up to 5 GB, and survives a
restart of this machine; whoever has it needs no account: it opens in a
browser, and nfltr receive takes it. It serves the files from where they
are: keep them there. nfltr inbox send <item> prints a live link again;
--address prints its plain nf1... address, for a script. With --once the
link is for one device: the first that accepts it gets the files and can go
on after a lost connection, and for everybody else the link was used. Only
opening it uses nothing. The list says when it was used, so that a stranger
who was first is seen. With nfltr inbox on
--links, those who may send to this inbox can ask for a link to what they
just sent (nfltr cp <file> <machine>/inbox --link), and to nothing else;
--links=false stops that. nfltr inbox off leaves links as they are: end
each with nfltr inbox revoke <item>.

Somebody outside the organisation, with no account, can send here too, in
two ways. nfltr inbox link prints a link for whoever has it (a support
page): they run nfltr-send send '<link>' <file>. nfltr inbox pair shows a
QR for one device: a copy of the QR or of anything it carries is worth
nothing on another. Either lets its holder send and nothing else: it
cannot list, read or replace what is here, and learns no name. Each
transfer lands in a directory of its own, <DIR>/<grant> <name>/<time>,
its files readable by you alone and never executable. The limits are
yours: --max-transfer, --space, --senders, --relay-day and --days (-h
shows them), kept here on this machine. nfltr inbox revoke <grant> ends
one: the sender is told, and nothing more is put in place. A phone with
Ferryit asks its person whether this machine may send to it too: then
nfltr inbox send --to <grant or name> <file> does, and revoke, or a removal on
the phone, ends both directions. While the
inbox is off nobody can send.

A phone takes files only while Ferryit is open there. With nfltr inbox on
--for-phones delete, this computer takes what others send to a phone paired with
this inbox while Ferryit is closed there, from those whom the phone lets send to
it. It keeps that locked: only the phone can open it, and here you see how much
waits (nfltr inbox grants), not what. The phone fetches it when Ferryit opens; then
it is deleted here, or after 30 days (--phone-days) if nobody fetched it. With
--for-phones copy, a copy that this computer can open lands in DIR once the phone
has the files, and who sends is told so before. It is off until you turn it on;
--for-phones off takes nothing more, and the phone still gets what waits.

A code is one of nfltr send's, made by this machine's service: the Ferryit
apps, a browser (the link printed with it) and nfltr receive open it, with no
account. The first device that uses it gets the files, of any
size when it can reach this machine directly, else up to 5 GB (what the relay
carries of a share without an account; it may allow less). A wrong try ends it, and
so does a restart of nfltr here: make another then. --links covers codes too
(nfltr cp <file> <machine>/inbox --code).

Examples:
  nfltr inbox on                       Receive into ~/Downloads/nfltr
  nfltr cp report.pdf laptop/inbox     On another machine: send to it
  nfltr inbox on --store s3://my-files/inbox --endpoint https://s3.example.com
                                       Receive into a bucket
  nfltr inbox --json                   What arrived, for scripts
  nfltr inbox send 3 laptop            Send item 3 on to laptop's inbox
  nfltr inbox send 3                   A link to item 3
  nfltr inbox send 3/photo.jpg 5 7     One link to a file of item 3 and to
                                       items 5 and 7
  nfltr inbox send 3 --code            A code for a phone, good for 10 minutes
  nfltr inbox send 3 --once            A link to it for one device
  nfltr inbox send 3 --link-from machine   One that you can count and end
  nfltr inbox revoke 3                 End that link, and that code
  nfltr inbox link Support             A link for the support page
  nfltr inbox pair                     Let your phone or laptop send here
  nfltr inbox on --for-phones delete   Keep what others send to your phone, locked,
                                       until it opens Ferryit
  nfltr inbox revoke g1                End that link into the inbox
  nfltr inbox off                      Stop receiving; what arrived stays

Flags:
`

// InboxCmd is nfltr inbox.
func InboxCmd(args []string) int {
	return inboxCmd(args, os.Stdout, os.Stderr)
}

func inboxCmd(args []string, stdout, stderr io.Writer) int {
	verb := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		verb, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("nfltr inbox", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, inboxUsage)
		fs.PrintDefaults()
	}
	asJSON, dir, links, store, endpoint, from := new(bool), new(string), new(bool), new(string), new(string), new(string)
	phones, days := new(string), new(int)
	switch verb {
	case "send":
		return inboxSend(args, fs.Usage, stdout, stderr)
	case "revoke":
		if slices.ContainsFunc(args, func(a string) bool { return a == "-h" || a == "--help" || a == "-help" }) {
			fs.Usage()
			return 0
		}
		return inboxRevoke(args, stdout, stderr)
	case "link":
		return inboxLinkCmd(args, stdout, stderr)
	case "pair":
		return inboxPair(args, stdout, stderr)
	case "grants":
		return inboxGrants(args, stdout, stderr)
	case "":
		fs.BoolVar(asJSON, "json", false, "print the list as JSON")
	case "on":
		fs.StringVar(dir, "dir", "", "the `directory` received files land in (default: the one it has or had last, else ~/Downloads/nfltr)")
		fs.StringVar(store, "store", "", "keep received files in this bucket, `s3://BUCKET/PREFIX`, in place of a directory (its keys: the environment, ~/.aws/credentials, or this machine's role)")
		fs.StringVar(endpoint, "endpoint", "", "with --store: the store's `address`, as https://s3.example.com (default: Amazon S3)")
		fs.StringVar(from, "link-from", "", "where links to what is in a bucket come from: `bucket or machine`. bucket: straight from the bucket, also with this machine off; machine: through this machine, end to end encrypted, counted, and you can end them (default: the bucket, when others can reach it; not given: as it was)")
		fs.BoolVar(links, "links", false, "let who may send to the inbox ask for a link or a code to what they just sent (nfltr cp --link, --code); --links=false stops it; not given: as it was")
		fs.StringVar(phones, "for-phones", "", "while Ferryit is closed on a phone paired with this inbox, take what others send to it and keep it locked until the phone fetches it: `delete, copy or off`. delete: then it is deleted here; copy: then a copy that this computer can open stays, and senders are told; off: take nothing for phones (default: off; not given: as it was)")
		fs.IntVar(days, "phone-days", 0, "with --for-phones: delete what no phone fetched after this many `days`, 1 to "+strconv.Itoa(inboxd.PhoneDaysMost)+" (default: as it was, else "+strconv.Itoa(inboxd.PhoneDays)+")")
	case "off":
	default:
		cliutil.UnknownSubcommand(stderr, "inbox", verb, []string{"on", "off", "send", "link", "pair", "grants", "revoke"})
		return 1
	}
	if err := cliutil.ParseFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "Error: unexpected argument %q (nfltr inbox [on [--dir DIR | --store s3://BUCKET/PREFIX [--endpoint URL]] [--links] | off | send <item>... [<machine> | --once | --code] | link [<name>] | pair [<name>] | grants | revoke <item or grant>] [--json])\n", fs.Arg(0))
		return 1
	}
	switch verb {
	case "on":
		var set *bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "links" {
				set = links
			}
		})
		if *from != "" {
			if _, err := linkFrom(*from); err != nil {
				fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
				return 1
			}
		}
		at, err := inboxAt(*dir, *store, *endpoint)
		if err != nil {
			fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
			return 1
		}
		kept, err := forPhones(*phones, *days)
		if err != nil {
			fmt.Fprintf(stderr, "Error: %v. Nothing was changed\n", termtext.Long(err.Error()))
			return 1
		}
		if code := inboxOn(at, set, *from, stdout, stderr); code != 0 || kept == nil {
			return code
		}
		return keepForPhones(*kept, stdout, stderr)
	case "off":
		return inboxOff(stdout)
	}
	return inboxList(*asJSON, stdout, stderr)
}

// forPhones is the switch that nfltr inbox on's --for-phones and --phone-days ask
// for (nil: neither was given).
func forPhones(what string, days int) (*inboxd.ForPhones, error) {
	f := ForPhones()
	switch what {
	case "":
		if days == 0 {
			return nil, nil //nolint:nilnil // neither was given
		}
		if !f.On {
			return nil, errors.New("--phone-days is for files kept for phones, and this inbox keeps none: nfltr inbox on --for-phones delete --phone-days " + strconv.Itoa(days))
		}
	case "delete", "copy", "off":
		f.On, f.Keep = what != "off", what == "copy"
	default:
		return nil, fmt.Errorf("--for-phones takes delete, copy or off, not %q", what)
	}
	if days != 0 {
		f.Days = days
	}
	if f.Days < 1 || f.Days > inboxd.PhoneDaysMost {
		return nil, fmt.Errorf("--phone-days: %w", inboxd.ErrPhoneDays)
	}
	return &f, nil
}

// keepForPhones sets the switch of an inbox that is on, and says what it does.
func keepForPhones(f inboxd.ForPhones, stdout, stderr io.Writer) int {
	if err := SetForPhones(f); err != nil {
		fmt.Fprintf(stderr, "Error: the inbox is on, and what it does for phones is as it was: %v. Run the same command again\n", termtext.Long(err.Error()))
		return 1
	}
	if !f.On {
		fmt.Fprintln(stdout, "Files for phones: off. This computer takes nothing more for a phone. Next: nfltr inbox on --for-phones delete takes them again")
		sayWaits(stdout)
		return 0
	}
	then := "Once the phone has it, it is deleted here."
	if f.Keep {
		then = "Once the phone has it, a copy that this computer can open stays in " + shownDir(inboxDir()) + "; who sends is told so before."
	}
	fmt.Fprintf(stdout, "Files for phones: while Ferryit is closed on a phone paired with this inbox, this computer takes what others send to that phone and keeps it locked, for at most %d days: only the phone can open it. %s\nNext: in Ferryit on the phone, open My devices and switch this computer on: until then nothing comes here. A phone that is not paired yet: nfltr inbox pair\n", f.Days, then)
	return 0
}

// sayWaits says what waits here for phones, if anything does.
func sayWaits(w io.Writer) {
	if ForPhones().On && NoRoomForPhones() {
		fmt.Fprintf(w, "No room: less than %s is free on this disk, so nothing more is taken for phones until there is. What waits, and every copy, stays. Next: free some space\n", inboxd.Size(inboxd.PhonesFloor))
	}
	for _, x := range WaitsForPhones() {
		fmt.Fprintf(w, "Waiting for %s: %d item%s, %s, locked. The phone gets them when Ferryit opens there while this inbox is on; else each is deleted when its time ends\n", termtext.Safe(x.Name), x.Items, plural(x.Items), inboxd.Size(x.Bytes))
	}
}

// inboxOn turns the inbox on: the directory made (0700) and the setting
// saved only once the machine can serve it (enrolled).
func inboxOn(dir string, links *bool, from string, stdout, stderr io.Writer) int {
	if !transportcli.Enrolled() {
		fmt.Fprintln(stderr, "Error: the inbox receives end to end, in organisation mode, and this machine is in no organisation: join one first (nfltr join <code>), then run nfltr inbox on again")
		return 1
	}
	name, err := orgName("", false)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	if dir == "" { // on again (--links, or after off): where it is, or was
		cfg := cliconfig.LoadConfig()
		dir = cmp.Or(cfg.Inbox, cfg.InboxWas)
	}
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(stderr, "Error: %v: name the directory: nfltr inbox on --dir DIR\n", termtext.Long(err.Error()))
			return 1
		}
		dir = filepath.Join(home, "Downloads", "nfltr")
	}
	bucket := s3.Is(dir)
	if !bucket && from == fromBucket {
		fmt.Fprintf(stderr, "Error: --link-from bucket is for an inbox in a bucket, and this one is in %s: nfltr inbox on --store s3://BUCKET/PREFIX --link-from bucket. Nothing was changed\n", dir)
		return 1
	}
	if !bucket {
		if dir, err = filepath.Abs(dir); err != nil {
			fmt.Fprintf(stderr, "Error: --dir: %v\n", termtext.Long(err.Error()))
			return 1
		}
		if fi, err := os.Stat(dir); err == nil && !fi.IsDir() {
			fmt.Fprintf(stderr, "Error: %s is a file, not a directory: name another: nfltr inbox on --dir DIR\n", dir)
			return 1
		}
	}
	if err := inboxAgentFree(name); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	if bucket {
		if err := tryBucket(dir, stderr); err != nil {
			fmt.Fprintf(stderr, "Error: %v. Nothing was changed\n", termtext.Long(err.Error()))
			return 1
		}
	} else if err := os.MkdirAll(dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only (0700: its x bit lists it)
		fmt.Fprintf(stderr, "Error: %v: name another: nfltr inbox on --dir DIR\n", termtext.Long(err.Error()))
		return 1
	}
	began := time.Now()
	cfg := cliconfig.LoadConfig()
	was := cfg
	cfg.Inbox = dir
	if links != nil {
		cfg.InboxLinks = *links
	}
	if from != "" {
		cfg.InboxLinkFrom = from
	}
	if err := cliconfig.SaveConfig(cfg); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	on := func() {
		fmt.Fprintf(stdout, "Inbox on: %s/%s receives nfltr cp transfers into %s, end to end, from those the organisation's access rules allow (nfltr access allow).\n", name, inboxService, shownDir(dir))
	}
	if !bucket { // else once the process that serves it can use the bucket
		on()
	}
	if cfg.InboxLinks {
		fmt.Fprintln(stdout, "Links on: whoever may send here can ask for a link to what they just sent (nfltr cp <file> "+name+"/"+inboxService+" --link), or a code for one device (--code). To stop it: nfltr inbox on --links=false")
	}
	// nfltr up serves it: the machine's service (nfltr daemon), installed
	// here when it is not, as nfltr org init does.
	served := "The nfltr daemon (installed here) serves it within 5 s."
	if !daemonInstalled() {
		if err := daemonInstall(io.Discard); err != nil {
			fmt.Fprintf(stderr, "Error: nothing serves the inbox yet: installing this machine's service failed: %v. Next: %s\n", termtext.Long(err.Error()), agentsvc.Next(err)) //ownwords: this machine's service
			return 1
		}
		served = "This machine now runs nfltr up as its service (nfltr daemon status): it serves the inbox."
	}
	if bucket {
		if err := servedBucket(dir, was.Inbox == dir, began); err != nil {
			if errors.Is(err, errBucketUnsaid) {
				fmt.Fprintf(stderr, "Error: the inbox is set to %s, and nothing here has said yet that it can use the bucket: see nfltr daemon status, then run nfltr inbox on again\n", shownDir(dir))
				return 1
			}
			if serr := cliconfig.SaveConfig(was); serr != nil {
				err = errors.Join(err, serr)
			}
			fmt.Fprintf(stderr, "Error: %v. The inbox is as it was before\n", termtext.Long(err.Error()))
			return 1
		}
		on()
		fmt.Fprintln(stdout, "Files travel end to end encrypted to this machine. In the bucket they are as they were sent: the storage provider, and whoever may read the bucket, can read them.")
		fmt.Fprintln(stdout, usualLinks(dir, cfg.InboxLinkFrom))
	}
	fmt.Fprintf(stdout, "%s Next: senders run: nfltr cp <file> %s/%s\n", served, name, inboxService)
	return 0
}

// usualLinks says where the links of an inbox in the bucket dir come from.
func usualLinks(dir, usual string) string {
	switch {
	case straightly(dir, []xfer.Entry{{Path: "one"}}, usual):
		return "A link to a file comes straight from the bucket: it works with this machine off, and the storage provider sees each download. To give links through this machine: nfltr inbox on --link-from machine"
	case usual == fromMachine:
		return "Links go through this machine, end to end encrypted, while it is on. To give them straight from the bucket: nfltr inbox on --link-from bucket"
	}
	return "Links go through this machine, end to end encrypted, while it is on: the bucket's address is one of your own network, or plain HTTP. To give them straight from the bucket all the same: nfltr inbox on --link-from bucket"
}

// inboxAt is the setting that nfltr inbox on's flags ask for: a directory, or
// a bucket; "": what it was.
func inboxAt(dir, store, endpoint string) (string, error) {
	switch {
	case store == "" && endpoint != "":
		return "", errors.New("--endpoint is the address of --store's bucket: nfltr inbox on --store s3://BUCKET/PREFIX --endpoint URL")
	case store == "":
		if s3.Is(dir) {
			return "", fmt.Errorf("--dir takes a directory: for a bucket run nfltr inbox on --store %s", shownDir(dir))
		}
		return dir, nil
	case dir != "":
		return "", errors.New("--dir and --store are two places for the same files: give one")
	}
	l, err := s3.New(store, endpoint)
	return l.String(), err
}

// tryBucket tests that the bucket of setting can be used from here.
func tryBucket(setting string, stderr io.Writer) error {
	l, err := s3.Parse(setting)
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Testing %s: writing, reading and deleting a small file...\n", l.Shown())
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	if err := openBucket(l, true).Test(ctx); err != nil {
		return errors.New(l.Next(err))
	}
	if l.Plain() {
		fmt.Fprintf(stderr, "Careful: %s is plain HTTP: whoever is on the way between this machine and the store can read and change the files. Use https:// outside your own network\n", l.Endpoint)
	}
	return nil
}

// bucketWordWait is how long nfltr inbox on waits for the process that serves
// the inbox to say whether it can use the bucket.
var bucketWordWait = 40 * time.Second

var errBucketUnsaid = errors.New("the service did not say whether it can use the bucket")

// servedBucket waits for the word of the process that serves the inbox: it is
// a service, and has not the environment of a terminal. same: the setting is
// what it was, so an older word holds when it is good.
func servedBucket(setting string, same bool, since time.Time) error {
	p := bucketAt(setting, itemsBeside(inboxLogPath()).dir)
	for end := time.Now().Add(bucketWordWait); ; time.Sleep(100 * time.Millisecond) {
		w, ok := p.word()
		switch {
		case ok && w.Error == "" && (same || !w.At.Before(since)):
			return nil
		case ok && w.Error != "" && !w.At.Before(since) && w.Keys:
			home, _ := os.UserHomeDir()
			return fmt.Errorf("the bucket works from here, but this machine's service (nfltr daemon), which receives, finds no keys: it does not see this terminal's environment. Put them into %s (chmod 600), then run this again", filepath.Join(home, ".aws", "credentials"))
		case ok && w.Error != "" && !w.At.Before(since):
			return fmt.Errorf("the bucket works from here, but not for this machine's service (nfltr daemon), which receives: %s", w.Error)
		}
		if time.Now().After(end) {
			return errBucketUnsaid
		}
	}
}

// inboxAgentFree refuses, before nfltr inbox on changes anything, an
// inbox that would never start: its agent (this machine's name) is one a
// process on this machine serves already without the inbox (nfltr serve
// with no --agent, an nfltr up file with that agent:), and one process
// serves an agent here (agenthold). The nfltr up that serves the inbox
// already is no refusal: a re-run, or another --dir.
func inboxAgentFree(name string) error {
	holder, inbox, held := agenthold.Holder(inboxRelay(), name)
	if !held || inbox {
		return nil
	}
	return fmt.Errorf("the inbox serves as agent %q (this machine's name), which %s serves on this machine already, and one process serves an agent: the inbox would never start, so nothing was changed. Stop that one and start it under an agent of its own (nfltr serve <service> --agent <service> ..., or another agent: in its nfltr up file), then run nfltr inbox on again", name, holder)
}

// inboxRelay is the relay the inbox's agent registers at: nfltr serve's
// with no --server, as inboxFile's flags give it.
func inboxRelay() string {
	var v serveFlags
	_ = serveFlagSet(&v).Parse(nil)
	return v.server
}

// daemonInstalled and daemonInstall are nfltr daemon status and install
// (a test's fakes).
var (
	daemonInstalled = agentsvc.Installed
	daemonInstall   = func(w io.Writer) error {
		return agentsvc.Install(func(p string) error { _, err := upcli.Load(p, upcli.Common{}); return err }, w)
	}
)

// inboxOff turns the inbox off; what arrived stays.
func inboxOff(stdout io.Writer) int {
	cfg := cliconfig.LoadConfig()
	own := inboxDir()
	if err := ownInboxOff(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	if cfg.Inbox == "" && own != "" { // the app's, for its person's own phones
		fmt.Fprintf(stdout, "Inbox off: your own phones cannot send here any more; what arrived stays in %s. They stay paired.\nNext: nfltr inbox lists it\n", shownDir(own))
		sayWaits(stdout)
		return 0
	}
	if cfg.Inbox == "" {
		fmt.Fprintln(stdout, "Inbox already off. Next: nfltr inbox on to receive files")
		return 0
	}
	dir := cfg.Inbox
	cfg.InboxOff()
	if err := cliconfig.SaveConfig(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	fmt.Fprintf(stdout, "Inbox off: nfltr up stops receiving within 5 s; what arrived stays in %s.\nNext: nfltr inbox lists it; nfltr inbox on receives again\n", shownDir(dir))
	sayWaits(stdout)
	if n := len(itemsBeside(inboxLogPath()).live(time.Now())); n > 0 {
		fmt.Fprintf(stdout, "Links stay: %d still served. End one: nfltr inbox revoke <item>\n", n)
	}
	if n := itemsBeside(inboxLogPath()).signedCount(time.Now()); n > 0 {
		fmt.Fprintf(stdout, "Links straight from the bucket stay: %d, each until its time (nfltr inbox lists them). What ends one sooner: nfltr inbox revoke <item>\n", n)
	}
	return 0
}

// inboxList prints the inbox log, newest first.
func inboxList(asJSON bool, stdout, stderr io.Writer) int {
	es, err := readInboxLog(inboxLogPath())
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	slices.Reverse(es)
	for i := range es {
		es[i].became(itemsBeside(inboxLogPath()), time.Now())
	}
	if asJSON {
		if es == nil {
			es = []inboxEntry{}
		}
		b, _ := json.MarshalIndent(es, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	defer inboxLeft(stdout)
	if len(es) == 0 {
		switch {
		case inboxDir() == "":
			fmt.Fprintln(stdout, "Nothing received. The inbox is off: nfltr inbox on")
		case cliconfig.InboxDir() == "":
			fmt.Fprintln(stdout, "Nothing received yet. "+onInApp())
		default:
			fmt.Fprintf(stdout, "Nothing received yet. Senders run: nfltr cp <file> <this machine>/%s\n", inboxService)
			bucketFails(stdout)
		}
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ITEM\tTIME\tSENDER\tNAME\tSIZE\tSTATUS\tSENT ON")
	for _, e := range es {
		name := termtext.Safe(e.Name) // a stranger's words, with a grant
		if name == "" {
			name = "-"
		} else if e.Folder != "" { // where to look for it in the bucket
			name = path.Base(e.Folder) + "/" + name
		}
		from, status := termtext.Safe(e.Sender), e.Status
		if len(e.Chosen) > 0 {
			from, status = "-", status+" from "+e.chosenFrom()
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", e.ID, e.Time.Local().Format("2006-01-02 15:04:05"), from, name, inboxd.Size(e.Bytes), status, e.then())
	}
	_ = tw.Flush()
	for _, e := range es {
		if e.Link != nil && e.Link.Problem != "" {
			fmt.Fprintf(stdout, "The link of item %d gives nothing now: %s\n", e.ID, e.Link.Problem)
		}
	}
	switch {
	case inboxDir() == "":
		fmt.Fprintln(stdout, "The inbox is off: nfltr inbox on receives again")
	case cliconfig.InboxDir() == "":
		fmt.Fprintln(stdout, onInApp())
	}
	bucketFails(stdout)
	return 0
}

// onInApp says that the inbox is on for its person's own devices alone (OwnInboxOn).
func onInApp() string {
	return "The inbox is on in Ferryit, for your own paired devices: while Ferryit runs, what they send lands in " + shownDir(inboxDir()) + ". To stop it: nfltr inbox off"
}

// inboxLeftWait is how long nfltr inbox waits for the computers that keep files for
// phones.
const inboxLeftWait = 10 * time.Second

// inboxLeft prints what became of the files that this machine sent to phones whose
// Ferryit was closed, if there are any.
func inboxLeft(stdout io.Writer) {
	ctx, stop := context.WithTimeout(context.Background(), inboxLeftWait)
	defer stop()
	fs := slices.DeleteFunc(AskLeft(ctx, false), func(f inboxd.LeftFiles) bool { return f.What == nil })
	if len(fs) == 0 {
		return
	}
	fmt.Fprintln(stdout, "\nSent to phones while Ferryit was closed there:")
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tTO\tNAME\tFILES\tSIZE\tSTATUS")
	day := func(at int64) string { return time.Unix(at, 0).Local().Format("2006-01-02") }
	over := ""
	for _, f := range fs {
		status := "waiting on its owner's computer, until " + day(f.Until) + " at the latest"
		switch {
		case f.Done != 0:
			status = "done: the phone has it"
		case f.Over:
			status, over = "no longer waiting on its owner's computer", f.What.To
		case time.Now().Unix() >= f.Until:
			status = "waited until " + day(f.Until)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", time.Unix(f.What.Time, 0).Local().Format("2006-01-02 15:04:05"), termtext.Safe(f.What.To), termtext.Safe(f.What.Name), f.What.Files, inboxd.Size(f.What.Bytes), status)
	}
	_ = tw.Flush()
	if over != "" {
		fmt.Fprintf(stdout, "What waits no longer may not have arrived. Next: send it again: nfltr inbox send --to %q <file>...\n", termtext.Safe(over))
	}
}

// bucketFails says why the inbox cannot save files in its bucket, if so.
func bucketFails(w io.Writer) {
	if dir := cliconfig.InboxDir(); s3.Is(dir) {
		if why := bucketAt(dir, itemsBeside(inboxLogPath()).dir).fails(); why != "" {
			fmt.Fprintln(w, termtext.Long(why))
		}
	}
}

// inboxEntry is one transfer's end in the inbox log.
type inboxEntry struct {
	ID      int       `json:"item"`
	Time    time.Time `json:"time"`
	Sender  string    `json:"sender"`
	Name    string    `json:"name,omitempty"`
	Bytes   int64     `json:"bytes"`
	Status  string    `json:"status"` // done, partial, refused; chosen: from other items, here
	Message string    `json:"message,omitempty"`
	// Folder is where it is in object storage: a transfer's own, so an entry
	// with it is that transfer's.
	Folder string   `json:"folder,omitempty"`
	Chosen []string `json:"chosen,omitempty"` // 3, or 3/photo.jpg: what of which item
	// Sent, Link and Code are the list's (what became of the item), never the
	// log's.
	Sent []inboxSent `json:"sent,omitempty"`
	Link *inboxLink  `json:"link,omitempty"`
	Code *inboxCode  `json:"code,omitempty"`
	// BucketLink is its link straight from the bucket: never its address.
	BucketLink *inboxBucketLink `json:"bucket_link,omitempty"`
}

// inboxBucketLink is a link that the store itself serves: nothing here knows
// of its downloads.
type inboxBucketLink struct {
	State   string    `json:"state"` // live, ended, expired
	Expires time.Time `json:"expires"`
}

// inboxSent is where an item was sent on, and when.
type inboxSent struct {
	To    string    `json:"to"`
	Time  time.Time `json:"time"`
	Files []string  `json:"files,omitempty"` // when not the whole item was
}

// inboxLink is an item's link as the list shows it: never its address.
type inboxLink struct {
	State string `json:"state"`          // live, ended, expired, used up
	Once  bool   `json:"once,omitempty"` // for one device
	// Used is when that device accepted.
	Used      *time.Time `json:"used,omitempty"`
	Expires   time.Time  `json:"expires"`
	Downloads int        `json:"downloads"`
	Max       int        `json:"max_downloads"`
	// Problem is why a live link gives nothing now, and what to do about it.
	Problem string `json:"problem,omitempty"`
}

// became fills in what became of e.
func (e *inboxEntry) became(s items, now time.Time) {
	for _, n := range s.notes(e.ID) {
		if n.To != "" {
			e.Sent = append(e.Sent, inboxSent{n.To, n.At, n.Files})
		}
	}
	if l, state, had := s.link(e.ID, now); state != "" {
		e.Link = &inboxLink{State: state, Once: l.Once, Expires: l.Expires, Downloads: had, Max: l.Downloads}
		if c, ok := s.claimed(e.ID, l); ok {
			e.Link.Used = &c.At
		}
		if state == linkLive {
			e.Link.Problem = s.word(e.ID, l).Error
		}
	}
	e.Code = s.code(e.ID, now)
	if l, state := s.signed(e.ID, now); state != "" {
		e.BucketLink = &inboxBucketLink{State: state, Expires: l.Expires}
	}
}

// said is l for people.
func (l inboxLink) said() string {
	s, until := "link "+l.State, " until "+l.Expires.Local().Format("01-02 15:04")
	switch {
	case l.Once && l.Used != nil: // a stranger who was first shows here
		s = "one-device link used " + l.Used.Local().Format("01-02 15:04")
		if l.Downloads > 0 {
			return s + ", downloaded"
		}
		s += ", not downloaded yet"
		if l.State != linkLive {
			s += ", " + l.State
		}
	case l.Once && l.State == linkLive:
		s = "one-device link live" + until + ", not used"
	case l.State == linkLive:
		s += fmt.Sprintf("%s, %d of %d downloads", until, l.Downloads, l.Max)
	}
	return s
}

// then is what became of e, for people.
func (e inboxEntry) then() string {
	var out []string
	for _, s := range e.Sent {
		what := ""
		if len(s.Files) > 0 {
			what = termtext.Safe(strings.Join(s.Files, ", ")) + " "
		}
		out = append(out, what+"to "+s.To+" "+s.Time.Local().Format("01-02 15:04"))
	}
	if l := e.Link; l != nil {
		out = append(out, l.said())
	}
	if l := e.BucketLink; l != nil {
		said := "link from the bucket " + l.State
		if l.State == linkLive {
			said += " until " + l.Expires.Local().Format("01-02 15:04") + ", downloads not counted"
		}
		out = append(out, said)
	}
	if e.Code != nil {
		out = append(out, e.Code.String())
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, "; ")
}

// inboxLogPath is the inbox log beside the config (0600 NDJSON).
func inboxLogPath() string {
	return filepath.Join(filepath.Dir(cliconfig.ConfigPath()), "inbox.log")
}

// inboxLog appends each receive's end to the inbox log, keeping its
// newest inboxLogMax entries.
type inboxLog struct {
	path string
	mu   sync.Mutex
	// links is whether senders get links (cliconfig.InboxLinks), linkRelay
	// the host their addresses name; a test's own.
	links     func() bool
	linkRelay func() (string, error)
	// from is where links come from when nobody says (cliconfig.InboxLinkFrom).
	from func() string
}

// newInboxLog is this machine's.
func newInboxLog() *inboxLog {
	return &inboxLog{path: inboxLogPath(), links: cliconfig.InboxLinks, linkRelay: linkHost, from: cliconfig.InboxLinkFrom}
}

// ended logs a receive's end: its sender (the session's caller), the
// names it put in the directory, and its status. What landed is kept as an
// item; the link its sender asked for is made once it is listed
// (send/spec/InboxLink.tla), nil when none was asked.
func (l *inboxLog) Ended(c net.Conn, names []string, a xfer.Answer, err error, got int64, in inboxd.Landed) *xfer.Link {
	if stored := new(xfer.StorageError); errors.As(err, &stored) && in.Why != nil {
		in.Unsaved(in.Why(stored.Err))
	}
	if l == nil || in.From != "" && !a.OK { // a stranger's tries push nothing out of the list
		return nil
	}
	e := inboxEntry{Time: time.Now().UTC(), Sender: in.From, Bytes: got}
	stored := new(xfer.StorageError)
	if in.From == "" {
		e.Sender = inboxd.Sender(c)
	}
	switch {
	case a.OK:
		e.Status, e.Bytes = "done", a.Bytes
		names = slices.Clone(names)
		slices.Sort(names)
		e.Name = strings.Join(names, ", ")
	case errors.As(err, &stored) && in.Why != nil: // what arrived is kept: a cp of the same files resumes
		e.Status, e.Message = "partial", in.Why(stored.Err)
	case errors.As(err, new(*xfer.Refusal)): // the inbox went off under it: a cp of the same files resumes
		e.Status, e.Message = "partial", a.Message
	case xfer.RefusedWord(err) == xfer.RefusedUnread: // the sender cannot read the rest now
		e.Status, e.Message = "partial", err.Error()
	case errors.Is(err, xfer.ErrRefused):
		e.Status, e.Message = "refused", a.Message
	default:
		e.Status, e.Message = "partial", a.Message
		if e.Message == "" && err != nil {
			e.Message = err.Error()
		}
	}
	id, err := l.add(e, in)
	if err != nil {
		fmt.Fprintf(os.Stderr, "inbox log %s: %v\n", l.path, termtext.Long(err.Error()))
	}
	switch {
	case !a.OK || !in.Link && !in.Code:
		return nil
	case id == 0:
		return &xfer.Link{Error: "what arrived could not be noted there"}
	}
	if in.Code {
		return itemsBeside(l.path).giveCode(id)
	}
	return itemsBeside(l.path).giveUsual(id, l.linkRelay, in.Once, l.usual())
}

func (l *inboxLog) NoLink(dir string, once bool) string { return l.refuses(l.maybeStraight(dir, once)) }

func (l *inboxLog) Fits(t push.Transfer, dir string, m xfer.Manifest) error {
	return errors.Join(l.linkFits(t.Link, t.Once, dir, m), codeFits(t.Code, m))
}

func (l *inboxLog) Arrives() *inboxd.Arrival { return newArrival(l) }

func (l *inboxLog) Beside() string {
	if l == nil {
		return ""
	}
	return itemsBeside(l.path).dir
}

func (l *inboxLog) Called() string { return machineName() }

func (l *inboxLog) ForGrant() inboxd.Book {
	return &inboxLog{path: l.path, links: func() bool { return false }, linkRelay: l.linkRelay}
}

// gone goes by the newest item of folder. Without one, or with a list that
// cannot be read, nothing is known.
func (l *inboxLog) Gone(folder string) bool {
	es, err := readInboxLog(l.path)
	if err != nil {
		return false
	}
	for _, e := range slices.Backward(es) {
		var it item
		if e.Status != "done" || itemsBeside(l.path).read(e.ID, ".json", &it) != nil ||
			!strings.HasSuffix(filepath.ToSlash(shownDir(it.Dir)), "/"+folder) {
			continue
		}
		_, gone := errors.AsType[errNotAsArrived](it.check())
		return gone
	}
	return false
}

// newRecvService is a receive whose ends l is told (nil: nobody) and whose
// events ev writes.
func newRecvService(dir string, once func(), ev *connectcli.Events, l *inboxLog) *inboxd.RecvService {
	var say func(inboxd.RecvEvent)
	if ev != nil {
		say = func(e inboxd.RecvEvent) {
			ev.Emit(connectcli.Event{Event: e.Event, Transfer: e.Transfer, BytesIn: e.BytesIn, Total: e.Total, Message: e.Message})
		}
	}
	return inboxd.NewReceive(dir, once, say, l)
}

func recvSession(dir string, once func(), ev *connectcli.Events, l *inboxLog) func(net.Conn) {
	return newRecvService(dir, once, ev, l).Session
}

// grantsBeside are the grants of the inbox whose log is at path, beside its
// items.
func grantsBeside(path string) inboxd.Grants { return inboxd.Grants{Dir: itemsBeside(path).dir} }

// noLinks is why the inbox makes no link now ("": it does), as the sender
// that asks for one reads it.
func (l *inboxLog) noLinks() string { return l.refuses(false) }

// maybeStraight is whether a link to one file at dir would come straight from
// the bucket: the most links at once do not count for that.
func (l *inboxLog) maybeStraight(dir string, once bool) bool {
	return l != nil && !once && straightly(dir, []xfer.Entry{{Path: "one"}}, l.usual())
}

// usual is the inbox's setting of where links come from.
func (l *inboxLog) usual() string {
	if l.from == nil {
		return ""
	}
	return l.from()
}

// linkFits is linkFits for a link that this machine would serve. One straight
// from the bucket has no such limits.
func (l *inboxLog) linkFits(link, once bool, dir string, m xfer.Manifest) error {
	if link && l != nil && !once && straightly(dir, m.Entries, l.usual()) {
		return nil
	}
	if link {
		if why := l.noLinks(); why != "" {
			return errors.New(why)
		}
	}
	return linkFits(link, m)
}

// refuses is noLinks; straight: this machine would not serve the link.
func (l *inboxLog) refuses(straight bool) string {
	switch {
	case l == nil:
		return "this service makes no links, and nothing was sent: only a machine's inbox does (nfltr inbox on --links, there). Or send without --link"
	case !l.links():
		return "links are off there, and nothing was sent: turn them on there (nfltr inbox on --links), or send without --link"
	case !straight && len(itemsBeside(l.path).live(time.Now())) >= linksMax:
		return errLinksFull().Error() + ". Nothing was sent; without --link it would be"
	}
	return ""
}

// linkFits refuses an offer that a link was asked for and cannot serve.
func linkFits(link bool, m xfer.Manifest) error {
	if n := (item{Entries: m.Entries}).bytes(); link && n > inboxd.LinkBytes {
		return fmt.Errorf("a link serves at most %s, and this is %s: send it in parts, or without --link", anonshare.Size(inboxd.LinkBytes), anonshare.Size(anonshare.Over(n, inboxd.LinkBytes)))
	}
	return nil
}

func (l *inboxLog) append(e inboxEntry) error {
	_, err := l.add(e, inboxd.Landed{})
	return err
}

// add appends e under the next number, and what landed as its item before
// it; the number is 0 when the item is not kept or the entry not written.
func (l *inboxLog) add(e inboxEntry, in inboxd.Landed) (id int, err error) {
	var kept error
	err = l.change(func(es []inboxEntry) (err error) {
		if e.Status == "done" && s3.Is(in.Dir) { // told of again: the sender's answer was lost, or the process ended
			e.Folder = shownDir(in.Dir)
			for _, old := range es {
				if old.Folder == e.Folder && old.Status == e.Status {
					if err := itemsBeside(l.path).read(old.ID, ".json", &item{}); err != nil {
						return err
					}
					id = old.ID
					return nil
				}
			}
		}
		id, kept, err = l.put(es, e, func(id int) error {
			if e.Status != "done" || len(in.Offer.Entries) == 0 {
				return nil
			}
			return itemsBeside(l.path).keep(id, in)
		})
		return err
	})
	return id, errors.Join(err, kept)
}

// change runs f with the entries, which nobody else changes meanwhile.
func (l *inboxLog) change(f func(es []inboxEntry) error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, err := filelock.Lock(l.path + ".lock") // the inbox and its grants each have a log of their own on this file
	if err != nil {
		return err
	}
	defer unlock()
	es, err := readInboxLog(l.path)
	if err != nil {
		return err
	}
	return f(es)
}

// put writes es and e under the next number, once keep kept its item; kept is
// why it did not (the number is 0 then, and e is listed all the same).
func (l *inboxLog) put(es []inboxEntry, e inboxEntry, keep func(id int) error) (id int, kept, err error) {
	its := itemsBeside(l.path)
	e.ID = 1
	if len(es) > 0 {
		e.ID = es[len(es)-1].ID + 1
	}
	id = e.ID
	if kept = its.clear(id); kept == nil {
		kept = keep(id)
	}
	if kept != nil {
		id = 0
	}
	es = append(es, e)
	var old []inboxEntry
	if n := len(es) - inboxLogMax; n > 0 {
		old, es = es[:n], es[n:]
	}
	if err := l.write(es); err != nil {
		return 0, kept, err
	}
	for _, e := range old {
		_ = its.clear(e.ID)
	}
	return id, kept, nil
}

// write writes the log's entries; its caller holds the log.
func (l *inboxLog) write(es []inboxEntry) error {
	var b bytes.Buffer
	for _, e := range es {
		line, _ := json.Marshal(e)
		b.Write(line)
		b.WriteByte('\n')
	}
	return atomicfile.Write(l.path, b.Bytes(), 0o600)
}

// readInboxLog is the log's entries, oldest first (none: no file). One from
// before entries had numbers gets the one after its elder's.
func readInboxLog(path string) ([]inboxEntry, error) {
	f, err := os.Open(path) // #nosec G304 -- the log beside this user's config
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck
	var es []inboxEntry
	last := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e inboxEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			if e.ID <= last {
				e.ID = last + 1
			}
			last = e.ID
			es = append(es, e)
		}
	}
	return es, sc.Err()
}

func init() { upcli.Inbox = inboxFile }

// inboxFile is nfltr up's inbox (nfltr inbox on): nfltr serve inbox
// --recv dir --e2ee under this machine's organisation name, each
// receive's end logged; its sessions are served until ctx ends.
func inboxFile(ctx context.Context, dir string) (*upcli.File, error) {
	name, err := orgName("", false)
	if err != nil {
		return nil, fmt.Errorf("the inbox (nfltr inbox on) serves in organisation mode: %w", err)
	}
	var v serveFlags
	if err := cliutil.ParseFlags(serveFlagSet(&v), []string{"--recv", dir, "--e2ee", "--agent", name}); err != nil {
		return nil, err
	}
	v.inboxLog, v.stopped = newInboxLog(), inboxStopped
	f, code := v.load(ctx, func() {}, []string{inboxService}, map[string]bool{"recv": true, "e2ee": true, "agent": true})
	if code < 0 && f.Identity != nil {
		s := grantsBeside(inboxLogPath())
		sayMachine(s, inboxd.DoorWord{}) // of a process that was killed
		f.Identity.OnAgent = func(a agent.Agent) { go watchMachine(s, a) }
	}
	if code < 0 && s3.Is(dir) {
		smallHeap(ctx)
		go bucketAt(dir, itemsBeside(inboxLogPath()).dir).say(ctx)
	}
	if code >= 0 {
		return nil, fmt.Errorf("the inbox (nfltr inbox on): %s: turn it on again with a directory (nfltr inbox on --dir DIR) or off (nfltr inbox off)", v.loadErr)
	}
	return f, nil
}

// inboxOffSaid is what the sender of a transfer under way reads when the
// inbox is switched off.
const inboxOffSaid = "the inbox was switched off there: nothing was saved, and the part that arrived is kept. To go on, turn it on there (nfltr inbox on), then run the same nfltr cp again: it sends only what is missing"

// inboxStopped is why the inbox's transfers under way are refused when its
// ctx ends with cause: only when it was switched off. A process that stops
// or a new directory cuts them, and their senders go on once it is back.
func inboxStopped(cause error) string {
	if errors.Is(cause, upcli.ErrInboxOff) {
		return inboxOffSaid
	}
	return ""
}

// InboxHelpDoc is the registry help of nfltr inbox.
func InboxHelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr inbox [on [--dir DIR | --store s3://BUCKET/PREFIX [--endpoint URL]] [--links] [--link-from bucket|machine] [--for-phones delete|copy|off [--phone-days N]] | off | send <item>... [<machine> | --once | --code | --link-from bucket|machine] | send --to <grant or name> <file>... | link [<name>] | pair [<name>] | grants | revoke <item or grant> [--rename]] [--json]",
		SubCommands: []cliutil.SubCmd{
			{Name: "on", Usage: "on [--dir DIR | --store s3://BUCKET/PREFIX [--endpoint URL]] [--links] [--link-from bucket|machine] [--for-phones delete|copy|off [--phone-days N]]", Desc: "Receive nfltr cp transfers into DIR (default ~/Downloads/nfltr), or into a bucket of S3 storage, as <machine>/inbox while nfltr up runs, end to end, from those the access rules allow; --links lets them ask for a link or a code to what they just sent; --link-from says whether a link to a file in the bucket comes straight from there or through this machine; --for-phones keeps what others send to your paired phone, locked, while Ferryit is closed there"},
			{Name: "off", Usage: "off", Desc: "Stop receiving; what arrived stays, and so do links"},
			{Name: "send", Usage: "send <item>... [<machine> | --once | --code | --link-from bucket|machine] | --to <grant or name> <file>...", Desc: "Send what arrived on to <machine>/inbox, as nfltr cp does: one item, several, or a file inside one (3/photo.jpg 5 7); with no machine, make one link to it all: through this machine (7 days, 20 downloads; --once: for one device), or for an item that is a file in a bucket straight from there (7 days, also with this machine off; --link-from chooses), or with --code a share code (10 minutes, one device: a phone, a browser); --to sends files of this machine to a paired device that lets it, and waits until Ferryit is open there"},
			{Name: "link", Usage: "link [<name>] [--address] [--days N] [--max-transfer SIZE] [--space SIZE] [--senders N] [--relay-day SIZE]", Desc: "Make a link that lets whoever has it send files here, with no account (in a browser, or nfltr-send send '<link>' <file>), and nothing else"},
			{Name: "pair", Usage: "pair [<name>] [--days N] [--max-transfer SIZE] [--space SIZE] [--senders N] [--relay-day SIZE]", Desc: "Show a QR that lets the one device that reads it send files here, and nothing else; a phone with Ferryit asks its person whether this machine may send to it too"},
			{Name: "grants", Usage: "grants [--json]", Desc: "List who outside the organisation can send here: links and paired devices, their end, what they hold, and whether this machine can send to them too"},
			{Name: "revoke", Usage: "revoke <item or grant> [--rename]", Desc: "End the link and the code to an item (downloads under way are cut; a link straight from the bucket ends only with --rename, which renames the file there), or a grant to send here (a transfer under way ends, and nothing more is put in place; for a paired device this ends both directions)"},
		},
		Examples: []string{
			"nfltr inbox on                       Receive into ~/Downloads/nfltr",
			"nfltr cp report.pdf laptop/inbox     On another machine: send to it",
			"nfltr inbox on --store s3://my-files/inbox --endpoint https://s3.example.com   Receive into a bucket (its keys: ~/.aws/credentials)",
			"nfltr inbox --json                   List what arrived, newest first",
			"nfltr inbox send 3 laptop            Send item 3 on to laptop's inbox",
			"nfltr inbox send 3                   Make a link to item 3",
			"nfltr inbox send 3/photo.jpg 5 7     Make one link to a file of item 3 and to items 5 and 7",
			"nfltr inbox send 3 --link-from machine   Make one that you can count and end, for a file in a bucket",
			"nfltr inbox send 3 --code            Make a code for a phone, good for 10 minutes",
			"nfltr inbox revoke 3                 End that link, and that code",
			"nfltr inbox link Support             A link for the support page: whoever has it can send files here",
			"nfltr inbox pair                     Let your phone or laptop send here",
			"nfltr inbox on --for-phones delete   Keep what others send to your paired phone, locked, until Ferryit opens there",
			"nfltr inbox send --to g1 a.jpg       Send a file to your paired phone, if it lets this machine",
			"nfltr inbox revoke g1                End that link into the inbox",
			"nfltr inbox off                      Stop receiving; what arrived stays",
		},
	}
}

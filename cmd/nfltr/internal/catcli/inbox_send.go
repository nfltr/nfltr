// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/xfer"
)

// cpSource is nfltr cp of a source to a target (a test's stand-in).
var cpSource = connectcli.CpSource

// sending is what nfltr inbox send was asked: what to send, and to is the
// machine it goes to with nfltr cp's flags, "" none: a link, or a code.
type sending struct {
	picks             []pick
	to                string
	cp                []string
	once, plain, code bool
	from              string // --link-from's
	words             string // the picks as they were written
}

// readSending reads nfltr inbox send's arguments: the items first, then
// the machine, then nfltr cp's flags. A number is an item: a machine that is
// named by one is written with its inbox, 5/inbox.
func readSending(args []string) (o sending, err error) {
	if len(slices.DeleteFunc(slices.Clone(args), isCodeFlag)) == 0 {
		return o, errors.New("name the item: nfltr inbox lists them, then nfltr inbox send <item> <machine>, or nfltr inbox send <item> for a link (several items go together: nfltr inbox send 3 5 7)")
	}
	var words []string
	flag := "" // the first that is for no machine
	for i, a := range args {
		switch last := i+1 == len(args) || strings.HasPrefix(args[i+1], "-"); {
		case isCodeFlag(a):
			o.code = true
		case linkFlag(a, &o.once, &o.plain):
		case strings.HasPrefix(a, "-"):
			if len(words) == 0 {
				_, err := itemNumber(a)
				return o, fmt.Errorf("%w (nfltr inbox send --help)", err)
			}
			return o, fmt.Errorf("the machine comes before %s: nfltr inbox send %s <machine> %[1]s", a, o.words)
		case len(words) == 0 && !itemWord(a):
			_, err := itemNumber(a)
			return o, err
		case itemWord(a) && !(last && len(words) > 0 && o.numbered(a, &err)):
			p, err := readPick(a)
			if err != nil {
				return o, err
			}
			o.picks, words = append(o.picks, p), append(words, termtext.Safe(a))
			o.words = strings.Join(words, " ")
			continue
		case err != nil:
			return o, err
		default: // the machine
			o.to, o.cp = a, args[i+1:]
			if !strings.Contains(a, "/") {
				o.to += "/" + inboxService
			}
			if flag != "" {
				if isCodeFlag(flag) {
					return o, fmt.Errorf("the machine comes before %s: nfltr inbox send %s %s %[1]s", flag, o.words, a)
				}
				return o, fmt.Errorf("%s is for a link, with no machine: nfltr inbox send %s %[1]s", flag, o.words)
			}
			if len(o.cp) > 0 && itemWord(o.cp[0]) {
				return o, fmt.Errorf("the machine comes last, after every item: nfltr inbox send %s %s %s", o.words, termtext.Safe(o.cp[0]), a)
			}
			return o, nil
		}
		if flag == "" {
			flag = a
		}
	}
	if o.code && (o.once || o.plain) {
		return o, errors.New("--once and --address are for a link, and a code is for one device by itself: give --code alone")
	}
	return o, nil
}

// numbered is whether a, the last word after others, is the inbox of a
// machine that is named by a number. err: it may be a file as well.
func (o sending) numbered(a string, err *error) bool {
	n, ok := numberedInbox(a)
	if !ok {
		return false
	}
	var it item
	if itemsBeside(inboxLogPath()).read(n, ".json", &it) == nil && slices.ContainsFunc(it.Entries, func(e xfer.Entry) bool { return inside(e.Path, inboxService) }) {
		*err = fmt.Errorf("%s may be a file of item %d or the inbox of a machine named %[2]d: for the file write #%[1]s; to send to that machine, use nfltr cp <file>... %[1]s", a, n)
	}
	return true
}

// inboxSend is nfltr inbox send <item>... [<machine> [cp's flags]]: what the
// items brought, or files inside them, sent on; with no machine, one link to
// all of it.
func inboxSend(args []string, usage func(), stdout, stderr io.Writer) int {
	if slices.ContainsFunc(args, isToFlag) {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return inboxSendTo(ctx, args, stderr)
	}
	if slices.ContainsFunc(args, func(a string) bool { return a == "-h" || a == "--help" || a == "-help" }) {
		usage()
		return 0
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	from, args, err := takeLinkFrom(args)
	if err != nil {
		return fail(err)
	}
	if from != "" && len(args) == 0 {
		return fail(errors.New("the item comes before --link-from: nfltr inbox send <item> --link-from " + from))
	}
	if from == fromBucket && slices.ContainsFunc(args, isCodeFlag) {
		return fail(errors.New("a code always goes through this machine: leave --link-from out"))
	}
	o, err := readSending(args)
	if err != nil {
		return fail(err)
	}
	o.from = from
	if from != "" && o.to != "" {
		return fail(fmt.Errorf("--link-from is for a link, with no machine: nfltr inbox send %s --link-from %s", o.words, from))
	}
	if o.from == fromBucket && (o.once || o.plain) {
		what := "a link for one device goes through this machine, which knows the device: leave --link-from or --once out"
		if o.plain {
			what = "a link straight from the bucket has no nf1... address: leave --link-from or --address out"
		}
		return fail(errors.New(what))
	}
	if o.plain { // that address is this machine's
		o.from = fromMachine
	}
	l := newInboxLog()
	s := itemsBeside(l.path)
	give := func(it item, what string, id func() (int, error)) int {
		if o.code {
			return inboxSendCode(s, it, o.words, id, stdout, stderr)
		}
		return inboxGive(s, it, what, o.words, id, o.once, o.plain, stdout, stderr)
	}
	if len(o.picks) == 1 && o.picks[0].path == "" { // an item as it is
		e, it, err := arrived(s, o.picks[0].n, o.to)
		if err != nil {
			return fail(err)
		}
		if o.to == "" {
			if !o.code {
				if code, done := inboxStraight(s, e.ID, o, stdout, stderr); done {
					return code
				}
			}
			return give(it, fmt.Sprintf("item %d", e.ID), func() (int, error) { return e.ID, nil })
		}
		return inboxSendOn(s, it, e, o, stderr)
	}
	if o.from == fromBucket {
		return fail(errChosenStraight)
	}
	c, err := s.choose(o.picks, o.to)
	if err == nil {
		if err = c.check(); err != nil {
			err = notAsArrived(err, inboxEntry{}, c.item, o.to)
		}
	}
	if err != nil {
		return fail(o.numberMeant(err))
	}
	if len(c.moved) > 0 {
		fmt.Fprintf(stderr, "Some of these have the same name, so each keeps a folder of its item: %s\n", termtext.Safe(strings.Join(c.moved, ", ")))
	}
	if o.to != "" {
		return inboxSendOn(s, c.item, inboxEntry{}, o, stderr)
	}
	files := 0
	for _, e := range c.Entries {
		if !e.Dir {
			files++
		}
	}
	id := 0
	code := give(c.item, "what you chose", func() (_ int, err error) { id, err = l.keepChoice(c); return id, err })
	if code == 0 {
		fmt.Fprintf(stderr, "It gives %d file%s, %s, and nothing else of these items: %s. nfltr inbox lists it as item %d\n", files, plural(files), inboxd.Size(c.bytes()), termtext.Safe(strings.Join(c.tops(), ", ")), id)
	}
	return code
}

// numberMeant is err, with how a machine that is named by a number is
// written, when the last word may have meant one.
func (o sending) numberMeant(err error) error {
	last := o.picks[len(o.picks)-1]
	if len(o.picks) < 2 || o.to != "" {
		return err
	}
	if e, ok := errors.AsType[errNoItem](err); ok && last == (pick{n: e.id}) {
		return fmt.Errorf("%w. A machine that is named %d is written %[2]d/%s here", err, e.id, inboxService)
	}
	if e, ok := errors.AsType[errNotInItem](err); ok && last == e.p && !strings.Contains(e.p.path, "/") {
		return fmt.Errorf("%w. For a service of a machine that is named %d: nfltr cp <file>... %s", err, e.p.n, termtext.Safe(e.p.String()))
	}
	return err
}

// inboxSendOn is nfltr cp of it to o's machine; it is noted at each item it
// is from.
func inboxSendOn(s items, it item, e inboxEntry, o sending, stderr io.Writer) int {
	src, err := it.source(s.dir)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(notAsArrived(err, e, it, o.to).Error()))
		return 1
	}
	code := cpSource(src, append([]string{o.to}, o.cp...))
	if code != 0 {
		return code
	}
	went := map[int][]string{}
	for _, p := range o.picks {
		went[p.n] = append(went[p.n], p.path)
	}
	for n, files := range went {
		if files[0] == "" {
			files = nil
		}
		if err := s.note(n, itemNote{At: time.Now().UTC(), To: strings.TrimSuffix(o.to, "/"+inboxService), Files: files}); err != nil {
			fmt.Fprintf(stderr, "It arrived, but nfltr inbox will not show it: %v\n", termtext.Long(err.Error()))
		}
	}
	return code
}

// takeLinkFrom takes --link-from and its value out of args.
func takeLinkFrom(args []string) (from string, rest []string, err error) {
	for i := 0; i < len(args); i++ {
		name, v, has := strings.Cut(args[i], "=")
		if name != "--link-from" && name != "-link-from" {
			rest = append(rest, args[i])
			continue
		}
		if !has {
			if i++; i < len(args) {
				v = args[i]
			}
		}
		if from, err = linkFrom(v); err != nil {
			return "", nil, err
		}
	}
	return from, rest, nil
}

// linkFlag is whether a is a flag of nfltr inbox send <item>, for a link,
// and sets it.
func linkFlag(a string, once, plain *bool) bool {
	switch strings.TrimPrefix(a, "-") {
	case "-once", "once":
		*once = true
	case "-address", "address":
		*plain = true
	default:
		return false
	}
	return strings.HasPrefix(a, "-")
}

// itemNumber reads an item's number as nfltr inbox lists it.
func itemNumber(arg string) (int, error) {
	n, err := strconv.Atoi(strings.TrimPrefix(arg, "#"))
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%q is no item: give the number that nfltr inbox lists", arg)
	}
	return n, nil
}

// listed is the entry of item id in the inbox log beside s.
func (s items) listed(id int) (inboxEntry, error) {
	es, err := readInboxLog(filepath.Join(filepath.Dir(s.dir), "inbox.log"))
	if err != nil {
		return inboxEntry{}, err
	}
	if i := slices.IndexFunc(es, func(e inboxEntry) bool { return e.ID == id }); i >= 0 {
		return es[i], nil
	}
	return inboxEntry{}, errNoItem{id}
}

// errNoItem is a number that the list does not have.
type errNoItem struct{ id int }

func (e errNoItem) Error() string {
	return fmt.Sprintf("there is no item %d: nfltr inbox lists them", e.id)
}

// arrived is item id, whole and as it was; an error names the next command
// (to: where it was to go, "" a link).
func arrived(s items, id int, to string) (inboxEntry, item, error) {
	e, it, err := recorded(s, id, to)
	if err != nil {
		return e, it, err
	}
	if err := it.check(); err != nil {
		return e, it, notAsArrived(err, e, it, to)
	}
	return e, it, nil
}

// recorded is item id as it arrived, whole; whether its files still are what
// they were is not looked at.
func recorded(s items, id int, to string) (inboxEntry, item, error) {
	var it item
	e, err := s.listed(id)
	if err != nil {
		return e, it, err
	}
	switch e.Status {
	case "partial":
		return e, it, fmt.Errorf("only a part of item %d arrived: run the same nfltr cp again on %s, which sends what is missing; it is a new item then", e.ID, e.Sender)
	case "refused":
		return e, it, fmt.Errorf("nothing of item %d was kept (%s): run nfltr cp again on %s", e.ID, e.Message, e.Sender)
	}
	if err := s.read(e.ID, ".json", &it); err != nil {
		return e, it, fmt.Errorf("item %d has no record of what it brought (it arrived before this version of nfltr): send its files yourself: nfltr cp <file> %s", e.ID, orInbox(to))
	}
	return e, it, nil
}

func orInbox(to string) string {
	if to == "" {
		return "<machine>/" + inboxService
	}
	return to
}

// notAsArrived is err, of an item whose files are not what arrived, with the
// next command.
func notAsArrived(err error, e inboxEntry, it item, to string) error {
	if na, ok := errors.AsType[errNotAsArrived](err); ok {
		if na.item != 0 {
			e.ID, it.Dir = na.item, na.dir
		}
		next := fmt.Sprintf("send what is there now: nfltr cp <file> %s", orInbox(to))
		if na.what == itemGone {
			next = fmt.Sprintf("put it back into %s, or send it from where it is: nfltr cp <file> %s", shownDir(it.Dir), orInbox(to))
		}
		return fmt.Errorf("item %d: %w; %s", e.ID, err, next)
	}
	if e.ID == 0 { // a choice: err says the item
		return err
	}
	return fmt.Errorf("item %d: %w", e.ID, err)
}

// inboxStraight prints item id's link straight from its bucket, when that is
// where its link comes from; done: nothing is left to do.
func inboxStraight(s items, id int, o sending, stdout, stderr io.Writer) (code int, done bool) {
	if !s.goesStraight(id, o.once, o.from, cliconfig.InboxLinkFrom()) {
		return 0, false
	}
	l, err := s.straight(id)
	switch {
	case err == nil:
		return inboxSaid(l, o.plain, stdout, stderr), true
	case o.from == fromBucket:
		fmt.Fprintf(stderr, "Error: no link to item %d: %v\n", id, termtext.Long(err.Error()))
		return 1, true
	}
	fmt.Fprintf(stderr, "The bucket gives no link to item %d (%v), so this one goes through this machine.\n", id, termtext.Long(err.Error()))
	return 0, false
}

// inboxGive prints the link of it (what: its name for people), once this
// machine serves it: for one device (once), as the plain nf1... address
// (plain). words name it in a command; id is its number, asked for once a link can be made.
func inboxGive(s items, it item, what, words string, id func() (int, error), once, plain bool, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	if n := it.bytes(); n > inboxd.LinkBytes {
		return fail(fmt.Errorf("a link serves at most %s, and %s is %s: send it to a machine: nfltr inbox send %s <machine>", anonshare.Size(inboxd.LinkBytes), what, anonshare.Size(anonshare.Over(n, inboxd.LinkBytes)), words))
	}
	if _, _, up := agenthold.Holder(inboxRelay(), linksHold); !up {
		return fail(errors.New("nothing on this machine would serve the link: nfltr up does, as this machine's service. Start it (nfltr daemon install; nfltr daemon status), then run this again"))
	}
	n, err := id()
	if err != nil {
		return fail(err)
	}
	return inboxSaid(s.give(n, newInboxLog().linkRelay, once), plain, stdout, stderr)
}

// inboxSaid prints l, or why there is none.
func inboxSaid(l *xfer.Link, plain bool, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	if l.Error != "" {
		return fail(fmt.Errorf("no link: %s. Check nfltr daemon status, then run this again", l.Error))
	}
	if err := connectcli.PrintLink(stdout, stderr, *l, plain, "this machine", "", fmt.Sprintf("with: nfltr inbox revoke %d", l.Item)); err != nil {
		return fail(err)
	}
	return 0
}

// inboxRevokeLink ends an item's link.
func inboxRevokeLink(args []string, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	rest := slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "--rename" || a == "-rename" })
	rename := len(rest) < len(args)
	if len(rest) != 1 {
		return fail(errors.New("name the one to end: nfltr inbox revoke <item> for the link and the code to an item (nfltr inbox lists them), nfltr inbox revoke <g...> for who can send here (nfltr inbox grants)"))
	}
	n, err := itemNumber(rest[0])
	if err != nil {
		return fail(err)
	}
	s := itemsBeside(inboxLogPath())
	e, err := s.listed(n)
	if err != nil {
		return fail(err)
	}
	still := func() {
		if more := s.stillGiven(e.ID, time.Now()); more != "" {
			fmt.Fprintln(stdout, more)
		}
	}
	_, state, _ := s.link(e.ID, time.Now())
	signed, sstate := s.signed(e.ID, time.Now())
	if rename && sstate != linkLive {
		return fail(fmt.Errorf("--rename ends a link straight from the bucket, and item %d has none that is live (nfltr inbox lists them). Nothing was changed", e.ID))
	}
	if rename { // what serves a choice now has the file open where it is
		if others := s.stillGiven(e.ID, time.Now()); others != "" {
			return fail(fmt.Errorf("a rename would break another link. %s; then run this again. Nothing was changed", others))
		}
	}
	straight := func() int { return inboxRevokeSigned(s, e, signed, rename, stdout, stderr) }
	if had, err := s.endCode(e.ID); err != nil {
		return fail(err)
	} else if had {
		fmt.Fprintf(stdout, "Ended: the code of item %d opens nothing any more, and a download with it has stopped. The files stay. A new code: nfltr inbox send %[1]d --code\n", e.ID)
		if state != linkLive {
			still()
			if sstate == linkLive {
				return straight()
			}
			return 0
		}
	}
	if sstate == linkLive && state != linkLive {
		still()
		return straight()
	}
	switch state {
	case "":
		if sstate != "" {
			fmt.Fprintf(stdout, "The link of item %d straight from the bucket had ended already. A new one: nfltr inbox send %[1]d\n", e.ID)
			still()
			return 0
		}
		if more := s.stillGiven(e.ID, time.Now()); more != "" {
			return fail(fmt.Errorf("item %d has no link and no code of its own out. %s", e.ID, more))
		}
		return fail(fmt.Errorf("item %d has no link and no code out; nfltr inbox send %[1]d makes a link, with --code a code", e.ID))
	case linkEnded:
		fmt.Fprintf(stdout, "The link of item %d had ended already. A new one: nfltr inbox send %[1]d\n", e.ID)
		still()
		return 0
	}
	if err := s.end(e.ID); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "Ended: the link of item %d gives nothing more, and downloads under way stop within a second or two. The files stay. A new link: nfltr inbox send %[1]d\n", e.ID)
	still()
	if sstate == linkLive {
		return straight()
	}
	return 0
}

// inboxRevokeSigned says what ends item e's live link l straight from the
// bucket, and with rename ends it.
func inboxRevokeSigned(s items, e inboxEntry, l signedLink, rename bool, stdout, stderr io.Writer) int {
	if !rename {
		fmt.Fprintf(stderr, `Not ended: the link of item %d straight from the bucket works until %s. Nobody can call such a link back. It ends
by its time, when the file is deleted or renamed in the bucket, or when the bucket's key is replaced at the provider.
To end it now by renaming the file there: nfltr inbox revoke %[1]d --rename
The file then lies in another folder of the bucket, and nfltr goes on finding it.
`, e.ID, l.Expires.Local().Format("2006-01-02 15:04"))
		return 1
	}
	fmt.Fprintf(stderr, "Renaming it in the bucket...\n")
	if err := s.endByRename(e.ID, newInboxLog()); err != nil {
		fmt.Fprintf(stderr, "Error: the link of item %d straight from the bucket may still work: %v. Run this again: nfltr inbox revoke %[1]d --rename\n", e.ID, termtext.Long(err.Error()))
		return 1
	}
	fmt.Fprintf(stdout, "Ended: the store refuses the link of item %d straight from the bucket. A download under way may still finish. The file lies in another folder now: nfltr inbox shows it. A new link: nfltr inbox send %[1]d\n", e.ID)
	return 0
}

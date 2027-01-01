// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build nfltr_teststep

package catcli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/xfer"
)

// LinksLab is a machine's inbox for the browser page's tests: what nfltr up
// does for the links of an inbox, over a lab's nf1 relay (NFLTR_TEST_NF1,
// the host its links name; NFLTR_TEST_LINKS_RELAY and NFLTR_TEST_LINKS_KEY,
// its agents' port and a key there; plaintext). Its state lies beside its
// config, so a process started again is the same machine, switched on again.
// NFLTR_TEST_LINKS_STORE is the setting of an inbox in a bucket: item 1 lies
// there then.
//
//	serve [--once] FILE...  item 1 with a link, printed ("Link: ..."), served until it is killed
//	serve --chosen DIR WORD...  the same of what the words choose (nfltr inbox send) from items 1, 2, ...: what is in DIR/1, DIR/2, ...
//	revoke | expire | use-up | change   what happened to that link since
//	state                   {"state", "downloads", "claimed"}
//	into [TRANSFER [SPACE]] a link into the inbox (nfltr inbox link), printed the same way, with those limits in bytes
//	into-revoke | into-expire   what happened to that link since
//	into-files              {"files": {path: sha256}, "folders": n}: what its holders put there, whole
func LinksLab(args []string) int {
	s := itemsBeside(inboxLogPath())
	if len(args) == 0 {
		args = []string{""}
	}
	err := func() error {
		if strings.HasPrefix(args[0], "into") {
			return labInto(args[0], args[1:])
		}
		id := s.labItem()
		l, state, had := s.link(id, time.Now())
		switch args[0] {
		case "serve":
			return s.lab(args[1:])
		case "revoke":
			return s.end(id)
		case "expire":
			l.Expires = time.Now().Add(-time.Second)
			return s.write(id, ".link", l)
		case "use-up":
			for range l.Downloads - had {
				if err := s.note(id, itemNote{At: time.Now(), Link: l.Made.UnixNano(), Download: true}); err != nil {
					return err
				}
			}
			return nil
		case "change": // the first file is another one now
			var it item
			if err := s.read(id, ".json", &it); err != nil {
				return err
			}
			for _, f := range it.files(s.dir) {
				if f.File != nil {
					return os.WriteFile(f.File.ID(), []byte("another"), 0o600)
				}
			}
			return nil
		case "state":
			_, claimed := s.claimed(id, l)
			return json.NewEncoder(os.Stdout).Encode(map[string]any{"state": state, "downloads": had, "claimed": claimed})
		}
		return fmt.Errorf("links-lab %q", args[0])
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, "links-lab:", err)
		return 1
	}
	return 0
}

func (s items) lab(args []string) error {
	once := len(args) > 0 && args[0] == "--once"
	if once {
		args = args[1:]
	}
	host := os.Getenv("NFLTR_TEST_NF1")
	if _, state, _ := s.link(s.labItem(), time.Now()); state == "" && args[0] == "--chosen" {
		id, err := s.labChoice(args[1], args[2:])
		if err != nil {
			return err
		}
		if _, err := s.make(id, host, time.Now(), once); err != nil {
			return err
		}
	} else if state == "" {
		src, err := xfer.NewSource(args)
		if err != nil {
			return err
		}
		in := inboxd.Landed{Dir: filepath.Dir(args[0]), Offer: src.Manifest}
		if at := os.Getenv("NFLTR_TEST_LINKS_STORE"); at != "" {
			if err := s.store(at, src, &in); err != nil {
				return err
			}
		}
		if err := s.keep(1, in); err != nil {
			return err
		}
		if _, err := s.make(1, host, time.Now(), once); err != nil {
			return err
		}
	}
	l, _, _ := s.link(s.labItem(), time.Now())
	a, err := capaddr.Parse(l.Address)
	if err != nil {
		return err
	}
	link, err := capaddr.Link(capaddr.LinkGet, a)
	if err != nil {
		return err
	}
	linkServer{s: s, listen: labListen(host, link), every: 100 * time.Millisecond}.run(context.Background())
	return nil
}

// labItem is the item with the link: the last, or 1 before there is one.
func (s items) labItem() int {
	id := 1
	for n := range s.links() {
		id = max(id, n)
	}
	return id
}

func (s items) labChoice(dir string, words []string) (int, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
		return 0, err
	}
	l := newInboxLog()
	for n := 1; ; n++ {
		at := filepath.Join(dir, strconv.Itoa(n))
		es, err := os.ReadDir(at)
		if errors.Is(err, fs.ErrNotExist) {
			break
		} else if err != nil {
			return 0, err
		}
		var in []string
		for _, e := range es {
			in = append(in, filepath.Join(at, e.Name()))
		}
		src, err := xfer.NewSource(in)
		if err != nil {
			return 0, err
		}
		if _, err := l.add(inboxEntry{Status: "done"}, inboxd.Landed{Dir: at, Offer: src.Manifest}); err != nil {
			return 0, err
		}
	}
	o, err := readSending(words)
	if err != nil {
		return 0, err
	}
	c, err := s.choose(o.picks, "")
	if err != nil {
		return 0, err
	}
	return l.keepChoice(c)
}

// labListen serves an address at the lab's relay, and prints its link then.
func labListen(host, link string) func(ctx context.Context, l *nf1.Listener, relayCap int64) (inboxd.LinkListener, error) {
	return func(ctx context.Context, l *nf1.Listener, relayCap int64) (inboxd.LinkListener, error) {
		var id [4]byte
		_, _ = rand.Read(id[:])
		ln, err := nfnet.Listen(ctx, nfnet.Config{
			Relay: host, AgentRelay: os.Getenv("NFLTR_TEST_LINKS_RELAY"), Token: os.Getenv("NFLTR_TEST_LINKS_KEY"),
			Plaintext: true, Agent: "link-" + hex.EncodeToString(id[:]),
		}, "link", linkOptions(l, host, relayCap))
		if err != nil {
			return nil, err
		}
		fmt.Println("Link:", link)
		return ln, nil
	}
}

func labInto(what string, args []string) error {
	s, inbox := grantsBeside(inboxLogPath()), filepath.Join(os.Getenv("HOME"), "inbox")
	g, err := s.Read("g1")
	switch what {
	case "into":
	case "into-revoke":
		_, _, err = s.Revoke("g1", time.Now())
		return err
	case "into-expire":
		g.Expires = time.Now().Add(-time.Second).Unix()
		return s.Write(s.Path("g1", ".grant"), g)
	case "into-files":
		files, folders := map[string]string{}, map[string]bool{}
		err := filepath.WalkDir(filepath.Join(inbox, g.Folder()), func(p string, d fs.DirEntry, err error) error {
			if err != nil || strings.HasPrefix(d.Name(), xfer.StagePrefix) {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return err
			}
			rel, err := filepath.Rel(filepath.Join(inbox, g.Folder()), p)
			if err != nil || d.IsDir() {
				return err
			}
			folder, name, _ := strings.Cut(filepath.ToSlash(rel), "/")
			b, err := os.ReadFile(p) // #nosec G304 G122 -- the lab's own inbox
			sum := sha256.Sum256(b)
			files[name], folders[folder] = hex.EncodeToString(sum[:]), true
			return err
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"files": files, "folders": len(folders)})
	default:
		return fmt.Errorf("links-lab %q", what)
	}
	host := os.Getenv("NFLTR_TEST_NF1")
	if err != nil { // the first start
		d, err := inboxd.NewDoor(host)
		if err != nil {
			return err
		}
		g = inboxd.Grant{Holder: inboxd.HolderLink, Name: "a name of its owner's", Address: d.Address, Key: d.Key, Transfer: inboxd.MaxTransfer, Space: inboxd.MaxSpace, Senders: inboxd.MaxSenders, RelayDay: inboxd.MaxRelayDay, Expires: time.Now().Add(inboxd.GrantLinkLife).Unix()}
		for i, to := range []*int64{&g.Transfer, &g.Space} {
			if i < len(args) {
				if *to, err = strconv.ParseInt(args[i], 10, 64); err != nil {
					return err
				}
			}
		}
		if g, err = s.Make(g, time.Now()); err != nil {
			return err
		}
	}
	a, err := capaddr.Parse(g.Address)
	if err != nil {
		return err
	}
	link, err := capaddr.Link(capaddr.LinkPut, a)
	if err != nil {
		return err
	}
	(&inboxd.GrantServer{S: s, Log: newInboxLog(), Listen: labListen(host, link), Inbox: func() string { return inbox }, Every: 100 * time.Millisecond}).Run(context.Background())
	return nil
}

// store receives src into the bucket of setting at, as the inbox does.
func (s items) store(at string, src *xfer.Source, in *inboxd.Landed) error {
	a, b := net.Pipe()
	defer a.Close() //nolint:errcheck
	go func() { _, _, _ = src.Serve(a) }()
	r := xfer.Receiving{K: 1}
	inboxd.PlaceOf(at, s.dir).Into(&r, "", "", inboxd.PlaceNote{Sender: "lab"}, in)
	_, err := xfer.ReceiveFrom(context.Background(), labSession{b}, r)
	return err
}

type labSession struct{ net.Conn }

func (c labSession) Reset() error { return c.Close() }

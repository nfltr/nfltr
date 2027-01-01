// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package phonebuffer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
)

var now = time.Unix(1_800_000_000, 0)

func key(n byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))
}

func sealKey(t testing.TB, n byte) hpke.PrivateKey {
	t.Helper()
	k, err := KEM().NewPrivateKey(bytes.Repeat([]byte{n}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// address is a fixed address of the machine with this key.
func address(t testing.TB, k ed25519.PrivateKey, relay string) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub(k))
	if err != nil {
		t.Fatal(err)
	}
	a := capaddr.Address{Relay: relay, RID: [16]byte{7}, Secret: [32]byte{8}}
	a.Pin = capaddr.Pin(a.Secret, der)
	return a.String()
}

// The parties: the phone, its sealing key, the sender, the computer.
var phone, sender, computer = key(1), key(2), key(3)

func deposit(t testing.TB) Deposit {
	t.Helper()
	fp := inboxgrant.Fingerprint(pub(computer))
	return Deposit{V: version, Phone: pub(phone), Seal: sealKey(t, 4).PublicKey().Bytes(), Sender: pub(sender), Address: address(t, computer, "relay.example.com"),
		Computer: fp[:], Transfer: 50 << 30, Space: 100 << 30, Hold: 30 * 86400, Made: now.Unix() - 60, Expires: now.Unix() + 365*86400}
}

func item(t testing.TB, d Deposit) []byte {
	t.Helper()
	b, err := NewItem(sender, d, 1000, [32]byte{5}, now, [KeySize]byte{6})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fetchGrant() Fetch {
	return Fetch{ID: "g3", Type: TypeFetch, Holder: "device", Name: "Anna's phone", Device: pub(phone), Space: 100 << 30, Hold: 30 * 86400, Made: now.Unix(), Expires: now.Unix() + 365*86400}
}

func TestAnItemFromSenderToPhone(t *testing.T) {
	t.Parallel()
	for _, keep := range []bool{false, true} {
		d := deposit(t)
		d.Keep = keep
		b, err := SignDeposit(phone, d)
		if err != nil {
			t.Fatal(err)
		}
		if d, err = OpenDeposit(b, pub(phone)); err != nil || d.CheckComputer(pub(computer)) != nil {
			t.Fatal(err, d.CheckComputer(pub(computer)))
		}
		e := item(t, d)
		i, id, err := OpenItem(e)
		if err != nil || d.Takes(pub(sender), i, now) != nil || i.Keep != keep {
			t.Fatalf("%+v, %v, %v", i, err, d.Takes(pub(sender), i, now))
		}
		g := fetchGrant()
		if err := g.May(pub(phone), i, now); err != nil {
			t.Fatal(err)
		}
		if k, err := i.Unseal(sealKey(t, 4)); err != nil || k != [KeySize]byte{6} {
			t.Fatalf("the key: %x, %v", k, err)
		}
		r, err := SignReceipt(phone, e, 1000, [32]byte{5}, keep, now)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := OpenReceipt(r, e); err != nil || got.Kept != keep || !bytes.Equal(got.Item, id[:]) {
			t.Errorf("the receipt: %+v, %v", got, err)
		}
	}
}

func TestTheComputerTakesOnlyWhatWasAuthorised(t *testing.T) {
	t.Parallel()
	d := deposit(t)
	good, _, err := OpenItem(item(t, d))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		mod  func(*Deposit, *Item)
		at   time.Time
		want error
	}{
		"as it is":             {func(*Deposit, *Item) {}, now, nil},
		"a full size":          {func(d *Deposit, i *Item) { i.Size = d.Transfer }, now, nil},
		"too big":              {func(d *Deposit, i *Item) { i.Size = d.Transfer + 1 }, now, ErrTooBig},
		"the last second":      {func(d *Deposit, i *Item) { i.Expires = d.Expires + 1 }, time.Unix(d.Expires-1, 0), nil},
		"over":                 {func(d *Deposit, i *Item) { i.Expires = d.Expires + 1 }, time.Unix(d.Expires, 0), ErrOver},
		"an item that is over": {func(_ *Deposit, i *Item) { i.Expires = now.Unix() }, now, ErrOver},
		"not told of a copy":   {func(d *Deposit, _ *Item) { d.Keep = true }, now, ErrKeep},
		"told of none":         {func(_ *Deposit, i *Item) { i.Keep = true }, now, ErrKeep},
		"another phone's":      {func(_ *Deposit, i *Item) { i.To = pub(key(9)) }, now, ErrNotYours},
		"another's item":       {func(_ *Deposit, i *Item) { i.From = pub(key(9)) }, now, ErrNotYours},
	} {
		d, i := d, good
		c.mod(&d, &i)
		if err := d.Takes(pub(sender), i, c.at); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	for until, want := range map[int64]bool{d.Made - 1: false, d.Made: true, d.Made + 1: true} {
		if got := d.Ended(Request{V: version, Op: OpEnd, Sender: pub(sender), Until: until}); got != want {
			t.Errorf("ended up to %d: %v", until-d.Made, got)
		}
	}
	if d.Ended(Request{V: version, Op: OpEnd, Sender: pub(key(9)), Until: d.Made}) {
		t.Error("another sender's end ended it")
	}
	g := fetchGrant()
	if got := g.Ends(good, now); got != good.Expires {
		t.Errorf("Ends: %d", got)
	}
	if g.Hold = 60; g.Ends(good, now) != now.Unix()+60 {
		t.Error("the computer's shorter time does not hold")
	}
}

// strict requires that take refuses every text near b but b itself.
func strict(t *testing.T, name string, b []byte, signedBy ed25519.PrivateKey, domain string, take func([]byte) error) {
	t.Helper()
	if err := take(b); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	head, body := 0, string(b)
	if domain != "" {
		head, body = ed25519.SignatureSize, string(b[ed25519.SignatureSize:])
	}
	remake := func(s string) []byte {
		if head == 0 {
			return []byte(s)
		}
		return append(ed25519.Sign(signedBy, append([]byte(domain), s...)), s...)
	}
	field, _, _ := strings.Cut(body[1:], ",")
	for what, bad := range map[string]string{
		"nothing":          "",
		"null":             "null",
		"cut":              body[:len(body)-1],
		"more behind it":   body + " ",
		"a line":           body + "\n",
		"a space":          "{ " + body[1:],
		"an unknown field": strings.TrimSuffix(body, "}") + `,"zz":1}`,
		"a field twice":    "{" + field + "," + body[1:],
		"a missing field":  "{" + strings.TrimPrefix(body[1:], field+","),
		"another case":     strings.Replace(body, body[1:4], strings.ToUpper(body[1:4]), 1),
		"too long":         body + strings.Repeat(" ", MaxRecord),
	} {
		if err := take(remake(bad)); !errors.Is(err, ErrRecord) {
			t.Errorf("%s, %s: %v, want ErrRecord", name, what, err)
		}
	}
	if strings.Contains(body, `"v":1`) {
		if err := take(remake(strings.Replace(body, `"v":1`, `"v":2`, 1))); !errors.Is(err, ErrRecord) {
			t.Errorf("%s of a later version: %v", name, err)
		}
	}
	if head != 0 {
		for _, n := range []int{0, 1, head} {
			if err := take(b[:n]); !errors.Is(err, ErrRecord) {
				t.Errorf("%s, its first %d bytes: %v", name, n, err)
			}
		}
	}
}

func decodes[R record](b []byte) error { _, err := Decode[R](b); return err }

func TestReadersTakeOneText(t *testing.T) {
	t.Parallel()
	b, err := SignDeposit(phone, deposit(t))
	if err != nil {
		t.Fatal(err)
	}
	strict(t, "Deposit", b, phone, depositDomain, func(b []byte) error { _, err := OpenDeposit(b, pub(phone)); return err })
	e := item(t, deposit(t))
	strict(t, "Item", e, sender, itemDomain, func(b []byte) error { _, _, err := OpenItem(b); return err })
	r, err := SignReceipt(phone, e, 1000, [32]byte{5}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	strict(t, "Receipt", r, phone, receiptDomain, func(b []byte) error { _, err := OpenReceipt(b, e); return err })
	_, id, _ := OpenItem(e)
	enc := func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	strict(t, "Fetch", enc(Encode(fetchGrant())), nil, "", decodes[Fetch])
	strict(t, "Request", enc(Encode(Request{V: version, Op: OpFetch, Item: id[:], From: 9})), nil, "", decodes[Request])
	strict(t, "Listed", enc(Encode(Listed{V: version, Item: e, Ends: 9})), nil, "", decodes[Listed])
	enc(Encode(Listed{V: version}))
	strict(t, "Asked", enc(Encode(Asked{version, [][]byte{id[:]}})), nil, "", decodes[Asked])
	strict(t, "States", enc(Encode(States{version, []State{{State: StateWaits, Ends: 9}}})), nil, "", decodes[States])
}

func TestWritersRefuseWhatReadersWould(t *testing.T) {
	t.Parallel()
	for name, mod := range map[string]func(*Deposit){
		"no sealing key":        func(d *Deposit) { d.Seal = nil },
		"a short sealing key":   func(d *Deposit) { d.Seal = d.Seal[1:] },
		"no sender":             func(d *Deposit) { d.Sender = nil },
		"no address":            func(d *Deposit) { d.Address = "" },
		"half a fingerprint":    func(d *Deposit) { d.Computer = d.Computer[:16] },
		"no size":               func(d *Deposit) { d.Transfer = 0 },
		"less space than size":  func(d *Deposit) { d.Space = d.Transfer - 1 },
		"no time to fetch":      func(d *Deposit) { d.Hold = 0 },
		"for ever":              func(d *Deposit) { d.Hold = 1 << 40 },
		"over before it starts": func(d *Deposit) { d.Expires = d.Made },
	} {
		d := deposit(t)
		mod(&d)
		if _, err := SignDeposit(phone, d); !errors.Is(err, ErrRecord) {
			t.Errorf("a deposit with %s: %v", name, err)
		}
	}
	for name, mod := range map[string]func(*Fetch){
		"a grant to send": func(g *Fetch) { g.Type = "put" },
		"a link's":        func(g *Fetch) { g.Holder = "link" },
		"a hidden name":   func(g *Fetch) { g.Name = "a\nb" },
		"no key":          func(g *Fetch) { g.Device = nil },
		"no space":        func(g *Fetch) { g.Space = 0 },
		"no end":          func(g *Fetch) { g.Hold = 0 },
	} {
		g := fetchGrant()
		mod(&g)
		if _, err := Encode(g); !errors.Is(err, ErrRecord) {
			t.Errorf("a fetch grant, %s: %v", name, err)
		}
	}
	d := deposit(t)
	d.Keep = true
	e := item(t, d)
	_, id, _ := OpenItem(e)
	gone, err := SignReceipt(phone, e, 1000, [32]byte{5}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := SignReceipt(phone, e, 1000, [32]byte{5}, true, now)
	if err != nil {
		t.Fatal(err)
	}
	k := make([]byte, KeySize)
	for name, c := range map[string]struct {
		r  Request
		ok bool
	}{
		"the first":               {Request{Op: OpList}, true},
		"the next":                {Request{Op: OpList, Item: id[:]}, true},
		"half a name":             {Request{Op: OpList, Item: id[:16]}, false},
		"bytes":                   {Request{Op: OpFetch, Item: id[:]}, true},
		"bytes of nothing":        {Request{Op: OpFetch}, false},
		"from before the start":   {Request{Op: OpFetch, Item: id[:], From: -1}, false},
		"gone":                    {Request{Op: OpConfirm, Item: id[:], Receipt: gone}, true},
		"kept":                    {Request{Op: OpConfirm, Item: id[:], Receipt: kept, Key: k}, true},
		"kept with no key":        {Request{Op: OpConfirm, Item: id[:], Receipt: kept}, false},
		"gone with a key":         {Request{Op: OpConfirm, Item: id[:], Receipt: gone, Key: k}, false},
		"gone with half a key":    {Request{Op: OpConfirm, Item: id[:], Receipt: gone, Key: k[:16]}, false},
		"no receipt":              {Request{Op: OpConfirm, Item: id[:]}, false},
		"another item's receipt":  {Request{Op: OpConfirm, Item: k, Receipt: gone}, false},
		"end":                     {Request{Op: OpEnd, Sender: pub(sender), Until: 1}, true},
		"end nobody":              {Request{Op: OpEnd, Until: 1}, false},
		"end at no time":          {Request{Op: OpEnd, Sender: pub(sender)}, false},
		"end with an item":        {Request{Op: OpEnd, Sender: pub(sender), Until: 1, Item: id[:]}, false},
		"a list that ends":        {Request{Op: OpList, Sender: pub(sender)}, false},
		"a question nobody knows": {Request{Op: "take"}, false},
	} {
		c.r.V = version
		if _, err := Encode(c.r); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, l := range map[string]Listed{"an end of nothing": {V: 1, Ends: 1}, "an item with no end": {V: 1, Item: e}, "no envelope": {V: 1, Item: k, Ends: 1}} {
		if _, err := Encode(l); !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestWhatIsAsked: the questions and answers that a writer makes and a reader takes.
func TestWhatIsAsked(t *testing.T) {
	t.Parallel()
	ids := make([][]byte, AskMost+1)
	for n := range ids {
		ids[n] = bytes.Repeat([]byte{byte(n)}, len(ID{}))
	}
	for name, c := range map[string]struct {
		ids [][]byte
		ok  bool
	}{
		"one": {ids[:1], true}, "the most": {ids[:AskMost], true}, "one more": {ids, false}, "none": {nil, false},
		"half a name": {[][]byte{ids[0][:16]}, false}, "one twice": {[][]byte{ids[0], ids[1], ids[0]}, false},
	} {
		if _, err := Encode(Asked{version, c.ids}); (err == nil) != c.ok {
			t.Errorf("a question of %s: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		s  State
		ok bool
		is string
	}{
		"waits": {State{State: StateWaits, Ends: 1}, true, StateWaits}, "waits for ever": {State{State: StateWaits}, false, ""},
		"waits, fetched":  {State{State: StateWaits, Ends: 1, Receipt: ids[0]}, false, ""},
		"fetched":         {State{State: StateFetched, Receipt: ids[0]}, true, StateFetched},
		"fetched, unsaid": {State{State: StateFetched}, true, StateFetched}, // it is the sender's to refuse
		"fetched, waits":  {State{State: StateFetched, Ends: 1}, false, ""},
		"gone":            {State{State: StateGone}, true, StateGone}, "gone, fetched": {State{State: StateGone, Receipt: ids[0]}, false, ""},
		"a later word": {State{State: "eaten", Ends: 1}, true, StateGone}, "no word": {State{}, false, ""},
	} {
		b, err := Encode(States{version, []State{c.s}})
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil {
			continue
		}
		if got, err := Decode[States](b); err != nil || got.Items[0].Is() != c.is {
			t.Errorf("%s is read as %+v, %v", name, got, err)
		}
	}
	if _, err := Encode(States{V: version}); !errors.Is(err, ErrRecord) {
		t.Errorf("no answer: %v", err)
	}
	r, err := SignReceipt(phone, item(t, deposit(t)), 1000, [32]byte{5}, false, time.Unix(1<<40, 0))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := Encode(States{version, slices.Repeat([]State{{State: StateFetched, Receipt: r}}, AskMost)}); err != nil {
		t.Errorf("the longest answer does not fit: %v", err)
	} else {
		t.Logf("the longest answer: %d bytes", len(b))
	}
}

// The longest records still fit, and go into a small message and a pairing.
func TestTheLongestRecordsFit(t *testing.T) {
	t.Parallel()
	d := deposit(t)
	d.Address = address(t, computer, strings.Repeat("a", 243)+".example.com")
	d.Transfer, d.Space, d.Hold, d.Expires = 1<<62, 1<<62, 1<<31-1, 1<<40
	b, err := SignDeposit(phone, d)
	if err != nil {
		t.Fatal(err)
	}
	if b, err = PackNotice(pub(phone), [][]byte{b, b}); err != nil {
		t.Fatal(err)
	}
	n, err := json.Marshal(Notice{b})
	if err != nil || len(n) > 4000 {
		t.Errorf("a notice of %d bytes, %v: no room in a look's 4 KiB", len(n), err)
	}
	d.Keep = true
	e, err := NewItem(sender, d, 1<<62, [32]byte{5}, now, [KeySize]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if b, err = Encode(Listed{V: version, Item: e, Ends: 1 << 40}); err != nil {
		t.Errorf("an item of %d bytes is not listed: %v", len(e), err)
	}
	t.Logf("notice %d, envelope %d, listed %d", len(n), len(e), len(b))
}

// vectors are the bytes that must never change. An envelope's sealed key is
// random, so the test opens it and signs the same values again.
type vectors struct {
	Deposit, Item, Receipt, Kept []byte
	ItemKey                      []byte
	Fetch, List, Get, Confirm    string
	Release, End, Listed, None   string
	Asked, States                string
	Notice                       string
}

func TestVectors(t *testing.T) {
	t.Parallel()
	const file = "testdata/vectors.json"
	d := deposit(t)
	d.Keep = true
	must := func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var want vectors
	if os.Getenv("UPDATE_GOLDEN") == "" {
		if err := json.Unmarshal(must(os.ReadFile(file)), &want); err != nil {
			t.Fatal(err)
		}
	} else {
		if b, err := os.ReadFile(file); err != nil || json.Unmarshal(b, &want) != nil {
			want.Item = item(t, d)
		}
	}
	i, id, err := OpenItem(want.Item)
	if err != nil {
		t.Fatal(err)
	}
	k, err := i.Unseal(sealKey(t, 4))
	if err != nil {
		t.Fatal(err)
	}
	got := vectors{Deposit: must(SignDeposit(phone, d)), Item: must(sign(itemDomain, sender, i)), ItemKey: k[:]}
	got.Receipt = must(SignReceipt(phone, want.Item, 1000, [32]byte{5}, false, now))
	got.Kept = must(SignReceipt(phone, want.Item, 1000, [32]byte{5}, true, now))
	got.Fetch = string(must(Encode(fetchGrant())))
	got.List = string(must(Encode(Request{V: 1, Op: OpList})))
	got.Get = string(must(Encode(Request{V: 1, Op: OpFetch, Item: id[:], From: 65536})))
	got.Confirm = string(must(Encode(Request{V: 1, Op: OpConfirm, Item: id[:], Receipt: got.Receipt})))
	got.Release = string(must(Encode(Request{V: 1, Op: OpConfirm, Item: id[:], Receipt: got.Kept, Key: k[:]})))
	got.End = string(must(Encode(Request{V: 1, Op: OpEnd, Sender: pub(sender), Until: now.Unix()})))
	got.Listed = string(must(Encode(Listed{V: 1, Item: want.Item, Ends: now.Unix() + 86400})))
	got.None = string(must(Encode(Listed{V: 1})))
	got.Asked = string(must(Encode(Asked{1, [][]byte{id[:], make([]byte, len(id))}})))
	got.States = string(must(Encode(States{1, []State{{State: StateWaits, Ends: now.Unix() + 86400}, {State: StateFetched, Receipt: got.Receipt}, {State: StateGone}}})))
	other := d
	other.Address, other.Keep, other.Expires = address(t, key(9), "relay2.example.com"), false, d.Expires+1
	got.Notice = string(must(json.Marshal(Notice{must(PackNotice(pub(phone), [][]byte{got.Deposit, must(SignDeposit(phone, other))}))})))
	b := append(must(json.MarshalIndent(got, "", " ")), '\n')
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !bytes.Equal(b, must(os.ReadFile(file))) {
		t.Errorf("the bytes changed: they are frozen; a change is version 2\n%s", b)
	}
}

type rec string

type said struct {
	t rec
	b []byte
}

// wire is one end of a pairing's record channel in memory.
type wire struct {
	out chan<- said
	in  <-chan said
}

func (w wire) Send(_ context.Context, t rec, b []byte) error {
	w.out <- said{t, b}
	return nil
}

func (w wire) Recv(ctx context.Context) (rec, []byte, error) {
	select {
	case r := <-w.in:
		return r.t, r.b, nil
	case <-ctx.Done():
		return "", nil, ctx.Err()
	}
}

// TestAnAppFromBeforeTheNoticePairs: each half of inboxgrant's pairing, which
// knows a notice in PAIRED alone, with a peer that puts one into every record it
// says. It reads what it read before, and the signature over the whole
// records holds.
func TestAnAppFromBeforeTheNoticePairs(t *testing.T) {
	t.Parallel()
	b, err := SignDeposit(phone, deposit(t))
	if err != nil {
		t.Fatal(err)
	}
	if b, err = PackNotice(pub(phone), [][]byte{b}); err != nil {
		t.Fatal(err)
	}
	n := Notice{b}
	sid := [16]byte{1}
	door := inboxgrant.Door{Name: "nas", Address: address(t, computer, "relay.example.com"), Key: pub(computer), Device: pub(phone)}
	me := inboxgrant.Device{Name: "phone", Key: pub(sender)}
	terms := inboxgrant.Terms{Grant: "g2", Expires: 9, Transfer: 1, Space: 2, Senders: 3, RelayDay: 4, Buffer: b}
	say := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil || !bytes.Contains(b, []byte(`"buffer":"`)) {
			t.Fatalf("no notice in %s, %v", b, err)
		}
		return b
	}
	// SEEN as inboxgrant signs it, over the whole records that were said.
	seen := func(door, device []byte) []byte {
		d, v := sha256.Sum256(door), sha256.Sum256(device)
		return slices.Concat([]byte("nfltr-inbox-seen-v1\x00"), sid[:], d[:], v[:])
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	t.Run("the device", func(t *testing.T) {
		x, y := make(chan said, 4), make(chan said, 4)
		old := wire{x, y}
		d := say(struct {
			inboxgrant.Door
			Notice
		}{door, n})
		y <- said{"DOOR", d}
		go func() {
			sig, _ := json.Marshal(ed25519.Sign(computer, seen(d, (<-x).b)))
			y <- said{"SEEN", sig}
			y <- said{"PAIRED", say(terms)}
		}()
		got, err := inboxgrant.Join(ctx, old, inboxgrant.QR{SID: sid, FP: inboxgrant.Fingerprint(pub(computer))}, me)
		if err != nil || got.Name != door.Name || got.Address != door.Address || !got.Device.Equal(door.Device) {
			t.Fatalf("%+v, %v", got, err)
		}
		if paired, err := inboxgrant.Paired(ctx, old); err != nil || !reflect.DeepEqual(paired, terms) {
			t.Errorf("%+v, %v", paired, err)
		}
	})
	t.Run("the inbox", func(t *testing.T) {
		x, y := make(chan said, 4), make(chan said, 4)
		m := say(struct {
			inboxgrant.Device
			Notice
		}{me, n})
		y <- said{"DEVICE", m}
		got, err := inboxgrant.Invite(ctx, wire{x, y}, sid, door, computer)
		if err != nil || got.Name != me.Name || !got.Key.Equal(me.Key) || got.Back != "" {
			t.Fatalf("%+v, %v", got, err)
		}
		d, s := <-x, <-x
		var sig []byte
		if err := json.Unmarshal(s.b, &sig); err != nil || !ed25519.Verify(pub(computer), seen(d.b, m), sig) {
			t.Errorf("SEEN does not cover the record with the notice: %v", err)
		}
	})
}

func FuzzDeposit(f *testing.F) {
	b, err := SignDeposit(phone, deposit(f))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b[ed25519.SignatureSize:])
	f.Fuzz(func(t *testing.T, body []byte) {
		b := append(ed25519.Sign(phone, append([]byte(depositDomain), body...)), body...)
		d, err := OpenDeposit(b, pub(phone))
		if err != nil {
			return
		}
		if again, err := SignDeposit(phone, d); err != nil || !bytes.Equal(again, b) {
			t.Errorf("took %q, which is not its one text (%v)", body, err)
		}
	})
}

func FuzzItem(f *testing.F) {
	f.Add(item(f, deposit(f))[ed25519.SignatureSize:])
	f.Fuzz(func(t *testing.T, body []byte) {
		b := append(ed25519.Sign(sender, append([]byte(itemDomain), body...)), body...)
		i, _, err := OpenItem(b)
		if err != nil {
			return
		}
		if again, err := sign(itemDomain, sender, i); err != nil || !bytes.Equal(again, b) {
			t.Errorf("took %q, which is not its one text (%v)", body, err)
		}
		_, _ = i.Unseal(sealKey(t, 4))
	})
}

func FuzzReceipt(f *testing.F) {
	e := item(f, deposit(f))
	b, err := SignReceipt(phone, e, 1000, [32]byte{5}, false, now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b[ed25519.SignatureSize:])
	f.Fuzz(func(t *testing.T, body []byte) {
		r, err := OpenReceipt(append(ed25519.Sign(phone, append([]byte(receiptDomain), body...)), body...), e)
		if err == nil && (r.Kept || !bytes.Equal(body, b[ed25519.SignatureSize:])) {
			t.Errorf("took %q", body)
		}
	})
}

// sameText: what Decode takes, Encode writes.
func sameText[R record](t *testing.T, b []byte) {
	t.Helper()
	if r, err := Decode[R](b); err == nil {
		if again, err := Encode(r); err != nil || !bytes.Equal(again, b) {
			t.Errorf("took %q, which is not its one text (%v)", b, err)
		}
	}
}

func FuzzFetch(f *testing.F) {
	b, err := Encode(fetchGrant())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) { sameText[Fetch](t, b) })
}

func FuzzRequest(f *testing.F) {
	e := item(f, deposit(f))
	r, err := SignReceipt(phone, e, 1000, [32]byte{5}, false, now)
	if err != nil {
		f.Fatal(err)
	}
	_, id, _ := OpenItem(e)
	for _, r := range []Request{{Op: OpList}, {Op: OpFetch, Item: id[:], From: 1}, {Op: OpConfirm, Item: id[:], Receipt: r}, {Op: OpEnd, Sender: pub(sender), Until: 1}} {
		r.V = version
		b, err := Encode(r)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) { sameText[Request](t, b) })
}

func FuzzListed(f *testing.F) {
	b, err := Encode(Listed{V: version, Item: item(f, deposit(f)), Ends: 1})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) { sameText[Listed](t, b) })
}

func FuzzAsked(f *testing.F) {
	b, err := Encode(Asked{version, [][]byte{make([]byte, len(ID{}))}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) { sameText[Asked](t, b) })
}

func FuzzStates(f *testing.F) {
	b, err := Encode(States{version, []State{{State: StateWaits, Ends: 1}, {State: StateFetched, Receipt: []byte{1}}, {State: StateGone}, {State: "eaten"}}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) { sameText[States](t, b) })
}

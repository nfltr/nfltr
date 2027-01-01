// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package phonebuffer

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var (
	itemKey   = [KeySize]byte{6}
	itemNonce = [NonceSize]byte{7}
)

// pattern is n bytes that differ from part to part.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7>>3) ^ byte(i>>16)
	}
	return b
}

func readers(data ...[]byte) (from []io.ReaderAt) {
	for _, d := range data {
		from = append(from, bytes.NewReader(d))
	}
	return from
}

// sample is an item of three files, two of them in a folder, over five parts,
// with an empty folder, and what is in it.
func sample(t testing.TB) (*Sealed, [][]byte) {
	t.Helper()
	data := [][]byte{pattern(3), {}, pattern(4*partSize + 9), {}}
	s, err := seal(itemKey, itemNonce, []File{
		{Name: "a.jpg", Size: 3, Time: 1_700_000_000},
		{Name: "trip/empty", Time: -1},
		{Name: "trip/Anna's <film> 👩‍👧.mov", Size: 4*partSize + 9},
		{Name: "trip/later", Dir: true},
	}, append(readers(data[:3]...), nil))
	if err != nil {
		t.Fatal(err)
	}
	return s, data
}

func bytesOf(t testing.TB, s *Sealed) []byte {
	t.Helper()
	b, err := io.ReadAll(io.NewSectionReader(s, 0, s.Size))
	if err != nil || int64(len(b)) != s.Size {
		t.Fatalf("%d of %d bytes, %v", len(b), s.Size, err)
	}
	return b
}

// raw is the sealed bytes of any contents.
func raw(t testing.TB, key []byte, nonce [NonceSize]byte, contents []byte) []byte {
	t.Helper()
	st, err := newStream(key, nonce, int64(len(contents)))
	if err != nil {
		t.Fatal(err)
	}
	return bytesOf(t, &Sealed{Nonce: nonce, Size: st.size(), stream: st, list: contents})
}

// whole opens b, and every part of it.
func whole(key [KeySize]byte, b []byte) error {
	c, err := OpenContents(key, bytes.NewReader(b), int64(len(b)))
	if err == nil {
		_, err = c.Check()
	}
	return err
}

// partOf is sealed part n in b.
func partOf(b []byte, n int) []byte {
	b = b[NonceSize+n*sealedPart:]
	return b[:min(len(b), sealedPart)]
}

func TestContentsComeOutAsTheyWentIn(t *testing.T) {
	t.Parallel()
	s, data := sample(t)
	b := bytesOf(t, s)
	c, err := OpenContents(itemKey, bytes.NewReader(b), s.Size)
	if err != nil || !slices.Equal(c.Files, s.files) {
		t.Fatalf("%+v, %v", c, err)
	}
	for i, want := range data {
		if got, err := io.ReadAll(c.File(i)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %d bytes, %v", c.Files[i].Name, len(got), err)
		}
	}
	if h, err := c.Check(); err != nil || h != s.Hash {
		t.Errorf("the hash: %x, %v, want %x", h, err, s.Hash)
	}
	x, err := Seal(s.files, s.from)
	if err != nil {
		t.Fatal(err)
	}
	y, err := Seal(s.files, s.from)
	if err != nil || x.Key == y.Key || x.Nonce == y.Nonce || x.Hash == y.Hash {
		t.Errorf("the same files sealed twice share a key, a nonce or a hash (%v)", err)
	}
}

// TestPartsAreAges: payloads that filippo.io/age v1.4.0 wrote, by the SHA-256
// of each (its file key is 16 bytes).
func TestPartsAreAges(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		n                int
		key, nonce, want string
	}{
		{1, "617481c068dc800cee9288f7d0c4dbe6", "d463ba7070bf649d65419f4f96bca2e3", "dced2cd4531fdbe8e17d4fd794b4e8e0a536674aca25272ebad488b7d1b89fa1"},
		{65536, "966e8e69bb531eaeb5e4b5f85cc0374d", "e31d6bde21d49641dd181ecdf6be8028", "25837c65270b8f77fba28955fa94439d7d84db917f7a38e86c6a2854b94c562e"},
		{65537, "18de349d5c17f710b06ee98350e46731", "88fbe521ef3a68fa00b264b4c73a46cc", "9faf2bcf8b28c2ed22f831133210c0d93e4faa32a9f3b645a172b6143e05fbb7"},
		{196613, "fac02958a4d5b2f757811acd8c3c14da", "e0e8464eef6c8eb8890754632c7583b0", "7756ad66bf1f1c2dcf587c8bcfc75ce589ec79841af85932d6b375d6b877d819"},
	} {
		key, _ := hex.DecodeString(c.key)
		nonce, _ := hex.DecodeString(c.nonce)
		p := make([]byte, c.n)
		for i := range p {
			p[i] = byte(i * 7 >> 3)
		}
		if got := sha256.Sum256(raw(t, key, [NonceSize]byte(nonce), p)); hex.EncodeToString(got[:]) != c.want {
			t.Errorf("%d bytes: %x, want age's %s", c.n, got, c.want)
		}
	}
}

// A cut at a part's end leaves only whole parts: the one that is now last was
// not sealed as the last. A cut elsewhere breaks a part.
func TestACutItemIsRefused(t *testing.T) {
	t.Parallel()
	s, _ := sample(t)
	b := bytesOf(t, s)
	for n := range s.parts() {
		cut := b[:NonceSize+n*sealedPart]
		c := Contents{stream: s.stream, sealed: bytes.NewReader(cut)}
		c.contents = n * partSize
		if n > 0 {
			if _, err := c.part(n - 1); !errors.Is(err, ErrPart) {
				t.Errorf("part %d as the last one: %v", n-1, err)
			}
		}
		if err := whole(itemKey, cut); err == nil {
			t.Errorf("an item of %d of its %d parts was taken", n, s.parts())
		}
	}
	for _, n := range []int{0, 1, NonceSize, NonceSize + 1, NonceSize + 16, NonceSize + 17, len(b) - 1, NonceSize + sealedPart + 16} {
		if err := whole(itemKey, b[:n]); !errors.Is(err, ErrPart) && !errors.Is(err, ErrContents) {
			t.Errorf("its first %d bytes: %v", n, err)
		}
	}
	if err := whole(itemKey, append(slices.Clone(b), 0)); !errors.Is(err, ErrPart) && !errors.Is(err, ErrContents) {
		t.Errorf("a byte more: %v", err)
	}
}

func TestSwappedPartsAreRefused(t *testing.T) {
	t.Parallel()
	s, _ := sample(t)
	b := bytesOf(t, s)
	c := slices.Clone(b)
	copy(partOf(c, 2), partOf(b, 3))
	copy(partOf(c, 3), partOf(b, 2))
	if err := whole(itemKey, c); !errors.Is(err, ErrPart) {
		t.Error(err)
	}
}

func TestARepeatedPartIsRefused(t *testing.T) {
	t.Parallel()
	s, _ := sample(t)
	b := bytesOf(t, s)
	c := slices.Clone(b)
	copy(partOf(c, 2), partOf(b, 1))
	if err := whole(itemKey, c); !errors.Is(err, ErrPart) {
		t.Errorf("in the next one's place: %v", err)
	}
	c = slices.Concat(b[:NonceSize+2*sealedPart], partOf(b, 1), b[NonceSize+2*sealedPart:])
	if err := whole(itemKey, c); !errors.Is(err, ErrPart) && !errors.Is(err, ErrContents) {
		t.Errorf("put in between: %v", err)
	}
}

// Two items differ in the key; under one key they still differ in the nonce.
func TestAnotherItemsPartIsRefused(t *testing.T) {
	t.Parallel()
	s, _ := sample(t)
	b := bytesOf(t, s)
	for name, o := range map[string]struct {
		key   [KeySize]byte
		nonce [NonceSize]byte
	}{"another key": {[KeySize]byte{1}, itemNonce}, "another nonce": {itemKey, [NonceSize]byte{1}}} {
		other, err := seal(o.key, o.nonce, s.files, s.from)
		if err != nil {
			t.Fatal(err)
		}
		c := slices.Clone(b)
		copy(partOf(c, 2), partOf(bytesOf(t, other), 2))
		if err := whole(itemKey, c); !errors.Is(err, ErrPart) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAChangedByteIsRefused(t *testing.T) {
	t.Parallel()
	s, _ := sample(t)
	b := bytesOf(t, s)
	for _, at := range []int{0, NonceSize, NonceSize + sealedPart - 1, NonceSize + 2*sealedPart, len(b) - 1} {
		c := slices.Clone(b)
		c[at] ^= 1
		if err := whole(itemKey, c); !errors.Is(err, ErrPart) {
			t.Errorf("byte %d: %v", at, err)
		}
	}
	if err := whole([KeySize]byte{}, b); !errors.Is(err, ErrPart) {
		t.Errorf("another key: %v", err)
	}
}

// contents is what a list text and the bytes behind it make, padded to size.
func contents(text string, behind, size int) []byte {
	b := append(binary.BigEndian.AppendUint32(nil, uint32(len(text))), text...)
	b = append(b, pattern(behind)...)
	return append(b, make([]byte, max(0, size-len(b)))...)
}

func TestAFileThatEndsEarlyIsRefused(t *testing.T) {
	t.Parallel()
	const text = `{"v":1,"files":[{"name":"a","size":200000}]}`
	full := int(padme(int64(4 + len(text) + 200000)))
	if err := whole(itemKey, raw(t, itemKey[:], itemNonce, contents(text, 200000, full))); err != nil {
		t.Fatalf("as it is: %v", err)
	}
	for name, size := range map[string]int{"cut in the file": 100000, "a byte less": full - 1, "a byte more": full + 1, "more behind it": 2 * full, "no file": 4 + len(text)} {
		b := contents(text, min(200000, size-4-len(text)), size)
		if err := whole(itemKey, raw(t, itemKey[:], itemNonce, b)); !errors.Is(err, ErrContents) {
			t.Errorf("%s: %v", name, err)
		}
	}
	b := contents(text, 200000, full)
	b[len(b)-1] = 1
	if err := whole(itemKey, raw(t, itemKey[:], itemNonce, b)); !errors.Is(err, ErrContents) {
		t.Errorf("something in the padding: %v", err)
	}
}

// openList opens an item of no bytes whose list is of files.
func openList(t testing.TB, files string) error {
	text := `{"v":1,"files":[` + files + `]}`
	return whole(itemKey, raw(t, itemKey[:], itemNonce, contents(text, 0, int(padme(int64(4+len(text)))))))
}

func TestANameThatLeavesTheItemIsRefused(t *testing.T) {
	t.Parallel()
	x := strings.Repeat("x", maxName)
	long := strings.Repeat(x+"/", 15) + x[:127] + "/" + x[:128] // maxPath
	deep := strings.Repeat("d/", maxDepth-1)                    // and one part more
	open := func(name string) error {
		j, err := json.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}
		return openList(t, `{"name":`+string(j)+`,"size":0}`)
	}
	for _, name := range []string{
		"/etc/passwd", "a//b", "a/", "/", "", // an empty part
		"..", "../a", "a/../b", "a/..", ".", "./a", "a/./b", "a/.",
		`a\b`, `C:\a`, `a/b\c`, "a\x00b", "a\nb", "\x1b[2J", "a/\x7f",
		x + "x", "a/" + x + "x", long + "x", deep + "d/a",
	} {
		if _, err := Seal([]File{{Name: name}}, readers(nil)); !errors.Is(err, ErrName) {
			t.Errorf("%q was sealed: %v", name, err)
		}
		if err := open(name); !errors.Is(err, ErrName) {
			t.Errorf("%q was opened: %v", name, err)
		}
	}
	if _, err := Seal([]File{{Name: "a\xff"}}, readers(nil)); !errors.Is(err, ErrName) {
		t.Errorf("no UTF-8: %v", err)
	}
	for _, name := range []string{
		"a", "...", "..a", ".hidden", "a b", "a:b", "Ünï <&>.jpg", "\ufffd", x,
		"a/b", "album/.../..a/.hidden", x + "/" + x, long, deep + "a",
	} {
		if err := open(name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// A name is a file's or a folder's, in any order of the list.
func TestAFileThatIsAlsoAFolderIsRefused(t *testing.T) {
	t.Parallel()
	for _, files := range []string{
		`{"name":"a","size":0},{"name":"a/b","size":0}`,
		`{"name":"a/b/c","size":0},{"name":"a","size":0}`,
		`{"name":"a/b","size":0},{"name":"a/b/c/d","size":0,"dir":true}`,
		`{"name":"a","size":0},{"name":"a","size":0,"dir":true}`,
		`{"name":"a","size":0,"dir":true},{"name":"a","size":0,"dir":true}`,
	} {
		if err := openList(t, files); !errors.Is(err, ErrContents) {
			t.Errorf("%s: %v", files, err)
		}
	}
	for _, files := range []string{
		`{"name":"a","size":0,"dir":true},{"name":"a/b","size":0}`,
		`{"name":"a/b","size":0},{"name":"a","size":0,"dir":true}`,
		`{"name":"a/b","size":0},{"name":"a/c","size":0},{"name":"ab","size":0},{"name":"a-","size":0}`,
		// An ordinary send offers these too, and its receiver takes the offer.
		`{"name":"a","size":0},{"name":"A","size":0}`,
		`{"name":"a","size":0},{"name":"A/b","size":0}`,
		"{\"name\":\"\u00e9\",\"size\":0},{\"name\":\"e\u0301\",\"size\":0}",
	} {
		if err := openList(t, files); err != nil {
			t.Errorf("%s: %v", files, err)
		}
	}
}

func TestAFolderHasNoSizeAndNoTime(t *testing.T) {
	t.Parallel()
	for _, f := range []File{{Name: "a", Dir: true, Size: 1}, {Name: "a", Dir: true, Time: 1}} {
		if _, err := Seal([]File{f}, readers([]byte{1})); !errors.Is(err, ErrContents) {
			t.Errorf("%+v: %v", f, err)
		}
	}
}

func TestATimeOutOfRangeIsRefused(t *testing.T) {
	t.Parallel()
	for text, ok := range map[string]bool{
		"1": true, "-1": true, "9223372036": true, "-9223372036": true,
		"9223372037": false, "-9223372037": false, "9223372036854775807": false, "-9223372036854775808": false,
		"9223372036854775808": false, "1.5": false, "1e3": false, `"1"`: false, "null": false,
		"0": false, // not known has one text: no field
	} {
		if err := openList(t, `{"name":"a","size":0,"mtime":`+text+`}`); ok && err != nil || !ok && !errors.Is(err, ErrContents) {
			t.Errorf("%s: %v", text, err)
		}
	}
}

func TestTheListHasOneText(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"nothing":          ``,
		"null":             `null`,
		"no files":         `{"v":1,"files":[]}`,
		"no list":          `{"v":1,"files":null}`,
		"a later version":  `{"v":2,"files":[{"name":"a","size":0}]}`,
		"a space":          `{"v":1, "files":[{"name":"a","size":0}]}`,
		"another order":    `{"files":[{"name":"a","size":0}],"v":1}`,
		"an unknown field": `{"v":1,"files":[{"name":"a","size":0,"mode":1}]}`,
		"a missing field":  `{"v":1,"files":[{"name":"a"}]}`,
		"not a folder":     `{"v":1,"files":[{"name":"a","size":0,"dir":false}]}`,
		"a time first":     `{"v":1,"files":[{"name":"a","mtime":1,"size":0}]}`,
		"a name twice":     `{"v":1,"files":[{"name":"a","size":0},{"name":"a","size":0}]}`,
		"less than none":   `{"v":1,"files":[{"name":"a","size":-1}]}`,
		"no UTF-8":         "{\"v\":1,\"files\":[{\"name\":\"a\xff\",\"size\":0}]}",
		"more than all":    `{"v":1,"files":[{"name":"a","size":9223372036854775807},{"name":"b","size":9223372036854775807}]}`,
	} {
		if err := whole(itemKey, raw(t, itemKey[:], itemNonce, contents(text, 0, int(padme(int64(4+len(text))))))); !errors.Is(err, ErrContents) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, b := range map[string][]byte{"no length": {0, 0, 1}, "a length over the end": {0, 0, 1, 0, '{'}, "a length over the bound": {255, 255, 255, 255}} {
		if err := whole(itemKey, raw(t, itemKey[:], itemNonce, b)); !errors.Is(err, ErrContents) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, files := range map[string][]File{"no files": nil, "a name twice": {{Name: "a"}, {Name: "a"}}, "less than none": {{Name: "a", Size: -1}}, "too big": {{Name: "a", Size: math.MaxInt64}}, "too many": slices.Repeat([]File{{}}, 5000)} {
		for i := range files {
			if name == "too many" {
				files[i].Name = strings.Repeat(strings.Repeat("x", 200)+"/", 18) + strconv.Itoa(i) // 18 MB of names
			}
		}
		if _, err := Seal(files, make([]io.ReaderAt, len(files))); !errors.Is(err, ErrContents) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Seal([]File{{Name: "a"}}, nil); !errors.Is(err, ErrContents) {
		t.Errorf("a file with no bytes to read: %v", err)
	}
}

// A list longer than a part, and every length of a cut in the reads.
func TestManyFiles(t *testing.T) {
	t.Parallel()
	var files []File
	var data [][]byte
	for i := range 2000 {
		files = append(files, File{Name: strings.Repeat("n", 50) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676)), Size: int64(i % 3)})
		data = append(data, pattern(i%3))
	}
	s, err := Seal(files, readers(data...))
	if err != nil || len(s.list) <= partSize {
		t.Fatalf("a list of %d bytes, %v", len(s.list), err)
	}
	c, err := OpenContents(s.Key, s, s.Size)
	if err != nil {
		t.Fatal(err)
	}
	for i := range files {
		if got, err := io.ReadAll(c.File(i)); err != nil || !bytes.Equal(got, data[i]) {
			t.Fatalf("file %d: %x, %v", i, got, err)
		}
	}
	if h, err := c.Check(); err != nil || h != s.Hash {
		t.Error(h, err)
	}
}

// A deposit is cut, and the app is started again.
func TestADepositGoesOnWhereItWasCut(t *testing.T) {
	t.Parallel()
	s, data := sample(t)
	b := bytesOf(t, s)
	e, err := NewItem(sender, deposit(t), s.Size, s.Hash, now, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Reseal(e, s.Key, s.Nonce, s.files, s.from)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []int64{0, 1, NonceSize - 1, NonceSize, NonceSize + 1, NonceSize + sealedPart, NonceSize + 2*sealedPart + 7, s.Size - 1, s.Size} {
		rest, err := io.ReadAll(io.NewSectionReader(again, at, s.Size-at))
		if err != nil || !bytes.Equal(rest, b[at:]) {
			t.Errorf("from %d: %d bytes, %v", at, len(rest), err)
		}
	}
	if _, err := again.ReadAt(make([]byte, 1), -1); err == nil {
		t.Error("read before the start")
	}
	changed := slices.Clone(data[2])
	changed[3*partSize] ^= 1
	for name, d := range map[string][]byte{"changed": changed, "shorter": data[2][:len(data[2])-1]} {
		if _, err := Reseal(e, s.Key, s.Nonce, s.files, append(readers(data[0], data[1], d), nil)); !errors.Is(err, ErrChanged) {
			t.Errorf("a file that is %s: %v", name, err)
		}
	}
	if _, err := Reseal(e, s.Key, [NonceSize]byte{}, s.files, s.from); !errors.Is(err, ErrChanged) {
		t.Errorf("another nonce: %v", err)
	}
	if _, err := Reseal(e[1:], s.Key, s.Nonce, s.files, s.from); err == nil {
		t.Error("no envelope")
	}
}

// A file that changes after the envelope was made gives out nothing of what it
// became: two texts under one key and nonce show each other.
func TestAFileThatChangesIsNotSent(t *testing.T) {
	t.Parallel()
	d := pattern(3 * partSize)
	s, err := Seal([]File{{Name: "a", Size: int64(len(d))}}, readers(d))
	if err != nil {
		t.Fatal(err)
	}
	d[partSize+100] ^= 1
	b := make([]byte, s.Size)
	if n, err := s.ReadAt(b, 0); !errors.Is(err, ErrChanged) || n != NonceSize+sealedPart {
		t.Errorf("%d bytes, %v, want the first part and ErrChanged", n, err)
	}
}

// A fetch is cut: what is there opens, the rest is not there yet, and no part
// is refused for it.
func TestAFetchGoesOnWhereItWasCut(t *testing.T) {
	t.Parallel()
	s, data := sample(t)
	b := bytesOf(t, s)
	for _, n := range []int{0, NonceSize, NonceSize + 100} {
		if _, err := OpenContents(itemKey, bytes.NewReader(b[:n]), s.Size); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("the list from %d bytes: %v", n, err)
		}
	}
	at := NonceSize + 2*sealedPart + 7
	c, err := OpenContents(itemKey, bytes.NewReader(b[:at]), s.Size)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c.File(2))
	if !errors.Is(err, io.ErrUnexpectedEOF) || len(got) == 0 || !bytes.HasPrefix(data[2], got) {
		t.Errorf("%d bytes of the last file, %v", len(got), err)
	}
	if _, err := c.Check(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a part of an item is whole: %v", err)
	}
	rest := make([]byte, len(b)-at)
	if _, err := s.ReadAt(rest, int64(at)); err != nil {
		t.Fatal(err)
	}
	if c, err = OpenContents(itemKey, bytes.NewReader(append(b[:at:at], rest...)), s.Size); err != nil {
		t.Fatal(err)
	}
	if h, err := c.Check(); err != nil || h != s.Hash {
		t.Error(h, err)
	}
}

// The size that the computer sees says little of one file's.
func TestTheSizeIsRounded(t *testing.T) {
	t.Parallel()
	for n, want := range map[int64]int64{4: 4, 9: 10, 100: 104, 1000: 1024, 65537: 67584, 1 << 30: 1 << 30, 1<<30 + 1: 1<<30 + 1<<25} {
		if got := padme(n); got != want {
			t.Errorf("padme(%d) = %d, want %d", n, got, want)
		}
	}
	for n := int64(4); n < 1<<50; n += n/7 + 1 {
		p := padme(n)
		if p < n || padme(p) != p || (p-n)*100 > 12*n || n >= partSize && (p-n)*32 > n {
			t.Fatalf("padme(%d) = %d", n, p)
		}
	}
	x, err := Seal([]File{{Name: "a.jpg", Size: 1_000_000}}, readers(pattern(1_000_000)))
	if err != nil {
		t.Fatal(err)
	}
	y, err := Seal([]File{{Name: "a longer name.jpg", Size: 1_010_000}, {Name: "b", Size: 9}}, readers(pattern(1_010_000), pattern(9)))
	if err != nil || x.Size != y.Size {
		t.Errorf("%d and %d bytes, %v: want one size", x.Size, y.Size, err)
	}
}

// The bytes that must never change: a small item whole, the sample by its hash.
func TestContentsVectors(t *testing.T) {
	t.Parallel()
	const file = "testdata/contents.json"
	small, err := seal(itemKey, itemNonce, []File{
		{Name: "d", Dir: true}, {Name: "d/a.txt", Size: 5, Time: 1_700_000_000}, {Name: "b & c"}, {Name: "d/none", Dir: true},
	}, append([]io.ReaderAt{nil}, readers([]byte("hello"), nil, nil)...))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := sample(t)
	b, err := json.MarshalIndent(struct{ Key, Nonce, Small, SampleHash []byte }{itemKey[:], itemNonce[:], bytesOf(t, small), s.Hash[:]}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if want, err := os.ReadFile(file); err != nil || !bytes.Equal(b, want) {
		t.Errorf("the bytes changed: they are frozen; a change is version 2 (%v)\n%s", err, b)
	}
}

// FuzzContents: any contents that a sender with the key can seal.
func FuzzContents(f *testing.F) {
	const text = `{"v":1,"files":[{"name":"a","size":3},{"name":"b","size":0}]}`
	f.Add(contents(text, 3, int(padme(int64(4+len(text)+3)))))
	const tree = `{"v":1,"files":[{"name":"d","size":0,"dir":true},{"name":"d/a","size":3,"mtime":-1}]}`
	f.Add(contents(tree, 3, int(padme(int64(4+len(tree)+3)))))
	f.Add([]byte{0, 0, 0, 1, '{'})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 {
			return
		}
		sealed := raw(t, itemKey[:], itemNonce, b)
		c, err := OpenContents(itemKey, bytes.NewReader(sealed), int64(len(sealed)))
		if err != nil {
			return
		}
		h, err := c.Check()
		if err != nil {
			return
		}
		var from []io.ReaderAt
		for i := range c.Files {
			from = append(from, c.File(i))
		}
		if s, err := seal(itemKey, itemNonce, c.Files, from); err != nil || s.Hash != h || !bytes.Equal(bytesOf(t, s), sealed) {
			t.Errorf("took %q, which is not its one form (%v)", b, err)
		}
	})
}

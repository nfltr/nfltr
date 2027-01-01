// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/gtank/ristretto255"
)

// unhex reads a vector as printed in the draft (spaces and newlines allowed).
func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func scalar(t *testing.T, s string) *ristretto255.Scalar {
	t.Helper()
	x, err := ristretto255.NewScalar().SetCanonicalBytes(unhex(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// The inputs and outputs of draft-irtf-cfrg-cpace-21 Appendix B.3 (CPace,
// ristretto255, SHA-512), copied from
// https://www.ietf.org/archive/id/draft-irtf-cfrg-cpace-21.txt.
const (
	vCI  = "0b415f696e69746961746f720b425f726573706f6e646572"
	vSID = "7e4b4791d6a8ef019b936c79fb7f2c57"
	vGen = `11435061636552697374726574746f3235350850617373776f726464
		00000000000000000000000000000000000000000000000000000000
		00000000000000000000000000000000000000000000000000000000
		00000000000000000000000000000000000000000000000000000000
		00000000000000000000000000000000180b415f696e69746961746f
		720b425f726573706f6e646572107e4b4791d6a8ef019b936c79fb7f
		2c57`
	vG  = "222b6b195fe84b1652badb6f6a3ae3d24341e7306967f0b8115b40d5698c7e56"
	vya = "da3d23700a9e5699258aef94dc060dfda5ebb61f02a5ea77fad53f4ff0976d08"
	vYa = "d6bac480f2c386c394efc7c47adb9925dcd2630b64f240c50f8d0eec482b9157"
	vyb = "d2316b454718c35362d83d69df6320f38578ed5984651435e2949762d900b80d"
	vYb = "3ea7e0b19560d7c0b0f5734f63b955286dfa8232b5ebe63324e2d9e7433f7258"
	vK  = "80b69a8a76457ab6a4d7f887a4bf6b55a2f80ac19c333f917a05fc9887c8b40f"
	vTr = `20d6bac480f2c386c394efc7c47adb9925dcd2630b64f240c50f8d0e
		ec482b915703414461203ea7e0b19560d7c0b0f5734f63b955286dfa
		8232b5ebe63324e2d9e7433f725803414462`
	vISK = `b69effbf61b51d56401c0f65601abe428de8206feaaf0e32198896dc
		ae7b35cd2b38950a39dfd5d4a79164614c2984f7daa460b588c1e80c
		3fa2068af7900447`
)

// TestCPaceCFRGVectors checks the CPace this package runs against every
// ristretto255 vector of draft-irtf-cfrg-cpace-21 Appendix B.3 (B.3.1
// generator, B.3.2/B.3.3 messages, B.3.4 K, B.3.5 transcript_ir and ISK). The wire format follows only from a pass.
func TestCPaceCFRGVectors(t *testing.T) {
	t.Parallel()
	ci, sid := unhex(t, vCI), unhex(t, vSID)
	if got := generatorString([]byte("Password"), ci, sid); !bytes.Equal(got, unhex(t, vGen)) {
		t.Fatalf("B.3.1 generator_string:\n got %x", got)
	}
	g := generator([]byte("Password"), ci, sid)
	if got := g.Bytes(); !bytes.Equal(got, unhex(t, vG)) {
		t.Fatalf("B.3.1 generator g: got %x", got)
	}
	a := newCPace(scalar(t, vya), g)
	b := newCPace(scalar(t, vyb), g)
	if !bytes.Equal(a.Y, unhex(t, vYa)) {
		t.Fatalf("B.3.2 Ya: got %x", a.Y)
	}
	if !bytes.Equal(b.Y, unhex(t, vYb)) {
		t.Fatalf("B.3.3 Yb: got %x", b.Y)
	}
	for name, k := range map[string][]byte{"ya,Yb": mustK(t, a, b.Y), "yb,Ya": mustK(t, b, a.Y)} {
		if !bytes.Equal(k, unhex(t, vK)) {
			t.Fatalf("B.3.4 scalar_mult_vfy(%s): got %x", name, k)
		}
	}
	tr := transcriptIR(a.Y, []byte("ADa"), b.Y, []byte("ADb"))
	if !bytes.Equal(tr, unhex(t, vTr)) {
		t.Fatalf("B.3.5 transcript_ir: got %x", tr)
	}
	iskA, err := a.isk(sid, b.Y, tr)
	if err != nil {
		t.Fatal(err)
	}
	iskB, err := b.isk(sid, a.Y, tr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(iskA, unhex(t, vISK)) || !bytes.Equal(iskB, iskA) {
		t.Fatalf("B.3.5 ISK: got %x / %x", iskA, iskB)
	}
}

// TestCPaceStringVectors checks prepend_len, lv_cat and transcript_ir
// against draft-irtf-cfrg-cpace-21 Appendix A.1.2, A.1.4 and A.3.5
// (copied from the draft text), including the two-byte length of 128
// bytes, which the B.3 vectors never reach.
func TestCPaceStringVectors(t *testing.T) {
	t.Parallel()
	rng := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i)
		}
		return b
	}
	for _, v := range []struct {
		name      string
		got, want []byte
	}{
		{"A.1.2 prepend_len(b\"\")", prependLen(nil), unhex(t, "00")},
		{"A.1.2 prepend_len(b\"1234\")", prependLen([]byte("1234")), unhex(t, "0431323334")},
		{"A.1.2 prepend_len(bytes(range(127)))", prependLen(rng(127)), unhex(t, `
			7f000102030405060708090a0b0c0d0e0f101112131415161718191a1b
			1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738
			393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455
			565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172
			737475767778797a7b7c7d7e`)},
		{"A.1.2 prepend_len(bytes(range(128)))", prependLen(rng(128)), unhex(t, `
			8001000102030405060708090a0b0c0d0e0f101112131415161718191a
			1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637
			38393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f5051525354
			55565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f7071
			72737475767778797a7b7c7d7e7f`)},
		{"A.1.4 lv_cat", lvCat([]byte("1234"), []byte("5"), nil, []byte("678")), unhex(t, "043132333401350003363738")},
		{"A.3.5 transcript_ir 1", transcriptIR([]byte("123"), []byte("PartyA"), []byte("234"), []byte("PartyB")), unhex(t, "03313233065061727479410332333406506172747942")},
		{"A.3.5 transcript_ir 2", transcriptIR([]byte("3456"), []byte("PartyA"), []byte("2345"), []byte("PartyB")), unhex(t, "043334353606506172747941043233343506506172747942")},
	} {
		if !bytes.Equal(v.got, v.want) {
			t.Errorf("%s: got %x, want %x", v.name, v.got, v.want)
		}
	}
}

// TestCPaceReflectionRefused: a peer message equal to our own Y (the
// relay or an attacker sending it back) is refused as a bad message,
// before the scalar touches it.
func TestCPaceReflectionRefused(t *testing.T) {
	t.Parallel()
	sid := unhex(t, vSID)
	a := newCPace(nil, generator([]byte("orbit-velvet-canyon"), []byte("s"), sid))
	if _, err := a.isk(sid, a.Y, transcriptIR(a.Y, nil, a.Y, nil)); !errors.Is(err, errBadPoint) {
		t.Fatalf("our own Y as the peer's: %v, want %v", err, errBadPoint)
	}
}

// TestCPaceSingleUse: a CPace state derives one ISK; its scalar is
// cleared then, and a second derivation errors (draft section 10.9:
// scalars MUST NOT be reused).
func TestCPaceSingleUse(t *testing.T) {
	t.Parallel()
	sid := unhex(t, vSID)
	g := generator([]byte("orbit-velvet-canyon"), []byte("s"), sid)
	a, b := newCPace(nil, g), newCPace(nil, g)
	tr := transcriptIR(a.Y, nil, b.Y, nil)
	if _, err := a.isk(sid, b.Y, tr); err != nil {
		t.Fatal(err)
	}
	if a.y != nil {
		t.Fatal("the scalar is kept after the ISK")
	}
	if _, err := a.isk(sid, b.Y, tr); !errors.Is(err, errCPaceUsed) {
		t.Fatalf("a second ISK: %v, want %v", err, errCPaceUsed)
	}
	if _, err := a.k(b.Y); !errors.Is(err, errCPaceUsed) {
		t.Fatalf("scalar_mult_vfy after the ISK: %v, want %v", err, errCPaceUsed)
	}
}

func mustK(t *testing.T, c *cpace, peer []byte) []byte {
	t.Helper()
	k, err := c.k(peer)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestCPaceCFRGScalarMultVfy is B.3.10 and B.3.11: a valid point gives the
// draft's product; a non-canonical encoding and the identity abort.
func TestCPaceCFRGScalarMultVfy(t *testing.T) {
	t.Parallel()
	c := &cpace{y: scalar(t, "7cd0e075fa7955ba52c02759a6c90dbbfc10e6d40aea8d283e407d88cf538a05")}
	got, err := c.k(unhex(t, "2c3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c"))
	if err != nil || !bytes.Equal(got, unhex(t, "7c13645fe790a468f62c39beb7388e541d8405d1ade69d1778c5fe3e7f6b600e")) {
		t.Fatalf("B.3.10: got %x, %v", got, err)
	}
	for name, y := range map[string]string{
		"Y_i1": "2b3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c",
		"Y_i2": "0000000000000000000000000000000000000000000000000000000000000000",
	} {
		if _, err := c.k(unhex(t, y)); err == nil {
			t.Errorf("B.3.11 %s: accepted, want abort", name)
		}
	}
	if _, err := c.k(make([]byte, 31)); err == nil {
		t.Error("a short point: accepted, want abort")
	}
}

// TestCPaceWrongPasswordDiffers: the two sides agree on ISK only when the
// password and the channel identifier (which binds the kind) agree.
func TestCPaceWrongPasswordDiffers(t *testing.T) {
	t.Parallel()
	sid := unhex(t, vSID)
	run := func(pa, pb, cia, cib string) bool {
		a := newCPace(nil, generator([]byte(pa), []byte(cia), sid))
		b := newCPace(nil, generator([]byte(pb), []byte(cib), sid))
		tr := transcriptIR(a.Y, nil, b.Y, nil)
		ka, err1 := a.isk(sid, b.Y, tr)
		kb, err2 := b.isk(sid, a.Y, tr)
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		return bytes.Equal(ka, kb)
	}
	if !run("orbit-velvet-canyon", "orbit-velvet-canyon", "s", "s") {
		t.Fatal("same password: different ISK")
	}
	if run("orbit-velvet-canyon", "orbit-velvet-canyoz", "s", "s") {
		t.Fatal("different password: same ISK")
	}
	if run("x", "x", "s", "p") {
		t.Fatal("different channel identifier: same ISK")
	}
}

// TestCPaceDifferential replays testdata/cpace_diff.json: random runs
// (password, CI, sid, ADa and ADb of random lengths, random scalars, every
// eighth peer message invalid) computed by the CFRG reference code of
// draft-irtf-cfrg-cpace-21 (scripts/cpace-diff.sh regenerates it; the
// reference is never linked). Every intermediate must match.
func TestCPaceDifferential(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/cpace_diff.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Source string
		Cases  []map[string]any
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 100 || !strings.Contains(f.Source, "cfrg/draft-irtf-cfrg-cpace@") {
		t.Fatalf("testdata/cpace_diff.json: %d cases from %q; run scripts/cpace-diff.sh", len(f.Cases), f.Source)
	}
	bad := 0
	for i, c := range f.Cases {
		h := func(k string) []byte { s, _ := c[k].(string); return unhex(t, s) }
		g := generator(h("PRS"), h("CI"), h("sid"))
		if !bytes.Equal(g.Bytes(), h("g")) {
			t.Fatalf("case %d: generator %x, reference %x", i, g.Bytes(), h("g"))
		}
		a := newCPace(scalar(t, c["ya"].(string)), g)
		b := newCPace(scalar(t, c["yb"].(string)), g)
		if !bytes.Equal(a.Y, h("Ya")) || !bytes.Equal(b.Y, h("Yb")) {
			t.Fatalf("case %d: Ya/Yb differ from the reference", i)
		}
		if !bytes.Equal(mustK(t, a, b.Y), h("K")) || !bytes.Equal(mustK(t, b, a.Y), h("K")) {
			t.Fatalf("case %d: K differs from the reference", i)
		}
		if _, ok := c["badYb"]; ok {
			bad++
			_, err := a.k(h("badYb"))
			if aborts := err != nil; aborts != c["badAborts"].(bool) {
				t.Fatalf("case %d: invalid Yb %x: abort %v, reference %v", i, h("badYb"), aborts, c["badAborts"])
			}
		}
		isk, err := a.isk(h("sid"), b.Y, transcriptIR(a.Y, h("ADa"), b.Y, h("ADb")))
		if err != nil || !bytes.Equal(isk, h("ISK")) {
			t.Fatalf("case %d: ISK %x, %v; reference %x", i, isk, err, h("ISK"))
		}
	}
	if bad == 0 {
		t.Fatal("no invalid-message case in testdata/cpace_diff.json")
	}
}

// FuzzPAKEMessage fuzzes the PAKE frame decoder: it never panics, refuses
// another version with ErrVersion, and accepts only this version, a range,
// then a canonical non-identity point, returned as sent, then at most
// maxAD bytes of associated data.
func FuzzPAKEMessage(f *testing.F) {
	f.Add(pakeMsg(make([]byte, 32), nil))
	f.Add(append([]byte{3, 4, 4}, make([]byte, 32)...))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		y, _, err := parsePAKE(b)
		if len(b) > 0 && b[0] != wireVersion {
			if !errors.Is(err, ErrVersion) {
				t.Fatalf("version %d: %v", b[0], err)
			}
			return
		}
		if err != nil {
			return
		}
		p, perr := ristretto255.NewElement().SetCanonicalBytes(y)
		if len(b) < pakeLen || len(b) > pakeLen+maxAD || !bytes.Equal(y, b[3:pakeLen]) || perr != nil || !bytes.Equal(p.Bytes(), y) || p.Equal(ristretto255.NewIdentityElement()) == 1 {
			t.Fatalf("accepted %x", b)
		}
	})
}

// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/proto/wire/carriage"
	"github.com/nfltr/nfltr/relaycore/core/pluspass"
)

// TestPlusPassTypeDocumented: the carriage type list states a Plus pass's
// size as pluspass has it.
func TestPlusPassTypeDocumented(t *testing.T) {
	t.Parallel()
	if want := fmt.Sprintf("%d bytes", pluspass.TokenLen); !strings.Contains(carriage.Types[0].Doc, want) || carriage.Types[0].Type != carriage.PlusPass {
		t.Fatalf("carriage.Types[0] = %+v; want PlusPass saying %q", carriage.Types[0], want)
	}
}

// postOpen is one POST open of body at rv, answered by ServeOpen: its
// status and its refusal's notice and text.
func postOpen(t *testing.T, rv *Rendezvous, body []byte) (int, Notice, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	ServeOpen(rec, httptest.NewRequest(http.MethodPost, "/open", bytes.NewReader(body)), rv, KindShare, ipA)
	var out struct {
		Notice Notice `json:"notice"`
		Error  string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out.Notice, out.Error
}

func openBody(t *testing.T, extra map[string]any) []byte {
	t.Helper()
	in := map[string]any{"v": RecordVersion, "w": ThisWire}
	for k, v := range extra {
		in[k] = v
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func set(t *testing.T, ts ...carriage.Token) []byte {
	t.Helper()
	b, err := carriage.Encode(ts)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestOpenRefusesUnknownCriticalToken: an open whose token set holds a
// critical type the relay does not know is refused before anything opens
// (notice update, the type named, the client's ErrUpdate carrying the
// text); an unknown optional type is skipped and the share opens.
func TestOpenRefusesUnknownCriticalToken(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv := NewRendezvous(DefaultLimits, newClock().now)
		code, n, text := postOpen(t, rv, openBody(t, map[string]any{"tokens": set(t, carriage.Token{Type: carriage.Critical | 2, Bytes: []byte{1}})}))
		if code != http.StatusBadRequest || n != NoticeUpdate || !strings.Contains(text, "does not know a critical token") || !strings.Contains(text, "0x8002") {
			t.Fatalf("open with an unknown critical token = %d, notice %d, %q", code, n, text)
		}
		if err := errOf(n, text); !errors.Is(err, ErrUpdate) || err.Error() != text {
			t.Fatalf("the client reads %v; want ErrUpdate with the relay's text", err)
		}
		if code, n, text := postOpen(t, rv, openBody(t, map[string]any{"tokens": set(t, carriage.Token{Type: 2, Bytes: []byte{1}})})); code != http.StatusOK {
			t.Fatalf("open with an unknown optional token = %d, notice %d, %q", code, n, text)
		}
	})
}

// TestOpenRefusesMalformedTokens: a set that does not follow the frame is
// refused (notice update, the reason), nothing opened.
func TestOpenRefusesMalformedTokens(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv := NewRendezvous(DefaultLimits, newClock().now)
		code, n, text := postOpen(t, rv, openBody(t, map[string]any{"tokens": []byte{0x80, 0x01, 0, 9, 1}}))
		if code != http.StatusBadRequest || n != NoticeUpdate || !strings.Contains(text, "could not read the open's tokens") {
			t.Fatalf("open with a cut token = %d, notice %d, %q", code, n, text)
		}
	})
}

// TestOpenBodyCap: an open carrying the largest token set (MaxSet) opens;
// a body over MaxOpenBody is refused with the limit named (413, notice
// update) before it is read further, nothing opened.
func TestOpenBodyCap(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv := NewRendezvous(DefaultLimits, newClock().now)
		full := set(t, carriage.Token{Type: 7, Bytes: make([]byte, carriage.MaxSet-4)})
		body := openBody(t, map[string]any{"tokens": full, "bytes": 4 << 30, "relay": 99999, "digits": 5})
		if len(body) > MaxOpenBody {
			t.Fatalf("an open with a full set is %d bytes, over MaxOpenBody %d", len(body), MaxOpenBody)
		}
		if code, n, text := postOpen(t, rv, body); code != http.StatusOK {
			t.Fatalf("open with a full token set = %d, notice %d, %q", code, n, text)
		}
		over := openBody(t, map[string]any{"pad": strings.Repeat("x", MaxOpenBody)})
		code, n, text := postOpen(t, rv, over)
		if code != http.StatusRequestEntityTooLarge || n != NoticeUpdate || !strings.Contains(text, "32768-byte limit") || !strings.Contains(text, "nothing was opened") {
			t.Fatalf("open over the cap = %d, notice %d, %q", code, n, text)
		}
		if got := len(rv.bySID); got != 1 {
			t.Fatalf("%d sessions open; want only the full set's", got)
		}
	})
}

// TestOpenCarriesTokenBytesOpaquely: the open hands a PlusPass token's
// bytes to the pass verifier as they came, whatever they hold: a token
// that is no pass at all is the verifier's refusal (ErrPass), not the
// carrier's.
func TestOpenCarriesTokenBytesOpaquely(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		rv, _, _, _ := passRelay(t, DefaultLimits, clk, 10*MaxFrame, 1)
		body := openBody(t, map[string]any{"tokens": set(t, carriage.Token{Type: carriage.PlusPass, Bytes: []byte("not a pass")}), "share": sh1[:]})
		if code, n, text := postOpen(t, rv, body); n != NoticePass {
			t.Fatalf("open with a token that is no pass = %d, notice %d, %q; want the verifier's refusal", code, n, text)
		}
	})
}

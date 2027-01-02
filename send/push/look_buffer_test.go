// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/phonebuffer"
)

// TestALookReadsANotice: the answer to a look with the notice of a phone's own
// computer in it, as long as that ever is.
func TestALookReadsANotice(t *testing.T) {
	t.Parallel()
	want := About{From: "Anna's phone", Transfer: 5 << 30, Expires: 1829536000, Buffer: bytes.Repeat([]byte{1}, phonebuffer.MaxRecord)}
	b, err := json.Marshal(want)
	if err != nil || !strings.Contains(string(b), `"buffer":"`) || len(b) > maxAbout {
		t.Fatalf("an answer of %d bytes, %v", len(b), err)
	}
	got, err := lookAt(t, func(c net.Conn) {
		_, _ = c.Write(append(binary.BigEndian.AppendUint32([]byte(LookHello), uint32(len(b))), b...))
	})
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, %v", got, err)
	}
}

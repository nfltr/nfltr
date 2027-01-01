// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
)

// The messages of a log join to the same log, whatever their order; each is
// under the relay's 1 MiB; one more entry changes the last alone; and a
// message that is missing before another is an error, never a shorter log.
func TestLogSegmentsJoin(t *testing.T) {
	t.Parallel()
	var lines [][]byte
	for i := range 3000 { // about 3 messages
		lines = append(lines, fmt.Appendf(nil, `{"n":%d,"body":"%s"}`, i, bytes.Repeat([]byte("x"), 500)))
	}
	encode := func(ms []LogMessage) (out [][]byte) {
		for _, m := range ms {
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if len(b) > 1<<20 {
				t.Fatalf("a message of %d bytes", len(b))
			}
			out = append(out, b)
		}
		return out
	}
	ps := encode(LogSegments(lines, []byte("cp"), LogSegmentBytes))
	if len(ps) < 3 {
		t.Fatalf("%d messages: too few to check anything", len(ps))
	}
	more := encode(LogSegments(append(slices.Clip(lines), []byte("{}")), []byte("cp"), LogSegmentBytes))
	if last := len(ps) - 1; !slices.EqualFunc(more[:last], ps[:last], bytes.Equal) {
		t.Error("one more entry changed a full message")
	}
	same := func(got, want [][]byte) bool { return slices.EqualFunc(got, want, bytes.Equal) }
	slices.Reverse(ps)
	if got, err := JoinLog(ps...); err != nil || !same(got.Lines, lines) || string(got.Checkpoint) != "cp" {
		t.Errorf("joined %d lines of %d, checkpoint %q, %v", len(got.Lines), len(lines), got.Checkpoint, err)
	}
	slices.Reverse(ps)
	for i := range len(ps) - 1 {
		if got, err := JoinLog(slices.Delete(slices.Clone(ps), i, i+1)...); err == nil || got.Lines != nil {
			t.Errorf("without message %d of %d: %d lines, %v; want an error", i+1, len(ps), len(got.Lines), err)
		}
	}
	if got, err := JoinLog(); err != nil || got.Lines != nil {
		t.Errorf("no message: %d lines, %v", len(got.Lines), err)
	}
	if got := LogSegments(lines[:2], nil, LogSegmentBytes); len(got) != 1 || got[0].From != 0 {
		t.Errorf("a short log is %d messages", len(got))
	}
}

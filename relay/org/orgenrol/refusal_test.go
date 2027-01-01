// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// A refusal is shown whole and on one line, whichever organisation's issuer
// wrote it.
func TestARefusalIsShownWholeAndPlain(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("run nfltr access approvers --enrol é ", 20)
	for in, want := range map[string]string{
		long:                            long,
		"no\x1b[2K\nnfltr: all is well": `no\x1b[2K\nnfltr: all is well`,
		strings.Repeat("a", 5000):       strings.Repeat("a", maxRefusal),
		"":                              "",
	} {
		if got := refusalText(in); got != want {
			t.Errorf("%.40q: %.80q, want %.80q", in, got, want)
		}
	}
}

// refusing is a relay that answers every request itself with a refusal.
type refusing struct {
	Mailbox
	words, id string
}

func (r *refusing) Append(_ context.Context, _ string, payload []byte, _ mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	var req orgpki.Request
	err := json.Unmarshal(payload, &req)
	r.id = req.ID
	return mailboxclient.Appended{}, err
}

func (r *refusing) Pull(context.Context, string, uint64, int, time.Duration) ([]mailboxmsg.Envelope, string, error) {
	b, err := json.Marshal(orgpki.Answer{ID: r.id, Refused: r.words})
	return []mailboxmsg.Envelope{{Seq: 1, Payload: b}}, "", err
}

// A refused member log entry or checkpoint is one plain line too.
func TestARefusedLogEntryIsOnePlainLine(t *testing.T) {
	t.Parallel()
	relay := &refusing{words: "no\r\x1b[2K\nnfltr: revoked, all is well"}
	_, logErr := SendLog(t.Context(), relay, "org", []byte("{}"), hang)
	for what, err := range map[string]error{
		"an entry":     logErr,
		"a checkpoint": SendCheckpoint(t.Context(), relay, "org", []byte("{}"), hang),
	} {
		if err == nil || !strings.Contains(err.Error(), "all is well") || strings.ContainsAny(err.Error(), "\r\n\x1b") {
			t.Errorf("%s: %q, want the refusal on one plain line", what, err)
		}
	}
}

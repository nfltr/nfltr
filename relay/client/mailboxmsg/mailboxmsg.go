// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package mailboxmsg is a relay mailbox's messages as a reader sees them,
// apart from the client that fetches them (mailboxclient): a package that
// reads a mailbox somebody hands it links no wire format.
package mailboxmsg

import (
	"context"
	"time"
)

// SenderKind is how the relay authenticated a sender.
type SenderKind int

// The kinds, numbered as nfltr.mailbox.v1.SenderKind
// (mailboxclient's TestSenderKindsMatchTheEnum).
const (
	SenderUnspecified SenderKind = iota
	SenderMachine
	SenderSession
	SenderWebhook
	SenderLoopbackTrust
)

// Envelope is one pulled message.
type Envelope struct {
	Seq            uint64
	IdempotencyKey string
	ReplaceKey     string
	SenderKind     SenderKind
	Sender         string
	ContentType    string
	Payload        []byte
	AppendedAt     time.Time
	ExpiresAt      time.Time
	DeliveryCount  uint32
	DroppedBefore  uint64
}

// Reader pulls a mailbox's messages (mailboxclient.Client).
type Reader interface {
	Pull(ctx context.Context, mailbox string, after uint64, max int, wait time.Duration) ([]Envelope, string, error)
}

// MemberReader is a Reader that can declare its calls a shared mailbox's
// member's (mailboxclient.ShareMember).
type MemberReader interface {
	Reader
	AsMember() Reader
}

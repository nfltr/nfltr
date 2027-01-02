// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"crypto/ed25519"
	"io"
	"net"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/send/push"
)

// forged answers the inbox's question with the paired device's public key and
// a signature that is not its own.
type forged struct {
	net.Conn
	proved bool
}

func (c *forged) Write(p []byte) (int, error) {
	if !c.proved && len(p) == ed25519.PublicKeySize+ed25519.SignatureSize {
		c.proved = true
		p = append([]byte{}, p...)
		p[len(p)-1] ^= 1
	}
	return c.Conn.Write(p)
}

// The inbox takes nothing of a sender that knows the paired device's public
// key and cannot sign with it, though it sends its transfer right behind the
// proof and waits for no word: no file, no line of the list, no answer
// (mutants inbox-proof-unchecked, inbox-proof-ignored).
func TestNothingBehindAForgedProof(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		pub, key, _ := ed25519.GenerateKey(nil)
		_, to := b.device(pub, nil)
		b.up()
		src := fileOf(t, "a.jpg", 1000)
		c, err := b.relay.dial(to.Address.String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close() //nolint:errcheck
		if err := inboxgrant.Prove(&forged{Conn: c}, to.Address, key); err != nil {
			t.Fatal(err)
		}
		tr, err := to.Transfer(src.Manifest, [8]byte{1}, 1)
		if err != nil {
			t.Fatal(err)
		}
		pr, pw := net.Pipe() // the engine's frames, behind the first words
		go func() { _, _, _ = src.Serve(pr) }()
		go func() {
			_ = push.WriteTransfer(c, tr)
			_, _ = io.Copy(c, pw)
			_ = pw.Close()
		}()
		_ = c.SetReadDeadline(time.Now().Add(time.Minute))
		got := make([]byte, 1)
		if n, err := io.ReadFull(c, got); err == nil || n != 0 {
			t.Errorf("the inbox answers a forged proof: %q", got[:n])
		}
		_ = c.Close()
		time.Sleep(time.Minute) //realclock: the bubble's clock
		_ = pw.Close()
		_ = pr.Close()
		if in := b.inInbox(); len(in) != 0 {
			t.Errorf("the inbox has %q", in)
		}
		if es, _ := readInboxLog(b.log); len(es) != 0 {
			t.Errorf("the list has %+v", es)
		}
		to.Device = key
		b.sent(outsider{to: to}, src)
	})
}

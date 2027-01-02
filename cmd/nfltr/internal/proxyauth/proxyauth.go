// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package proxyauth provides HTTP Basic Auth checking, 401 response
// construction, and cookie-based session tracking for the local tunnel
// HTTP proxy.
package proxyauth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

// CheckBasicAuth returns true if the incoming request carries a valid Basic
// Auth header matching the supplied "username:password" credentials.
// Comparison is constant-time to prevent timing-based credential guessing.
func CheckBasicAuth(headers http.Header, creds string) bool {
	val := headers.Get("Authorization")
	const prefix = "Basic "
	if !strings.HasPrefix(val, prefix) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(val, prefix))
	if err != nil {
		return false
	}
	return hmac.Equal(decoded, []byte(creds))
}

// ---------------------------------------------------------------------------
// Session store — issue a cookie on first successful Basic Auth so the
// browser/client does not re-prompt on every request.
// ---------------------------------------------------------------------------

const (
	AuthCookieName = agentwire.BasicAuthCookie
	SessionTTL     = 24 * time.Hour
)

// SessionStore is a thread-safe in-memory map of issued Basic Auth session
// tokens.  Once a client authenticates with valid Basic Auth credentials, a
// random token is issued and stored here; subsequent requests carrying the
// cookie bypass the per-request credential check.
type SessionStore struct {
	mu     sync.RWMutex
	tokens map[string]time.Time // token → expiry
}

func NewSessionStore() *SessionStore {
	return &SessionStore{tokens: make(map[string]time.Time)}
}

// Issue generates a new random 32-byte session token, records its expiry, and
// returns the Set-Cookie header value to inject into the response.
func (s *SessionStore) Issue() (token, setCookieHeader string) {
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	token = hex.EncodeToString(raw[:])
	s.mu.Lock()
	s.tokens[token] = time.Now().Add(SessionTTL)
	s.mu.Unlock()
	setCookieHeader = fmt.Sprintf(
		"%s=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400",
		AuthCookieName, token,
	)
	return token, setCookieHeader
}

// StartEviction runs a background goroutine that periodically sweeps expired
// tokens from the store, preventing unbounded memory growth for long-running
// agents. The goroutine stops when the provided context is cancelled.
func (s *SessionStore) StartEviction(ctx context.Context, interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := time.Now()
				s.mu.Lock()
				for k, exp := range s.tokens {
					if now.After(exp) {
						delete(s.tokens, k)
					}
				}
				s.mu.Unlock()
			}
		}
	}()
}

// Valid returns true when the request headers contain a non-expired session
// cookie previously issued by Issue().  Expired tokens are pruned on access.
func (s *SessionStore) Valid(headers http.Header) bool {
	cookies := headers.Values("Cookie")
	if len(cookies) == 0 {
		return false
	}
	now := time.Now()
	// Each Cookie header value may contain multiple key=value pairs separated
	// by "; " as per RFC 6265 §5.4.
	for _, cookieLine := range cookies {
		for pair := range strings.SplitSeq(cookieLine, ";") {
			name, val, found := strings.Cut(strings.TrimSpace(pair), "=")
			if !found || strings.TrimSpace(name) != AuthCookieName {
				continue
			}
			token := strings.TrimSpace(val)

			// Fast path: read lock — no write needed for a valid, non-expired token.
			s.mu.RLock()
			exp, exists := s.tokens[token]
			s.mu.RUnlock()

			if !exists {
				continue
			}
			if now.Before(exp) {
				return true // valid token, fast path
			}

			// Expired: acquire write lock to prune. Re-check expiry under
			// the write lock to avoid a race between a concurrent eviction
			// and this access.
			s.mu.Lock()
			if e, still := s.tokens[token]; still && !now.Before(e) {
				delete(s.tokens, token)
			}
			s.mu.Unlock()
		}
	}
	return false
}

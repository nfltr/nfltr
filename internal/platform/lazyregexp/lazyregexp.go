// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package lazyregexp is a regexp.Regexp compiled on first use, for
// package-level patterns. Every package linked into nfltr runs its
// package-level initialisers in every nfltr process, so a pattern compiled
// there costs each `nfltr version` and each agent start, whether or not the
// command uses it. The Go
// toolchain uses the same technique (cmd/internal/lazyregexp).
package lazyregexp

import (
	"os"
	"regexp"
	"strings"
	"sync"
)

// Regexp is a regexp.Regexp compiled on first use. Its methods are those of
// regexp.Regexp.
type Regexp struct {
	re func() *regexp.Regexp
}

// New returns a Regexp for pattern, compiled with regexp.MustCompile on first
// use. Inside a test binary it compiles at once, so an invalid pattern fails
// the package's tests rather than the first call that reaches it.
func New(pattern string) *Regexp {
	r := &Regexp{re: sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(pattern) })}
	if inTest {
		r.re()
	}
	return r
}

var inTest = strings.HasSuffix(strings.TrimSuffix(os.Args[0], ".exe"), ".test")

// FindStringSubmatch is regexp.Regexp.FindStringSubmatch. allow:wrapper (compiles on first use)
func (r *Regexp) FindStringSubmatch(s string) []string { return r.re().FindStringSubmatch(s) }

// MatchString is regexp.Regexp.MatchString. allow:wrapper (compiles on first use)
func (r *Regexp) MatchString(s string) bool { return r.re().MatchString(s) }

// ReplaceAllString is regexp.Regexp.ReplaceAllString. allow:wrapper (compiles on first use)
func (r *Regexp) ReplaceAllString(src, repl string) string {
	return r.re().ReplaceAllString(src, repl)
}

// ReplaceAllStringFunc is regexp.Regexp.ReplaceAllStringFunc. allow:wrapper (compiles on first use)
func (r *Regexp) ReplaceAllStringFunc(src string, repl func(string) string) string {
	return r.re().ReplaceAllStringFunc(src, repl)
}

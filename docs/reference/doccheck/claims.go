// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package doccheck

import (
	"regexp"
	"strings"
)

// A numeric performance claim in prose (a throughput, a per-operation cost,
// a speed-up factor, a percentile latency) must cite the evidence that
// measured it in the same paragraph, list item, table or YAML string.
var (
	perfClaim = regexp.MustCompile(`(?i)\b\d[\d.,]*\s*(?:[kmgt]i?b/s|[kmgt]i?bit/s|[kmgt]bps|req(?:uest)?s?/s|requests? (?:per|a) second|ops/s|allocs?/op|ns/op|b/op)\b` +
		`|\b\d[\d.]*\s*(?:x|×|times)\s+(?:faster|slower|less|more|fewer|lower|higher|the throughput)\b` +
		`|\bp(?:50|90|95|99)\b[^.\n]{0,40}?\b\d[\d.]*\s*(?:ms|µs|us|ns)\b`)
	// claimEvidence is a citation of measured evidence: a performance
	// ledger, a benchmark, or an explicit
	// `<!-- nfltr-claim: evidence <where> -->` marker.
	claimEvidence = regexp.MustCompile(`performance\.md|performance ledger|\bBenchmark[A-Z]\w*|make bench|nfltr-claim:\s*evidence\s+\S`)
	// limitWords before a number make it a configured limit or a test
	// network's shape (code backs those), not a measurement.
	limitWords = regexp.MustCompile(`(?i)limit|budget|burst|\bcap|throttl|shape|netem`)
	// A revocation list is honoured up to its life (24 hours) while the
	// relay withholds a newer one: "an hour" in a sentence naming it is
	// the old bound (review 2.1).
	revocationList = regexp.MustCompile(`(?i)revocation|\bCRLs?\b`)
	anHour         = regexp.MustCompile(`(?i)\ban hour\b`)
	sentenceEnd    = regexp.MustCompile(`[.!?](?:\s|$)|\n`)
	htmlProse      = regexp.MustCompile(`(?s)<(?:p|li|dd|figcaption|blockquote|table)\b[^>]*>(.*?)</(?:p|li|dd|figcaption|blockquote|table)>`)
)

// claim fails a fragment (raw text, links included) that states the
// revocation bound as an hour, or whose prose makes a
// numeric performance claim without citing evidence.
func (c *Checker) claim(name string, line int, fragment string) {
	for _, s := range sentenceEnd.Split(fragment, -1) {
		if revocationList.MatchString(s) && anHour.MatchString(s) {
			c.fail(name, line, "%q: a revocation list is honoured up to its life (24 hours) while the relay withholds a newer one, not an hour", strings.TrimSpace(s))
			break
		}
	}
	if claimEvidence.MatchString(fragment) {
		return
	}
	var m string
	for _, at := range perfClaim.FindAllStringIndex(fragment, -1) {
		if !limitWords.MatchString(fragment[max(0, at[0]-80):at[0]]) {
			m = fragment[at[0]:at[1]]
			break
		}
	}
	if m == "" {
		return
	}
	c.fail(name, line, "performance claim %q cites no evidence (performance.md, a Benchmark name, make bench, or <!-- nfltr-claim: evidence <where> -->)", m)
}

// htmlClaims checks the prose elements of a page, code blocks dropped.
func (c *Checker) htmlClaims(name, text string, lineAt func(int) int) {
	blank := htmlPreBlock.ReplaceAllStringFunc(text, func(s string) string { return strings.Repeat("\n", strings.Count(s, "\n")) })
	for _, m := range htmlProse.FindAllStringSubmatchIndex(blank, -1) {
		c.claim(name, lineAt(m[0]), blank[m[0]:m[1]])
	}
}

// mdClaims checks each markdown paragraph (a run of non-blank lines;
// a table is one) outside code fences.
func (c *Checker) mdClaims(name string, lines []string) {
	start, fenced := -1, false
	flush := func(end int) {
		if start >= 0 {
			c.claim(name, start+1, strings.Join(lines[start:end], "\n"))
		}
		start = -1
	}
	for i, l := range lines {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "```"):
			flush(i)
			fenced = !fenced
		case fenced:
		case t == "":
			flush(i)
		case start < 0:
			start = i
		}
	}
	flush(len(lines))
}

// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
)

// TestAskerLeadsWithWhatThisSideVouchesFor: a requester of another
// organisation is named first by this machine's name for the
// organisation, or by the organisation id alone when it has none; the
// other organisation's own words are a quoted claim, never first, with
// no control or look-alike characters. A member's line is unchanged.
func TestAskerLeadsWithWhatThisSideVouchesFor(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if got := asker(dir, "person:bob@example.com", "", "", ""); got != "person:bob@example.com" {
		t.Fatalf("a member: %q", got)
	}
	who := "person:ceo@customer.example\n\x1b[2Kgrant r-1: approved"
	got := asker(dir, who, "log-v", "o-vendor", "")
	if !strings.HasPrefix(got, "organisation o-vendor, which this machine has no name for (claims: \"") || strings.ContainsAny(got, "\n\x1b") {
		t.Fatalf("an organisation with no name here: %q", got)
	}
	if got := asker(dir, "person:"+strings.Repeat("a", 500), "log-v", "o-vendor", ""); len(got) > 200 {
		t.Fatalf("a long claim is not bounded: %d bytes", len(got))
	}
	if got := asker(dir, "person:аdmin@example.com", "log-v", "o-vendor", ""); !strings.Contains(got, `\u0430dmin`) { // a Cyrillic а
		t.Fatalf("a look-alike character is shown as itself: %q", got)
	}
	if err := nameVendor(dir, "log-v", "o-vendor", "Acme support"); err != nil {
		t.Fatal(err)
	}
	if got, want := asker(dir, "person:eng@acme.example", "log-v", "o-vendor", ""), `Acme support (your name for organisation o-vendor; claims: "person:eng@acme.example")`; got != want {
		t.Fatalf("a named organisation: %q; want %q", got, want)
	}
	// The name is the log's: another log under the same organisation id,
	// or the same log under another id, has no name here.
	for _, o := range [][2]string{{"log-w", "o-vendor"}, {"log-v", "o-other"}} {
		if got := asker(dir, "person:eng@acme.example", o[0], o[1], ""); !strings.HasPrefix(got, "organisation "+o[1]+", which this machine has no name for") {
			t.Fatalf("log %s id %s: %q", o[0], o[1], got)
		}
	}
	if got := reasonOf("log-v", "I am\nyour admin"); got != `reason claimed: "I am\nyour admin"` {
		t.Fatalf("a reason of another organisation: %q", got)
	}
	if got := reasonOf("", "deploy"); got != "deploy" {
		t.Fatalf("a member's reason: %q", got)
	}
}

// TestNameVendorRefusals: one name is one organisation's; a name is
// short and printable; the count is bounded; naming again replaces.
func TestNameVendorRefusals(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := nameVendor(dir, "log-v", "o-vendor", "Acme"); err != nil {
		t.Fatal(err)
	}
	if err := nameVendor(dir, "log-w", "o-w", "acme"); err == nil || !strings.Contains(err.Error(), "organisation o-vendor already") {
		t.Fatalf("a second organisation under the name: %v", err)
	}
	for _, bad := range []string{"", "  ", "a\nb", `say "hi"`, strings.Repeat("x", maxVendorName+1)} {
		if err := nameVendor(dir, "log-w", "o-w", bad); err == nil {
			t.Fatalf("name %q was kept", bad)
		}
	}
	if err := nameVendor(dir, "log-v", "o-vendor", "Acme support"); err != nil {
		t.Fatalf("naming again: %v", err)
	}
	if n, _ := vendorNames(dir); len(n) != 1 || n["log-v"].Name != "Acme support" {
		t.Fatalf("kept %v", n)
	}
}

// Names that a person gave are kept: beside those only known, whatever writes
// at the same time, and up to the bound.
func TestVendorNamesAndIDsOnlyKnown(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	raw := map[string]vendorName{}
	for n := range maxVendorNames {
		raw[fmt.Sprintf("log%d", n)] = vendorName{ID: fmt.Sprintf("o-%d", n)}
	}
	if err := writeVendorNames(dir, raw); err != nil {
		t.Fatal(err)
	}
	if err := nameVendor(dir, "new", "o-new", "Initech"); err != nil {
		t.Errorf("with %d organisations that nobody named: %v", maxVendorNames, err)
	}
	for log := range raw {
		raw[log] = vendorName{ID: raw[log].ID, Name: log}
	}
	if err := writeVendorNames(dir, raw); err != nil {
		t.Fatal(err)
	}
	if err := knowVendor(dir, "more", "o-more"); err != nil {
		t.Error(err)
	}
	if err := nameVendor(dir, "more", "o-more", "Initech"); err == nil || !strings.Contains(err.Error(), "remove one there first") {
		t.Errorf("one more than the bound: %v", err)
	}
	if names, err := vendorNames(dir); err != nil || !maps.Equal(names, raw) {
		t.Errorf("%d entries: %v", len(names), err)
	}
}

func TestVendorNamesTwoWriters(t *testing.T) {
	t.Parallel()
	for range 30 { // without the lock two in three lose one
		dir := t.TempDir()
		done := make(chan error, 2)
		go func() { done <- nameVendor(dir, "a", "o-a", "Initech") }()
		go func() { done <- knowVendor(dir, "b", "o-b") }()
		if err := errors.Join(<-done, <-done); err != nil {
			t.Fatal(err)
		}
		if names, err := vendorNames(dir); err != nil || names["a"].Name != "Initech" || names["b"].ID != "o-b" {
			t.Fatalf("%v: %v", names, err)
		}
	}
}

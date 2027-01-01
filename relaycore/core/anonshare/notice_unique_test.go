// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// notices is every Notice constant by name, as compiled (a planted
// duplicate shows here, not in the source a mutant overlays).
var notices = map[string]Notice{
	"NoticePing": NoticePing, "NoticeClosed": NoticeClosed, "NoticeExpired": NoticeExpired,
	"NoticeCap": NoticeCap, "NoticePeerGone": NoticePeerGone, "NoticeNoProgress": NoticeNoProgress,
	"NoticeStalled": NoticeStalled, "NoticeFrame": NoticeFrame, "NoticeUpdate": NoticeUpdate,
	"NoticeUsed": NoticeUsed, "NoticeBusy": NoticeBusy, "NoticeBroke": NoticeBroke,
	"NoticeStripped": NoticeStripped, "NoticePass": NoticePass, "NoticeDrain": NoticeDrain,
	"NoticeAck": NoticeAck, "NoticeFrom": NoticeFrom, "NoticeLost": NoticeLost,
	"NoticePeerUpdate": NoticePeerUpdate, "NoticeNotHere": NoticeNotHere, "NoticeIssuerDown": NoticeIssuerDown,
	"NoticePaused":       NoticePaused,
	"NoticeMigrate":      NoticeMigrate,
	"NoticePeerDetached": NoticePeerDetached, "NoticePeerAttached": NoticePeerAttached,
	"NoticeBound": NoticeBound, "NoticeParked": NoticeParked, "NoticeParkFull": NoticeParkFull,
	"NoticeWords": NoticeWords, "NoticePauseOver": NoticePauseOver, "NoticePeerPaused": NoticePeerPaused,
}

// TestNoticeValuesUnique: every Notice constant has its own byte. A
// duplicate would make one notice read as the other on the wire. wire.go
// is parsed only to keep notices complete.
func TestNoticeValuesUnique(t *testing.T) {
	t.Parallel()
	f, err := parser.ParseFile(token.NewFileSet(), "wire.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	declared := 0
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, sp := range g.Specs {
			vs := sp.(*ast.ValueSpec)
			if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "Notice" {
				continue
			}
			for _, n := range vs.Names {
				declared++
				if _, ok := notices[n.Name]; !ok {
					t.Errorf("Notice %s is not in this test's notices: add it", n.Name)
				}
			}
		}
	}
	if declared != len(notices) {
		t.Errorf("wire.go declares %d Notices, notices lists %d", declared, len(notices))
	}
	for name, n := range notices {
		if n > lastNotice {
			t.Errorf("%s (%d) is above lastNotice (%d): move lastNotice, or a client reads it as ErrUpdate", name, n, lastNotice)
		}
	}
	seen := map[Notice]string{}
	for name, v := range notices {
		if prev, dup := seen[v]; dup {
			t.Errorf("Notice %s and %s share the byte %d", prev, name, v)
		}
		seen[v] = name
	}
	if NoticeStripped != 12 || NoticePass != 13 || NoticeDrain != 14 {
		t.Errorf("NoticeStripped %d, NoticePass %d, NoticeDrain %d; want 12, 13, 14", NoticeStripped, NoticePass, NoticeDrain)
	}
}

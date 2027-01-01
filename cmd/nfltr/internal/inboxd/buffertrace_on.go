// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build buffertrace

package inboxd

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/nfltr/nfltr/relay/client/phonebuffer"
)

var (
	bufferTraceMu sync.Mutex
	bufferTraceAt = map[phonebuffer.ID][]string{} // the computers that had an item, in that order
)

// traceBuffer writes a step of send/spec/PhoneBuffer.tla that the computer or
// the phone took on item id to $BUFFERTRACE/<id>-phonebuffer.ndjson; computer
// tells computers apart ("": the phone's step). All run in
// one process: a step is written once it was taken and before anybody is told,
// so a file's order is one that the steps may have had
// (send/spec/TracePhoneBuffer.tla checks it).
func traceBuffer(ev string, id phonebuffer.ID, computer string) {
	dir := os.Getenv("BUFFERTRACE")
	if dir == "" {
		return
	}
	bufferTraceMu.Lock()
	defer bufferTraceMu.Unlock()
	f, err := os.OpenFile(filepath.Join(dir, hex.EncodeToString(id[:])+"-phonebuffer.ndjson"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	defer f.Close() //nolint:errcheck // a lost line is a rejected trace
	if fi, err := f.Stat(); err == nil && fi.Size() == 0 {
		_, _ = fmt.Fprintln(f, `{"ev":"Init"}`)
	}
	if computer == "" {
		_, _ = fmt.Fprintf(f, "{\"ev\":%q}\n", ev)
		return
	}
	at := slices.Index(bufferTraceAt[id], computer)
	if at < 0 {
		at = len(bufferTraceAt[id])
		bufferTraceAt[id] = append(bufferTraceAt[id], computer)
	}
	_, _ = fmt.Fprintf(f, "{\"ev\":%q,\"at\":%d}\n", ev, at+1)
}

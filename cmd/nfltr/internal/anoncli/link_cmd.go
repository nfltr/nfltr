// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anoncli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
)

// linkCmd is receive of a pass link: the passes go to the CLI's pass
// file, nothing to --to.
func linkCmd(ctx context.Context, io stdio, in *Incoming, yes bool) int {
	fmt.Fprintln(io.out, "This code links Plus passes from a phone to this computer (no files).")
	if !yes {
		y, answered := askWhile(io, "Link? [y/N] ", in.Gone())
		if !answered {
			in.Close()
			return fail(io.err, recvErr(ctx, in.Err(), true))
		}
		if !y {
			in.Decline(ctx)
			return fail(io.err, errors.New("declined; the phone keeps its passes"))
		}
	}
	file := envOf(ctx).passes()
	if err := UpdatePasses(file, func(ps []HeldPass) []HeldPass { return ps }); err != nil { // it takes passes before the phone lets go
		in.Decline(ctx)
		return fail(io.err, err)
	}
	got, err := in.AcceptPasses(ctx, filepath.Dir(file))
	if err != nil {
		return fail(io.err, recvErr(ctx, err, true))
	}
	held := 0
	if err := UpdatePasses(file, func(ps []HeldPass) []HeldPass {
		for _, p := range got {
			ps = AddPass(ps, p)
		}
		held = len(ps)
		return ps
	}); err != nil {
		return fail(io.err, fmt.Errorf("the %d passes arrived but could not be kept (%v); fix %s, then link again", len(got), err, file))
	}
	fmt.Fprintf(io.out, "Linked %d Plus passes; this computer holds %d. Each nfltr send past the free cap spends one, at any listed relay.\n", len(got), held)
	return 0
}

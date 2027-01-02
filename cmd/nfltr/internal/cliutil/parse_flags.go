// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"os"
)

// ParseFlags parses args into fs. --help prints fs.Usage; an unknown or
// malformed flag prints the error and where the help is, not the whole
// help, so the error stays on screen. A duration flag takes days and weeks
// too (Length). Every nfltr command parses its flags through it
// (TestBadFlagSaysWhereHelpIs in cmd/nfltr), so here is where --tls=false to
// a relay that is not this machine's is refused (RefusePlaintext).
func ParseFlags(fs *flag.FlagSet, args []string) error {
	usage := fs.Usage
	fs.Usage = func() {}
	restore := takeLengths(fs)
	err := fs.Parse(args)
	restore()
	fs.Usage = usage
	switch {
	case errors.Is(err, flag.ErrHelp):
		if usage != nil {
			usage()
		} else {
			_, _ = fmt.Fprintf(fs.Output(), "Usage of %s:\n", fs.Name())
			fs.PrintDefaults()
		}
	case err != nil:
		_, _ = fmt.Fprintf(fs.Output(), "Run '%s --help' for usage.\n", fs.Name())
	default:
		server, useTLS := fs.Lookup("server"), fs.Lookup("tls")
		if server == nil || useTLS == nil {
			return nil
		}
		if err = cmp.Or(RefusePlaintext(server.Value.String(), useTLS.Value.String() == "true"), RefusePlaintext(os.Getenv("NFLTR_PROXY_URL"), true)); err != nil {
			_, _ = fmt.Fprintf(fs.Output(), "Error: %v\n", err)
		}
	}
	return err
}

// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"flag"
	"os"
)

// SecretEnvStringVar registers a string flag that defaults to the value of
// environment variable env (a password or private key). Help
// output and generated CLI docs show "$ENV" as the default, never the secret.
func SecretEnvStringVar(fs *flag.FlagSet, p *string, name, env, usage string) {
	fs.StringVar(p, name, os.Getenv(env), usage)
	fs.Lookup(name).DefValue = "$" + env
}

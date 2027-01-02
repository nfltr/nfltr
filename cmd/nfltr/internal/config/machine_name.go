// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// hostName is this machine's host name (os.Hostname); tests replace it.
var hostName = os.Hostname

// machineNameStdin is where the name prompt reads (the terminal); tests
// replace it.
var machineNameStdin io.Reader = os.Stdin

// relayMachineName is the name this machine asks relay for when it
// enrols with a relay's code (one with no organisation part, whose
// organisation would bind the code's name): machine (--machine), else at
// a terminal the person's answer (Enter: the host name, cleaned), else ""
// (the code's name: codeNameNote once enrolled). An answer that is no
// machine name is refused before the code is spent. A code that says the
// name it was made for (named: nfltr-relay machines code --name) asks
// nothing: the machine takes that name, and a line says so.
func relayMachineName(machine, named, relay, cmd string, stdin io.Reader, stderr io.Writer) (string, error) {
	if machine != "" {
		return machine, nil
	}
	if identity.ValidMachineName(named) {
		fmt.Fprintf(stderr, "This machine's name at relay %s is %s, as its code says (its services are %s/SERVICE); a machine chooses its own with nfltr %s --machine NAME.\n", relay, named, named, cmd)
		return "", nil
	}
	if !loginInteractive() {
		return "", nil
	}
	host := cleanHostName()
	if host != "" {
		fmt.Fprintf(stderr, "Name of this machine at relay %s (its services are NAME/SERVICE) [%s]: ", relay, host)
	} else {
		fmt.Fprintf(stderr, "Name of this machine at relay %s (its services are NAME/SERVICE; Enter: the code's name): ", relay)
	}
	answer, err := readLine(stdin)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if answer = strings.TrimSpace(answer); answer == "" {
		return host, nil
	}
	if !identity.ValidMachineName(answer) {
		return "", fmt.Errorf("%q is no machine name (1-63 lower-case letters, digits and '-', not starting or ending with '-'): run nfltr %s again and type another, or give --machine NAME; nothing was changed", answer, cmd)
	}
	return answer, nil
}

// codeNameNote says, once a relay's code enrolled this machine asking no
// name, that the name is the code's and how a machine chooses its own;
// nothing when the code said the name (relayMachineName did).
func codeNameNote(name, named, cmd string, stderr io.Writer) {
	if name == "" && !identity.ValidMachineName(named) {
		fmt.Fprintf(stderr, "The relay gave this machine its code's name (above); a machine chooses its own with nfltr %s --machine NAME.\n", cmd)
	}
}

// readLine reads up to a newline a byte at a time: what follows (a
// passphrase typed ahead) stays for the next prompt.
func readLine(r io.Reader) (string, error) {
	var b strings.Builder
	one := make([]byte, 1)
	for b.Len() < 256 {
		n, err := r.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				return b.String(), nil
			}
			b.WriteByte(one[0])
		}
		if err != nil {
			return b.String(), err
		}
	}
	return b.String(), nil
}

// cleanHostName is the host name as a machine name: its first label,
// lower case, any other character '-' ("": none such).
func cleanHostName() string {
	h, err := hostName()
	if err != nil {
		return ""
	}
	h, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(h)), ".")
	var b strings.Builder
	for _, c := range h {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
		} else if s := b.String(); s != "" && !strings.HasSuffix(s, "-") {
			b.WriteByte('-')
		}
	}
	name := b.String()
	if len(name) > 63 {
		name = name[:63]
	}
	name = strings.Trim(name, "-")
	if !identity.ValidMachineName(name) {
		return ""
	}
	return name
}

// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import "github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"

// referenceExamples is the example the generated CLI reference shows for a
// command path (space separated, without "nfltr"). A path not listed shows
// the first runnable line of its --help Examples section. TestDocsReference
// requires one for every public command without subcommands, and the static
// doc check validates each against the real flag sets.
var referenceExamples = map[string]string{ // #nosec G101 -- command examples (a token flag), no credential
	"pipe":     "nfltr pipe home/db < query.bin > answer.bin",
	"forward":  "nfltr forward home/db --listen 127.0.0.1:5432",
	"ssh":      "nfltr ssh admin@home/ssh",
	"perf":     "nfltr perf web-1/perf",
	"serve":    "nfltr serve db --forward localhost:5432 --e2ee",
	"services": "nfltr services db/pg",
	"send":     "nfltr send report.pdf",
	"receive":  "nfltr receive " + anoncli.ExampleCode + " --to ~/Downloads",

	"daemon install":   "nfltr daemon install",
	"daemon uninstall": "nfltr daemon uninstall",
	"daemon status":    "nfltr daemon status",

	"login":         "nfltr login --no-browser",
	"login --relay": "nfltr login --relay relay.lan:8444 --proxy-url https://relay.lan:8444 --cert-sha256 <fingerprint> --code-file - < admin-enrol-code",
	"logout":        "nfltr logout",

	"status":           "nfltr status",
	"machines list":    "nfltr machines list",
	"machines move":    "nfltr machines move build-01 --group ci",
	"machines rename":  "nfltr machines rename box1 build-01",
	"machines revoke":  "nfltr machines revoke build-01",
	"machines add":     "nfltr machines add work-laptop",
	"machines codes":   "nfltr machines codes",
	"machines cancel":  "nfltr machines cancel 0123abcd4567",
	"machines joined":  "nfltr machines joined work-laptop",
	"access list":      "nfltr access list",
	"access allow":     "nfltr access allow ops db/pg",
	"access key":       "nfltr access key",
	"access remove":    "nfltr access remove ops db/pg",
	"access approvers": "nfltr access approvers web-1/pg alice@example.com",
	"access invite":    "nfltr access invite web-1/pg --for 48h",
	"access pass":      "nfltr access pass db-1/pg ben-laptop --until fri",
	"access take":      "nfltr access take nfltr-pass1.eyJ...",
	"access request":   "nfltr access request web-1/pg --for 4h --reason INC-1234",
	"access grants":    "nfltr access grants",
	"access approve":   "nfltr access approve <request id>",
	"access deny":      "nfltr access deny <request id>",
	"access revoke":    "nfltr access revoke <grant serial>",
	"access log":       "nfltr access log --service pg --since 24h",
	"org init":         "nfltr org init",
	"org issuer":       "nfltr org issuer renew",
	"org token":        "nfltr org token --name web-1 --group web --ttl 1h",
	"org rotate":       "nfltr org rotate --recovery-key-file recovery.key --recovery-key-file recovery.key.2",
	"org recovery-key": "nfltr org recovery-key --keep /Volumes/USB/recovery.key",
	"org partner":      "nfltr org partner rotation.json",
	"org audit-sink":   "nfltr org audit-sink set /var/log/nfltr-sessions.ndjson",
	"org status":       "nfltr org status",
	"org export":       "nfltr org export > organisation.yaml",
	"org diff":         "nfltr org diff organisation.yaml",
	"org apply":        "nfltr org apply organisation.yaml",
	"org move":         "nfltr org move receive --root sha256:...",
	"org join":         "nfltr org join --root sha256:... --recovery sha256:... --token-file -",
	"org sso":          "nfltr org sso add --id google --issuer https://accounts.google.com --client-id 1234.apps.googleusercontent.com --groups staff",
	"people invite":    "nfltr people invite ana@example.com",
	"people list":      "nfltr people list",
	"people set":       "nfltr people set ana@example.com admin",
	"people limit":     "nfltr people limit 3",
	"people leave":     "nfltr people leave",
	"people remove":    "nfltr people remove ana@example.com",
	"join":             "nfltr join",
	"completion bash":  `eval "$(nfltr completion bash)"`,
	"completion zsh":   `eval "$(nfltr completion zsh)"`,
	"version":          "nfltr version",
	"help":             "nfltr help",
	"exec-guard":       "nfltr exec-guard /usr/local/bin/claude",
}

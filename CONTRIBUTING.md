# Contributing

Questions, bugs and ideas are welcome as issues.

This tree is made from a private repository at each release, as one commit
named `release-2.1.154` and so on. There are no version tags of
the form Go uses: a Go program takes the module by a commit or by that name
(`go get github.com/nfltr/nfltr@release-2.1.154`), and its Go API may change at
any release. The commands themselves are built from a clone, or taken signed
from [nfltr.xyz](https://nfltr.xyz). A
change you propose here is applied there with you as its author and your
`Signed-off-by` line, and comes back with the next release, which is one commit
for all its changes. So a pull request is
closed, not merged, when it is accepted.

## Sign your commits

Every commit carries a `Signed-off-by` line (`git commit -s`). It certifies the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): you
wrote the change, or may submit it under the project's licence, Apache-2.0.
There is no contributor licence agreement.

## Build and test

```sh
make build test vet
go test ./relay/client/...   # one part
make spec spec-org           # the TLA+ models
make spec-proverif           # the ProVerif models
make docs-generate           # after a change to a command, a flag or a metric
```

CI runs all but the last on every change. Two models take hours on a small
machine (`make spec-long`): we run them before each release. A comment, a
test's skip message or a model's README may name another target, such as
`make ci` or `make smoke-test-...`: that one belongs to our private build,
which also runs the relay server.

Our build also runs gosec and semgrep. What they report and we accept is in
`gosec-baseline.txt` and `semgrep-baseline.txt` in `scripts`, `relay/scripts`,
`relaycore/scripts` and `send/scripts`, each group with its reason, or beside
the line (`#nosec`, `nosemgrep`).

Tests that need a relay server run the released `nfltr-relay` binary.
`scripts/fetch-relay.sh` downloads the version that `scripts/relay-release.pin`
names, once, and checks it against the SHA-256 there every time.
There is one for Linux and one for macOS on Apple silicon.

A change comes with a test that fails without it, and with the documentation it
makes wrong. `go test ./cmd/nfltr` fails when the generated command reference is
stale.

Security reports go to oss@nfltr.xyz, not into an issue: see
[SECURITY.md](SECURITY.md).

## Tests that are not here

These need parts that are not public:

- The whole-system labs: NAT, network faults, hostile relays, speed. They need
  the relay server's source, containers or test machines.
- Tests that drive the dashboard: `browser_test.go` in
  `cmd/nfltr/internal/anoncli` and `approvals_browser_test.go` in
  `cmd/nfltr/internal/orgcli`.
- Tests that drive the Ferryit apps' engine: `appinbox_test.go`,
  `forphones_test.go`, `linksend_test.go`, `machinename_test.go`,
  `own_test.go`, `ownpass_test.go`, `paircode_test.go`, `phone_test.go` and `todevice_test.go` in
  `cmd/nfltr/internal/catcli`, `browserbuild_test.go` in
  `cmd/nfltr/internal/anoncli` and `apps_test.go` in `cmd/nfltr`.
- Tests that read closed files: `cli_retired_scripts_test.go` and
  `smoke_fixture_private_ports_test.go` in `cmd/nfltr`,
  `model_bindings_guard_test.go` in `relay/client` (it checks that every
  binding a model names has a test), and `docs_generate_test.go`,
  `layer_tests_test.go` and `orgissuer_test.go` in `cmd/tools/docs-ref`.
- `examples_test.go` in `cmd/nfltr/internal/connectcli/conformance`: it runs
  Python and .NET clients that are not here.

`TestJoinGuideOnCleanMachines` is here and always skips: the services it puts
beside its containers are not.

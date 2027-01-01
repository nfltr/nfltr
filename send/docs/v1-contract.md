# nfltr-send v1 contract

What every 1.x release keeps. A change to anything below is a 2.0;
adding a command, a flag, a variable, an exit code or a `--json` key is
a 1.x minor release, and a 1.x end never gives an existing one another
meaning. `TestContractDoc` (`cmd/nfltr-send/contract_test.go`, in `make
check`) fails when the flags, the environment variables, the exit codes,
the `--json` keys or the transfer protocol's version differ from the
code's.

## Commands

| command | what |
|---|---|
| `nfltr-send send [flags] <file\|dir>...` | serves the files and directories under a fresh address, printed on stdout (a line of its own), until it is stopped, or with `--once` until the first complete transfer |
| `nfltr-send send <link> <file\|dir>...`, `nfltr-send send --to <inbox> <file\|dir>...` | puts the files into an inbox (`nfltr inbox link` or `pair`, on its machine), with no account, and prints one line on stdout once they are there: the receipt's id, a space, and the BLAKE3 of what the inbox has (of the one file, or, for more, of the list `<hash>  <path>` in path order); the same files again within 7 days: the same line. A link is `https://ferry.nfltr.xyz/i#p1.nf1...` or its bare `nf1...` address |
| `nfltr-send pair [flags] [<text>]` | (with no `<text>`, its first line on stdin is it: a command line is visible to every user of the machine) makes this device's key known to the inbox whose pairing QR says `<text>` (`nfltr inbox pair`), once its person pressed Enter there |
| `nfltr-send receive [flags]` | reads the address from `--address-file` (default stdin; never the command line) and writes the offer into `--to`; resumes a cut transfer, by itself and at the next `receive` of the same address |
| `nfltr-send revoke --keep <file> --yes` | stops a kept address (`send --keep`) for good: its relay forgets the share and its knocks, then the file with its key is deleted; without `--yes` it refuses and changes nothing |
| `nfltr-send help`, `-h`, `--help` | the usage text on stdout, exit 0 |
| `nfltr-send send -h`, `nfltr-send receive -h`, `nfltr-send pair -h` | the usage text and the command's flags on stderr, exit 0 |
| `nfltr-send version`, `--version` | one line on stdout, exit 0: `nfltr-send <version> <commit> <go>`, the module version the go command stamped from the release's tag (a pseudo-version for a build from a checkout), the commit (`unknown` when built from the module proxy) and the Go version that built it |

A receive commits only once every file on its disk is the offer's BLAKE3
root; a name that already exists in `--to` refuses the transfer. Of two
sent names that the disk of `--to` takes for one, the second lands as
`name (1).ext`.

## Flags

| flag | commands | default | meaning |
|---|---|---|---|
| `--relay <address>` | send | `$NFLTR_SEND_RELAY`, else the relay `nfltr login --relay` saved, else `nfltr.xyz:443` | the relay's address (agent link and HTTP) the sender registers at |
| `--cert-sha256 <sha256>` | send, receive, revoke, pair | `$NFLTR_RELAY_CERT_SHA256`, else the saved relay's pin | accept the relay's certificate by its SHA-256 fingerprint (a private relay's); on receive, and on send with a link or `--to`, it verifies the address's relay; on pair the QR's, unless that is a share relay `nfltr-send` knows by its key |
| `--direct on\|off` | send, receive | `on` | `on`: a direct path (QUIC) when the networks allow one, LAN first; `off`: relayed only (refused on send with no machine certificate); any other value is a usage error |
| `--machine-credential <file>` | send | `machine.json` beside the nfltr config file | this machine's certificate (`machine.key` beside it, readable by its owner only), renewed in place while serving; with none at the default the address is served with no account: direct paths only |
| `--once` | send | off | exit after the first complete transfer |
| `--keep <file>` | send, revoke | none (a fresh address each run) | send: serve the address kept in the file (made on first use, mode 0600, never over an existing file) and park it on its relay, so a receive that finds this sender stopped knocks and resumes when it serves again; revoke: the kept share to stop |
| `--yes` | revoke | off | confirm revoke (the address stops for good and the file is deleted) |
| `--address-file <file>` | receive | `-` (stdin) | where the address is read from (a file others may read is refused, except on Windows) |
| `--to <dir>` | send, receive | receive: `.`; send: none | receive: the receiving directory; send: the paired inbox, by the name `pair` said, to put the files into |
| `--name <name>` | pair | the host name | this device's name, as the inbox lists it |
| `--tries <n>` | receive | 10 | sessions to try before giving up, each resuming the last |
| `--connections <n>` | receive | 4 | sessions of the transfer at once (1 to 16), each on a connection of its own; a transfer of fewer 64 MiB runs takes fewer |
| `--wait <duration>` | receive | `1h` | when nothing serves a kept address, knock and wait this long for its sender to serve again (the relay keeps the knock, no file bytes or names, 15 minutes at a time); `0`: exit 3 as without a kept address |
| `--json` | receive | off | end with one JSON line on stderr (below) |

Flags are Go `flag` syntax: `-flag value`, `--flag value`, `--flag=value`,
before, between or after the arguments (as nfltr's commands take them);
every word after the first `--` is an argument (a file named `-x`).
`--relay`, `--machine-credential`, `--once` and `--keep` are for serving files:
with a link or `--to` each is a usage error (exit 1).
receive takes no relay flag: `--relay` is a usage error
(exit 1), since the address names its relay. It ignores
`$NFLTR_SEND_RELAY`: the address names its relay; the variable applies to
send only.

## Environment

| variable | read by | meaning |
|---|---|---|
| `$NFLTR_SEND_RELAY` | send | `--relay`'s default; receive ignores it (the address names its relay; the variable applies to send only) |
| `$NFLTR_RELAY_CERT_SHA256` | send, receive, pair | `--cert-sha256`'s default (the relay SDK's name, shared with nfltr) |
| `$NFLTR_CONFIG` | send, receive, pair | the nfltr config file (default `~/.config/nfltr/nfltr.json`): its saved relay (`server`, `proxy_url`, `relay_cert_sha256`; nothing of an account), and the directory of `machine.json` and of what sending into an inbox keeps: `send.key` (made on first use, mode 0600: this device's own secret) and `inboxes.json` (mode 0600: the paired inboxes) |

## Exit codes

One table for nfltr-send and nfltr-pipe: the relay SDK's (`nfnet.Code`),
named as the SDK names them, so a number means the same in both and in
`nfltr cat pipe`.

| exit | code | meaning |
|---|---|---|
| 0 | | done |
| 1 | `usage` | bad flags, address or configuration, before any connection |
| 2 | `auth` | the relay refused this machine's certificate, or serves no address without an account (a relay account state) |
| 3 | `not_found` | nothing serves at the address |
| 4 | `refused` | the other end or the relay refused |
| 5 | `unreachable` | the relay or the other end was not reached in time |
| 6 | `reset` | the session was cut |
| 7 | `e2ee_pin_mismatch` | the other end is not the one the address names |
| 9 | `balance_exhausted` | the serving account's balance is exhausted (a relay account state) |
| 10 | `e2ee_client_refused` | the other end refused this end's proof: the address's secret is not its |
| 12 | `direct_required` | no direct path to an end serving with no account, or that path was lost |

8 and 11 are not used (the relay SDK leaves them to other programs).
nfltr-send's sender adds the shell's exits for a stop:

| exit | code | meaning |
|---|---|---|
| 129 | | send stopped by SIGHUP (its terminal closed, ssh ended its session) |
| 130 | | send stopped by SIGINT |
| 143 | | send stopped by SIGTERM |

When nfltr-send exits with each:

- 0: receive: every file committed; send: `--once` after its transfer, or the
  inbox has the files; pair: paired.
- 1: a flag (receive given a relay, `--direct` neither on nor off), the
  address, the address file, the machine certificate, send's `--direct
  off` with no certificate.
- 2: send: the relay refused the machine certificate at registration, or
  serves no address without an account.
- 3: receive: the sender stopped, never ran, or its `--once` transfer
  ended; send into an inbox: its machine is off, or the link was removed.
- 4: receive: a name exists in `--to`, the sender is busy (16 sessions)
  or refused the commit, a file changed or was deleted at the sender
  after it was offered, the sender speaks no protocol version from 5 to
  the receiver's own; the relay's limits; send into an inbox: it refused
  (ended, expired, too large, full, busy, today's relayed bytes used up),
  it is no inbox, or it gave no receipt of these files; pair: not paired.
- 5: the relay or the sender not reached within the open bound; the
  relay's certificate refused (`--cert-sha256`).
- 6: receive: the last of `--tries` sessions cut, a protocol error, the
  receive stopped (SIGINT, SIGTERM, SIGHUP; receive the address again
  to resume); send: the relay ended the address, or a file it offers
  changed or was deleted (send it again: a new address); send into an
  inbox: the connection was lost, or it was stopped (run it again: it sends
  only what is missing).
- 7, 10: receive: the sender's key is not the address's; the sender
  refused this receive's proof.
- 9: either, on a relay that bills.
- 12: receive: no direct path formed (a session that opened and lost it
  resumes first).
- 129, 130, 143: send stopped by a signal, before or during a transfer.

receive tries another session after 3, 5 and 6 (up to `--tries`); 1, 2,
4, 7, 9, 10, a protocol error and a refused relay certificate end it at
once. `code` is the name receive `--json` gives the exit.

## receive --json

One JSON object on its own line, last on stderr.

| key | line | meaning |
|---|---|---|
| `files` | success | files received |
| `bytes` | success | bytes of the offer |
| `written` | success | file bytes this receive wrote, resumes included |
| `seconds` | success | from the receive's start to the commit |
| `first_byte_seconds` | success | from the start to the first file byte |
| `sessions` | success | sessions used |
| `paths` | success | each path the transfer used, in order (`direct`, `relayed`, the relayed one's reason after a `/`) |
| `stages` | success | where the receive's time went, seconds per stage, its sessions summed (with several at once the sum passes `seconds`): `read` (waiting for the path and reading it), `stalled` (the path not read while the receive wrote), `hash` (verifying chunks), `write`, `sync` (each file and the commit), `finish` (the verify from disk and the renames) |
| `exit` | failure | the exit status |
| `code` | failure | its name (the table above) |
| `message` | failure | why (the key nfltr's `cat` events name it by) |

The values' types are covered; the reason after `relayed/` is not.

## Address

`nf1` followed by base32 (RFC 4648 alphabet, lowercase, no padding) of:
version (1) | length of R | R | rid (16 bytes) | pin (32) | secret (32) |
CRC-32C of the bytes before it. R is the relay's HTTP host (no port when
443); rid the rendezvous id bound to the sender's key; pin the sender's
TLS key keyed by the secret; the secret 32 random bytes
(`github.com/nfltr/nfltr/relay/client/capaddr`). It contains no `/` or `@`.
send prints it on stdout, alone on its line; the address is a secret:
whoever holds it can receive. A 1.x receive reads every address a 1.x
sender prints. It also reads an address in the https form that nfltr prints for
a machine's inbox (`https://ferry.nfltr.xyz/i#g1.nf1...`), from the same places.
An offer for one device is claimed with a secret of this device, kept in
`link-device` beside the nfltr config file (made on first use, mode 0600).

## Compatibility

A 1.x end works with any 1.x end, both ways: a sender of one 1.x release
and a receiver of another complete a transfer of a file and of many
small files, resume a transfer cut at either end, and end with the exit
codes above, relayed and direct, and with a sender with no account.
Every 1.x end speaks version 8 (`xfer.Version`) of the transfer
protocol, and only that (version 8 is a hard cut from 7: the receiver
tells the sender what it holds while it receives, `spec/Delivered.tla`): a receive striped over up to `--connections`
sessions at once (`spec/Stripe.tla`); a manifest or a want larger than
one 16 MiB frame goes in as many frames as it takes, so an offer has no
limit on its files (`docs/manifest.md`); each file's tree goes with its
data, a chunk after the part of the tree that verifies it, the rest of
the tree after the file's last chunk, so a session's first chunk does
not wait for the whole tree (a receiver refuses a chunk sent before its
tree: `TestTreeGoesWithTheData`, `TestTreeOrderAtTheReceiver`). A
receiver refuses a manifest of another version with an answer naming
both versions (exit 4, refused), and a sender answers a want of another
version the same way, so an end of any other version ends at once,
never retrying (`TestVersionNegotiation`). A want may carry `held`,
the file bytes the receiver's stage held at the receive's start, read by
the sender for its progress line only. v0.1.12 also took quiclink v0.8.0, which refuses a QUIC peer
without ACK Frequency, so between v0.1.12 and an earlier end no direct
path forms: with a sender with no account the receiver exits 12
(`direct_required`). The release after v0.1.12 is a hard cut of the
direct path too (its relay client seals each byte once there, sender
hint `d2`): against
v0.1.12 or earlier, with a sender with no account, a newer receiver exits
12 at once and an older one 6 (its reset, naming the sender's reason).
v0.2.0 is a hard cut at the relay (relay client generation 4: the agent
wire under `nfltr.relay.v1`, which nfltr-relay v2.1.90 and later serve
alone): those relays refuse a sender of an earlier release at once (exit
6, "this nfltr is too old for this relay"); its receive still completes.
Between v0.2.0 and later ends a sender with no account completes direct.
Both ends need a relay that serves nf1 addresses (nfltr-relay
`NF1_ENABLED`; `NF1_ANON_ENABLED` for senders with no account).

Release files: `nfltr-send_<os>_<arch>` (`.exe` on Windows) for linux,
darwin and windows on amd64 and arm64, `SHA256SUMS`, and
`SHA256SUMS.sshsig` (namespace `nfltr-release`, keys in
`release/allowed_signers`).

## Not covered

- Text on stderr other than the `--json` line: messages, progress,
  their wording and order, and the usage text's layout.
- Timings: the open bounds, the pause between sessions, liveness bounds,
  the 7-day bound on an abandoned stage.
- The stage directory (`.nfltr-send-*` in `--to`): its layout, and a
  receive of one release resuming a stage another release left (each
  release resumes its own; across releases a receive may start over).
- The sender's session limits (16 at once), which path a transfer takes,
  throughput, memory.
- Builds with `-tags sendtrace` (`$SENDTRACE`), the relay SDK's own
  diagnostics variables.

The module's Go API is package `xfer` (and `xfer/verified`): the
transfer engine over any `io.ReadWriter` session, so another client
(nfltr's `cat cp` and `cat serve --recv`) runs the same
engine instead of a second one. Until v1.0.0 its exported names may
change in a minor release; the wire protocol above may not.

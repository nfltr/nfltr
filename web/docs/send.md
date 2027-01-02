---
title: nfltr-send
head_title: nfltr-send — send files between two machines, end to end encrypted
description: "nfltr-send sends files and directories from one machine to another, end to end encrypted, directly between them when their networks allow it and through an nfltr relay otherwise. Every chunk is verified as it arrives, a cut transfer resumes, and nothing lands until all of it verifies."
section: Send and pipe
lead: "The sending machine prints an address; whoever holds it receives. The files go from one machine to the other, directly when the two networks allow it and through the relay otherwise, encrypted end to end either way."
---

***

## What it does {#what}

`nfltr-send` is a command built on the relay's client SDK.

- **End to end.** Each session is TLS 1.3 between the two machines, the sender's key pinned by the address. The relay sees neither the address's secret nor any byte of the files.
- **Direct first.** Both ends try a direct path (QUIC, hole punched with the relay's help) and move the session to it when it works. The relay carries the session until then, and whenever the direct path dies.
- **Verified.** A file is its BLAKE3 root, taken when the sender started serving and pinned by the offer. The receiver verifies every 256 KiB chunk against that root as it arrives and writes only chunks that verify. Nothing lands in the receiving directory until every chunk on the receiver's disk verifies.
- **Durable and resumed.** Every received file is on stable storage before it is renamed into place. A cut transfer keeps what arrived; the receiver resumes by itself, and the next `receive` of the same offer sends only the chunks that are missing or do not verify.
- **No name replaced.** A name that already exists in the receiving directory refuses the transfer, and the final renames refuse a name that appears meanwhile. Two sent names that the receiver's disk takes for one (`Photo.jpg` and `photo.jpg` on macOS or Windows) both arrive: the second is saved as `photo (1).jpg`, and the receiver says so. When the receiver stopped part way through those renames, it says which names are saved and which are not, and receiving the same address again saves the rest.

The resume, commit and end-of-transfer rules are checked TLA+ models; the specification is available on request (oss@nfltr.xyz).

## Install {#install}

Release binaries for Linux, macOS and Windows on amd64 and arm64 are in nfltr's downloads, `https://storage.googleapis.com/nfltr-downloads/nfltr-send/<version>/` (`https://storage.googleapis.com/nfltr-downloads/nfltr-send/LATEST` names the newest). Each release carries `SHA256SUMS`, the SHA-256 of every binary, and `SHA256SUMS.sshsig`, its signature by nfltr-send's own release key whose `allowed_signers` line the commands write, Ed25519 `SHA256:TqSS4Ad7mrwaNN6vZmr2liyFAK8Gk5AGDg0KH0evc9I`. Checking both needs `ssh-keygen` from OpenSSH 8.1 or later (`ssh -V` prints the version); its `Good "nfltr-release" signature` line names the key's fingerprint, which is the one above. The commands take the latest release; `v=<version>` in place of reading `LATEST` takes another.

Linux (on arm64, `nfltr-send_linux_arm64`):

```console
$ f=nfltr-send_linux_amd64; b=https://storage.googleapis.com/nfltr-downloads/nfltr-send; v=$(curl -fsSL $b/LATEST); u=$b/$v
$ for x in $f SHA256SUMS SHA256SUMS.sshsig; do curl -fsSLO $u/$x; done
$ echo 'nfltr-release namespaces="nfltr-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM92c6d1f4gKH9UFF429p7FmsFiXVPoGOis5q2qgCoYJ' > allowed_signers
$ ssh-keygen -Y verify -f allowed_signers -I nfltr-release -n nfltr-release -s SHA256SUMS.sshsig < SHA256SUMS
$ grep " $f\$" SHA256SUMS | sha256sum -c && mkdir -p ~/.local/bin && install -m 755 $f ~/.local/bin/nfltr-send
```

macOS (on Intel, `nfltr-send_darwin_amd64`), which checks the sum with `shasum`:

```console
$ f=nfltr-send_darwin_arm64; b=https://storage.googleapis.com/nfltr-downloads/nfltr-send; v=$(curl -fsSL $b/LATEST); u=$b/$v
$ for x in $f SHA256SUMS SHA256SUMS.sshsig; do curl -fsSLO $u/$x; done
$ echo 'nfltr-release namespaces="nfltr-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM92c6d1f4gKH9UFF429p7FmsFiXVPoGOis5q2qgCoYJ' > allowed_signers
$ ssh-keygen -Y verify -f allowed_signers -I nfltr-release -n nfltr-release -s SHA256SUMS.sshsig < SHA256SUMS
$ grep " $f\$" SHA256SUMS | shasum -a 256 -c && mkdir -p ~/.local/bin && install -m 755 $f ~/.local/bin/nfltr-send
```

`~/.local/bin` is where nfltr's installer puts `nfltr`; add it to `PATH` if it is not there yet.

Windows, in PowerShell (on arm64, `nfltr-send_windows_arm64.exe`):

```powershell
PS> $ProgressPreference = "SilentlyContinue"; $f = "nfltr-send_windows_amd64.exe"; $b = "https://storage.googleapis.com/nfltr-downloads/nfltr-send"; $u = "$b/" + (Invoke-RestMethod "$b/LATEST").Trim()
PS> foreach ($x in $f, "SHA256SUMS", "SHA256SUMS.sshsig") { Invoke-WebRequest "$u/$x" -OutFile $x }
PS> [IO.File]::WriteAllText("$PWD\allowed_signers", 'nfltr-release namespaces="nfltr-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM92c6d1f4gKH9UFF429p7FmsFiXVPoGOis5q2qgCoYJ' + "`n")
PS> cmd /c "ssh-keygen -Y verify -f allowed_signers -I nfltr-release -n nfltr-release -s SHA256SUMS.sshsig < SHA256SUMS"; if ($LASTEXITCODE) { throw "SHA256SUMS is not signed by the release key" }
PS> $sum = (Select-String -Path SHA256SUMS -SimpleMatch " $f").Line.Split(" ")[0]
PS> if ((Get-FileHash $f -Algorithm SHA256).Hash -ne $sum) { throw "$f does not match SHA256SUMS" }
PS> New-Item -ItemType Directory -Force "$HOME\bin" | Out-Null; Move-Item -Force $f "$HOME\bin\nfltr-send.exe"
```

`cmd /c` hands `SHA256SUMS` to `ssh-keygen` byte for byte, which a PowerShell pipe does not; add `$HOME\bin` to `PATH` if it is not there yet.

The sender's relay is `--relay` when given, else `$NFLTR_SEND_RELAY`, else the one `nfltr login --relay` saved (with its pin), else nfltr.xyz. Only the saved relay's address and pin are read, never an account or key. The receiver takes its relay from the address: `receive` refuses `--relay` (exit 1) and ignores `$NFLTR_SEND_RELAY`.

`nfltr-send version` prints the version, commit and Go version; `-h` on any command prints its usage and exits 0.

## Examples {#examples}

Each example uses the commands and flags of the repository's README, and its tests run each against a relay started in the test.

### A file

The sender writes the address to a file and keeps serving; the receiver reads it on standard input, never from the command line:

```console
sender$ nfltr-send send big.bin > address
serving 1 file, 1073741824 bytes; give the receiver this address (a secret: whoever holds it can receive):
receiver$ nfltr-send receive --to ~/Downloads < address
received 1 file, 1073741824 bytes in 4.5 s (237 MB/s), path direct
```

Copy the file `address` to the other machine over a channel you trust. Whoever holds it can receive.

### A directory, served once

`--once` ends the sender after the first complete transfer:

```console
sender$ nfltr-send send --once photos/ > address
receiver$ nfltr-send receive --to ~/Pictures < address
```

### In a script

`--json` ends a receive with one JSON line on standard error: on success the totals (`files`, `bytes`, `written`, `seconds`, `first_byte_s`, `sessions`) and each path the transfer used (`paths`), on failure the `exit` status, its `code` (`not_found`, `refused`, `unreachable`, `reset`, ... from the table below) and the `error`:

```console
receiver$ nfltr-send receive --json --to ~/Downloads < address
```

### A private relay

A sender on a private relay pins its certificate with `--cert-sha256` (or `$NFLTR_RELAY_CERT_SHA256`, or the pin `nfltr login --relay` saved); the receiver passes the same pin to check the relay the address names:

```console
sender$ nfltr-send send --relay relay.example.com:443 --cert-sha256 <sha256> big.bin > address
receiver$ nfltr-send receive --cert-sha256 <sha256> --to ~/Downloads < address
```

`--direct off` on either end keeps the transfer relayed (a sender needs its machine certificate for that); the default, `--direct on`, takes a direct path when the networks allow one.

### After a cut

A receive that was cut (a machine slept, a network dropped) resumes by itself, up to `--tries` sessions (default 10). Run the same receive again later and it continues from what is already in its hidden `.nfltr-send-*` directory: each kept part is verified against the root, and only the chunks missing or not verifying are sent again.

```console
receiver$ nfltr-send receive --to ~/Downloads < address
```

## Exit codes {#exit-codes}

nfltr-send and nfltr-pipe share one table, so a number means the same in both; `code` is the name `receive --json` gives it.

| exit | code | meaning |
|---|---|---|
| 0 | | done: every file committed (receive), or the `--once` transfer ended (send) |
| 1 | usage | bad flags, address or configuration, before any connection |
| 2 | auth | the relay refused this machine's certificate, or serves no address without an account |
| 3 | not_found | nothing serves at the address: the sender stopped, never ran, or its `--once` transfer ended |
| 4 | refused | a name exists in `--to`, the sender is busy or refused the commit, no protocol version in common, or the relay's limits |
| 5 | unreachable | the relay or the sender was not reached in time, or the relay's certificate was refused |
| 6 | reset | the last of `--tries` sessions was cut, or the receive was stopped (receive the address again to resume) |
| 7 | e2ee_pin_mismatch | the sender's key is not the address's |
| 9 | balance_exhausted | the relay refused the session: the serving account has no usage left |
| 10 | e2ee_client_refused | the sender refused this receive's proof |
| 12 | direct_required | no direct path to a sender serving with no account |
| 130, 143 | | send stopped by SIGINT or SIGTERM |

A receive tries another session after 3, 5 and 6, up to `--tries`; every other failure ends it at once.

## Who needs an account {#account}

The receiving machine needs none. The sending machine needs none either, on a relay that allows it (off on nfltr.xyz for now), while the bytes can go peer to peer:

- **With this machine's nfltr certificate**, the one `nfltr login` saved, the sender registers its address under its account, and the relay carries a transfer whose direct path does not form.
- **With none**, the address is served on direct paths only. The relay carries the session's signalling and no byte of the files. A receiver whose direct path does not form exits 12 (`direct_required`).

## Compatibility {#compatibility}

From v0.1.8 the flags, variables, exit codes, `--json` keys and address format above are nfltr-send's v1 contract: later releases keep them. The releases have hard cuts, so run the same line at both ends: v0.2.0 is a hard cut at the relay, and releases before it (v0.1.15 and earlier) do not work with v0.2.x; the relay refuses such a sender at once (exit 6, "this nfltr is too old for this relay"). The latest release is v0.2.1. Within a line the two ends agree on a transfer protocol version at the start of each session, the highest both speak; an end with none in common exits 4. The full contract is available on request (oss@nfltr.xyz).

## Reliability, measured {#reliability}

A rerunnable matrix and soak on one Linux machine: a private relay, a sender and a receiver in their own network namespaces, with the rate, round trip and loss set for the direct and the relayed path alike. Each transfer is judged by its exit codes and by the received tree against the sent one: every name, type and SHA-256, nothing missing, nothing extra.

- **275 transfers, 0 corrupted.** The matrix on 2026-11-20 (nfltr-send v0.1.9, before the v0.2.0 cut; the latest published run): 55 cells of 5 runs each, at 10, 100 and 1000 Mbit/s, round trips of 1, 40 and 150 ms, with and without 1 % loss, direct and relayed, cut and resumed, 10,000 small files, one 4 GiB file, no account, a full disk. In every one of the 275 transfers the received tree equalled the sent one byte for byte.
- **Faults, 0 corrupted.** With the fixes below, two 25-minute soaks of relayed transfers with random faults (the sender or the receiver killed at a random point, or the link dropped for 2 to 15 seconds): 217 transfers, 120 of them with a fault, every receive right.
- **Resume sends only what is missing.** A receiver killed at 25, 50 or 75 % of a 64 MiB file wrote 0.75, 0.5 and 0.25 of the file when it resumed: the part still missing.
- **What the runs found was fixed.** The matrix found three defects, all in how a relayed transfer ends (a `--once` sender that kept serving after the receiver had every file), never in the bytes received. Each is fixed, with a test and a mutant of the model.

The full tables, the defects and how to rerun it, and transfers of 10 GiB, 100 GiB and 100,000 files between regions, are available on request (oss@nfltr.xyz).

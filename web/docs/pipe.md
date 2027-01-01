---
title: nfltr-pipe
head_title: nfltr-pipe — join two machines' stdin and stdout, end to end encrypted
description: "nfltr-pipe joins two machines' standard input and output over one end to end encrypted session, directly between them when their networks allow it and through an nfltr relay otherwise. Exit codes say whether every byte arrived."
section: Send and pipe
lead: "One end listens and prints an address; whoever holds it dials. What one end writes to its standard input the other reads on its standard output, both ways at once, so any command that reads or writes a stream can run across two machines."
---

***

## What it does {#what}

`nfltr-pipe` is a command built on the relay's client SDK.

```console
a$ nfltr-pipe listen
listening; give the other end this address (a secret: whoever holds it can connect):
nf1...
b$ nfltr-pipe dial nf1...
```

An address on `dial`'s command line is visible to the machine's other users (`ps`); on a shared machine pass it with `--address-file` instead (below).

- **End to end.** The session is TLS 1.3 between the two machines, the listener's key pinned by the address. The relay sees neither the address's secret nor any byte of the stream.
- **Direct first.** Both ends try a direct path (QUIC, hole punched with the relay's help) and move the session to it when it works. The relay carries the session until then, and whenever the direct path dies.
- **Exact.** The bytes on the session are the bytes of standard input: no framing, no encoding. Each direction ends on its own.
- **Ends that tell.** An end exits 0 only once both directions ended and the other side took every byte it sent. A failure anywhere (a read or write error, a signal, a cut session, a peer that vanished) resets the session: the other end exits non-zero and never takes a cut stream for a whole one.
- **Bounded memory.** One 32 KiB buffer per direction; a slow reader slows the writer at the other end.

Who closes what and when, and what happens when a peer stops or vanishes, is a checked TLA+ model, and the tests' session ends are checked against it; the specification is available on request (oss@nfltr.xyz).

## Install {#install}

Release binaries for Linux, macOS and Windows on amd64 and arm64 are in nfltr's downloads, `https://storage.googleapis.com/nfltr-downloads/nfltr-pipe/<version>/` (`https://storage.googleapis.com/nfltr-downloads/nfltr-pipe/LATEST` names the newest). Each release carries `SHA256SUMS`, the SHA-256 of every binary, and `SHA256SUMS.sshsig`, its signature by nfltr-pipe's own release key whose `allowed_signers` line the commands write, Ed25519 `SHA256:f6CMaXVMYmUA1RGI6EmJ/0SNrAWN8xS7UQgCiXdwkaM`. Checking both needs `ssh-keygen` from OpenSSH 8.1 or later (`ssh -V` prints the version); its `Good "nfltr-release" signature` line names the key's fingerprint, which is the one above. The commands take the latest release; `v=<version>` in place of reading `LATEST` takes another.

Linux (on arm64, `nfltr-pipe_linux_arm64`):

```console
$ f=nfltr-pipe_linux_amd64; b=https://storage.googleapis.com/nfltr-downloads/nfltr-pipe; v=$(curl -fsSL $b/LATEST); u=$b/$v
$ for x in $f SHA256SUMS SHA256SUMS.sshsig; do curl -fsSLO $u/$x; done
$ echo 'nfltr-release namespaces="nfltr-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAHae5Z4eWIW+qeEiXyRXGUD4F1BHRDOzjTnvPgpBp6u' > allowed_signers
$ ssh-keygen -Y verify -f allowed_signers -I nfltr-release -n nfltr-release -s SHA256SUMS.sshsig < SHA256SUMS
$ grep " $f\$" SHA256SUMS | sha256sum -c && mkdir -p ~/.local/bin && install -m 755 $f ~/.local/bin/nfltr-pipe
```

macOS (on Intel, `nfltr-pipe_darwin_amd64`), which checks the sum with `shasum`:

```console
$ f=nfltr-pipe_darwin_arm64; b=https://storage.googleapis.com/nfltr-downloads/nfltr-pipe; v=$(curl -fsSL $b/LATEST); u=$b/$v
$ for x in $f SHA256SUMS SHA256SUMS.sshsig; do curl -fsSLO $u/$x; done
$ echo 'nfltr-release namespaces="nfltr-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAHae5Z4eWIW+qeEiXyRXGUD4F1BHRDOzjTnvPgpBp6u' > allowed_signers
$ ssh-keygen -Y verify -f allowed_signers -I nfltr-release -n nfltr-release -s SHA256SUMS.sshsig < SHA256SUMS
$ grep " $f\$" SHA256SUMS | shasum -a 256 -c && mkdir -p ~/.local/bin && install -m 755 $f ~/.local/bin/nfltr-pipe
```

`~/.local/bin` is where nfltr's installer puts `nfltr`; add it to `PATH` if it is not there yet.

Windows, in PowerShell (on arm64, `nfltr-pipe_windows_arm64.exe`):

```powershell
PS> $ProgressPreference = "SilentlyContinue"; $f = "nfltr-pipe_windows_amd64.exe"; $b = "https://storage.googleapis.com/nfltr-downloads/nfltr-pipe"; $u = "$b/" + (Invoke-RestMethod "$b/LATEST").Trim()
PS> foreach ($x in $f, "SHA256SUMS", "SHA256SUMS.sshsig") { Invoke-WebRequest "$u/$x" -OutFile $x }
PS> [IO.File]::WriteAllText("$PWD\allowed_signers", 'nfltr-release namespaces="nfltr-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAHae5Z4eWIW+qeEiXyRXGUD4F1BHRDOzjTnvPgpBp6u' + "`n")
PS> cmd /c "ssh-keygen -Y verify -f allowed_signers -I nfltr-release -n nfltr-release -s SHA256SUMS.sshsig < SHA256SUMS"; if ($LASTEXITCODE) { throw "SHA256SUMS is not signed by the release key" }
PS> $sum = (Select-String -Path SHA256SUMS -SimpleMatch " $f").Line.Split(" ")[0]
PS> if ((Get-FileHash $f -Algorithm SHA256).Hash -ne $sum) { throw "$f does not match SHA256SUMS" }
PS> New-Item -ItemType Directory -Force "$HOME\bin" | Out-Null; Move-Item -Force $f "$HOME\bin\nfltr-pipe.exe"
```

`cmd /c` hands `SHA256SUMS` to `ssh-keygen` byte for byte, which a PowerShell pipe does not; add `$HOME\bin` to `PATH` if it is not there yet.

The listener's relay is `--relay` when given, else `$NFLTR_PIPE_RELAY`, else the one `nfltr login --relay` saved (with its pin), else nfltr.xyz. Only the saved relay's address and pin are read, never an account or key. The dialler takes its relay from the address: `dial` refuses `--relay` (exit 1) and ignores `$NFLTR_PIPE_RELAY`.

On a private relay, `--cert-sha256` (or `$NFLTR_RELAY_CERT_SHA256`, or the pin `nfltr login --relay` saved) pins the relay's certificate on either end. `--direct off` keeps the session relayed (a listener needs its machine certificate for that); the default, `--direct on`, takes a direct path when the networks allow one.

`nfltr-pipe version` prints the version, commit and Go version; `-h` on any command prints its usage and exits 0.

## Examples {#examples}

Each example runs as written in the repository's tests, both ends on one machine against a relay started in the test. `addr` is a file holding the listener's address, readable by its owner only: paste it with `umask 077; cat > addr`, so it never shows on a command line. `dial` refuses an address file that others can read. `--address-file -` reads the address from standard input's first line instead, and the rest of standard input goes to the session:

```console
dst$ (cat addr; cat notes.txt) | nfltr-pipe dial --address-file -
```

### Copy a directory

```console
src$ tar -C ~/project -cf - . | nfltr-pipe listen
dst$ nfltr-pipe dial --address-file addr | tar -C ~/project -xf -
```

`dial` exits 0 only after the sender's last byte and its end arrived. A transfer that fails part way exits non-zero on both sides, and tar sees a truncated archive, not a complete one.

### A database, dump straight into restore

```console
src$ sqlite3 app.db .dump | nfltr-pipe listen
dst$ nfltr-pipe dial --address-file addr | sqlite3 app.db
```

No dump file on either side. The same shape works for any dump and restore pair that reads and writes a stream, such as `pg_dump` and `psql`.

### Follow a log on another machine

```console
server$ tail -F app.log | nfltr-pipe listen
laptop$ nfltr-pipe dial --address-file addr | grep --line-buffered ERROR
```

Stopping the reader (Ctrl-C) resets the session; the server's `nfltr-pipe` exits 6.

### In a script

Retry when the relay or the listener was not reached in time (5), discard a copy that was cut (6):

```console
src$ nfltr-pipe listen < backup.tar
dst$ for try in 1 2 3; do
       nfltr-pipe dial --address-file addr > backup.tar; code=$?
       [ $code -eq 5 ] || break; sleep 10
     done
dst$ case $code in 0) echo complete ;; 6) rm backup.tar; echo cut ;; *) echo "failed: $code" ;; esac
```

More, in the README: a disk image with progress, a container image without a registry, the clipboard, a TCP service for one connection, and ssh and rsync through a listener in front of sshd.

## Exit codes {#exit-codes}

nfltr-pipe and nfltr-send share one table, so a number means the same in both. 8 and 11 are not used; nfltr-pipe has no exit for a stop (a stopped end is 6).

| exit | code | meaning |
|---|---|---|
| 0 | | both directions ended and every byte was taken |
| 1 | usage | bad flags, address or configuration |
| 2 | auth | the relay refused this machine; the line says why when the relay names it (it was revoked; its certificate expired more than 90 days ago; it is not enrolled) and ends with the sign-in command, `nfltr login` |
| 3 | not_found | nothing listens at the address (or it already served its session) |
| 4 | refused | the listener or the relay refused the session |
| 5 | unreachable | the relay or the listener was not reached in time |
| 6 | reset | the session was cut: the other end failed, was stopped or vanished, or this end's input or output failed, or it was stopped |
| 7 | e2ee_pin_mismatch | the listener is not the one the address names |
| 9 | balance_exhausted | the relay refused the session: the serving account has no usage left |
| 10 | e2ee_client_refused | the listener refused this end's proof |
| 12 | direct_required | no direct path to a listener serving with no account, or that path was lost |

## Compatibility {#compatibility}

From v0.1.3 the flags, variables, exit codes and address format above are nfltr-pipe's v1 contract: later releases keep them. The releases have hard cuts, so run the same line at both ends: v0.2.0 is a hard cut at the relay, and releases before it do not work with v0.2.x; the relay refuses such a listener at once (exit 6, "this nfltr is too old for this relay"). The latest release is v0.2.1. The full contract is available on request (oss@nfltr.xyz).

## Who needs an account {#account}

Dialling needs none. Listening needs none either, on a relay that allows it (off on nfltr.xyz for now), while the bytes can go peer to peer:

- **With this machine's nfltr certificate**, the one `nfltr login` saved, the listener registers its address under its account, and the relay carries a session whose direct path does not form.
- **With none**, the address is served on direct paths only. The relay carries the session's signalling and no byte of the stream. A dial whose direct path does not form exits 12 (`direct_required`).

A listener serves one session; a second dial of the same address is reset. A peer that is killed without a reset ends the other end's session at once when relayed. On a direct path the other end declares it dead after 4.5 seconds without a packet (a keepalive every 1.5 s, dead 3 s later), not the 15 s of the SDK's default liveness.

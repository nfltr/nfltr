---
title: SSH to a Machine Behind NAT
head_title: SSH to a Machine Behind NAT — NFLTR Tutorial
description: "Tutorial: SSH into a machine with no public IP or open port. Run nfltr serve ssh --ssh (built-in SSH server, no sshd needed) or nfltr serve ssh --forward localhost:22 --e2ee on it, then nfltr ssh add on your laptop, and plain ssh, scp and rsync reach it by name. ssh checks the machine's organisation host certificate, with no first-use prompt. Without an organisation, serve sshd under an nf1 address and save that."
section: Tutorials
lead: "Reach a machine that has no public IP and no open inbound port: a box at home, a lab machine, a cloud VM with a closed firewall. The machine connects out to nfltr.xyz; your laptop's `ssh` goes through that connection."
---

***

## Goal

Save the machine once on your laptop, and plain `ssh` opens a shell on `build-box` behind NAT, from then on:

```bash {run skip="needs a machine enrolled in an organisation (nfltr join)"}
$ nfltr ssh add build-box build-box/ssh
$ ssh build-box
```

`scp`, `rsync` and editors that read your SSH settings use the same name. Steps 1 and 2 let the laptop in and serve SSH on build-box; step 3 is these two commands.

```mermaid
sequenceDiagram
  %% truth: cli nfltr ssh
  %% truth: cli nfltr serve --ssh --authorized-keys
  %% truth: go github.com/nfltr/relay/org/orgpki HostCA CheckHostCert HostKRL
  accTitle: An ssh session to a machine behind NAT
  accDescr: build-box serves SSH through its one outgoing connection to the relay. nfltr ssh opens a session to build-box's ssh service through the relay; build-box presents an SSH host certificate signed by the issuer, which ssh checks for build-box's name and against the revocation list before it logs in. build-box gives the shell to a machine an access rule names for its ssh service. The relay carries the encrypted session.
  participant L as Laptop: nfltr ssh
  participant R as Relay
  participant B as build-box: nfltr serve --ssh
  B->>R: one outgoing connection, serves ssh
  L->>R: session to build-box's ssh service
  R->>B: session
  B->>L: host certificate for build-box, signed by the issuer
  Note over L: names build-box, signed by the issuer, not revoked? otherwise refuse
  L->>B: the shell a rule allows, encrypted end to end
```

## Prerequisites

- **On both machines:** the `nfltr` CLI, enrolled in the same account (`nfltr login`), and an enrolment in your organisation: build-box as `build-box` (`nfltr join` with a code from `nfltr machines add`; see [Organisations](/docs/guides/organisations)). `nfltr serve ssh --ssh` on a machine not enrolled is refused.
  If you have no organisation yet, one command on the laptop installs nfltr, signs in and makes it (with nfltr there already, `nfltr login`); then make a code for build-box:

```bash {run skip="browser sign-in and a passphrase typed at the terminal" demo="ssh laptop"}
$ curl -fsSL https://nfltr.xyz/install.sh | sh -s -- login
$ nfltr machines add build-box
```

On build-box, one command installs nfltr and asks for the code (with nfltr there already, `nfltr join`):

```bash {run skip="two machines; organisation-two-machines runs these steps" demo="ssh build-box"}
$ curl -fsSL https://nfltr.xyz/install.sh | sh -s -- join
```

- **On the laptop:** an OpenSSH client (`ssh`).
- **On build-box:** nothing else. `nfltr serve ssh --ssh` is its own SSH server, so no `sshd` is needed. If build-box already runs `sshd`, you can use it instead (step 2b).

## 1. Let the laptop log in to build-box

A shell is a command prompt on build-box, so it takes a decision of its own: an access rule that names the laptop, build-box and the `ssh` service. Sign it on the organisation root's machine (the laptop, where `nfltr login` made the organisation); it asks for the root's passphrase:

```bash {run skip="needs a machine enrolled in an organisation (nfltr join)" demo="ssh laptop"}
$ nfltr access allow laptop build-box/ssh
```

Your organisation's first rule, `all all/*`, lets each of its machines open every service on the others (`nfltr access list` shows it). It gives nobody a shell, and neither does `build-box/*` or a rule for the group `all`: only a rule that names this machine and this service does. `nfltr access remove laptop build-box/ssh` takes it away again: build-box then refuses the laptop's next login and ends its open shells as soon as it has the new rules.

## 2. Serve the SSH service on build-box

Its host key is build-box's organisation key, presented with an SSH host certificate: it names the machine (`build-box.<org id>.internal`), is signed by the organisation's issuer and lasts as long as the machine's certificate (24 hours, renewed while nfltr runs there). There is no other host key, so a restart changes nothing for ssh. The agent is the machine's name in the organisation, and the service is named `ssh`:

```bash {run skip="needs a machine enrolled in an organisation (nfltr join)" demo="ssh build-box"}
$ nfltr serve ssh --ssh
```

It says who gets a shell and names the command of step 1. Leave it running (tmux, screen or a service manager). It has no listening port on build-box; the only way in is through nfltr.

It serves in organisation mode, on any relay (the public relay's policy makes every tcp service end to end encrypted): build-box admits a machine only by an access rule of the organisation, before any SSH byte (see [Organisations](/docs/guides/organisations)). build-box itself checked the laptop's organisation certificate, so it knows who is calling without a key; it never takes the caller's name from the relay or from the client. The shell runs as the user who runs `nfltr serve`, whatever user name the client gives: the rule chooses no account.

### Or log in with an SSH key

A public key in build-box's `~/.ssh/authorized_keys` (`--authorized-keys` names another file) logs in too, without a rule naming the laptop; the first rule, or another, still has to admit the laptop to the service. A key and a rule are each enough. A machine of another organisation, let in to the service by a grant, needs a key: no rule of yours gives it a shell, even when it has the name of one of your machines. Make a key pair on the laptop if you have none:

```bash {run}
$ [ -f ~/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519
$ cat ~/.ssh/id_ed25519.pub
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI… you@laptop
```

`ssh-keygen` makes `~/.ssh` (mode 700) itself when it is missing. On build-box, add the line `cat` printed to `~/.ssh/authorized_keys` (paste it with an editor, or copy it over any channel you trust). When you try this with both ends on one machine, this does it:

```bash {run}
$ cat ~/.ssh/id_ed25519.pub >> ~/.ssh/authorized_keys
```

The server accepts no password. It honours the OpenSSH options that limit a key: `command=` (the client's command goes in `SSH_ORIGINAL_COMMAND`), `restrict` (`restrict,pty` keeps the terminal), `no-pty`, `expiry-time=`, and `no-port-forwarding`, `no-agent-forwarding`, `no-X11-forwarding` (it offers no forwarding to anyone). A key line with any other option, `from=` included (the server does not see the client's address), stops it from starting with an error naming the line; so does a value on an option that takes none (`pty=no`). It reads `authorized_keys` at every login, so a key you remove is refused on the next connection; if the file stops loading (removed, unreadable, or a line it refuses), every key is refused, with a log line naming the error, until it loads again.

## 2b. Or expose an existing sshd

If build-box already runs OpenSSH on port 22, serve that port instead of the embedded server, in organisation mode (`--e2ee`): a relay that makes every tcp service end to end encrypted, the public one included, refuses a plain one. As in step 2, build-box admits the laptop to the service only by an access rule; who logs in is that sshd's own decision (its keys and accounts). That sshd has its own host key and no organisation certificate, so the organisation trust of step 3 does not cover it: `nfltr ssh` on an enrolled laptop expects that certificate, so connect with plain ssh, `ssh -o ProxyCommand="nfltr pipe build-box/ssh" you@build-box`, and check its host key at ssh's first-connection prompt against the key on build-box (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` there).

```bash {run skip="needs an OpenSSH server listening on port 22"}
$ nfltr serve ssh --forward localhost:22 --e2ee --agent build-box
```

## 3. Connect

On the laptop, save build-box to your SSH settings (it has to be serving, as step 2 left it), then use it as any other host:

```bash {run skip="needs a machine enrolled in an organisation (nfltr join)"}
$ nfltr ssh add build-box build-box/ssh
$ ssh build-box 'echo hello from $(hostname)'
hello from build-box
$ scp notes.txt build-box:
```

- **What it writes.** One `Include` line at the top of `~/.ssh/config`; the entries are in a file of nfltr's own, `~/.config/nfltr/ssh/config`. A name your SSH settings already have is refused, and so is a `~/.ssh/config` that is a symlink or cannot be read: nfltr then prints the line for you to add.
- **What it keeps.** No secret. build-box checks the organisation's rules on every connection, so after `nfltr access remove laptop build-box/ssh` the next `ssh build-box` is refused and names the command that allows it again.
- **Who it is for.** The machine that answered when you saved it, not whoever is called `build-box` later: once it is renamed or replaced, `ssh build-box` refuses and says so.

`nfltr ssh ls` lists what you saved, and `nfltr ssh rm build-box` removes that one. `nfltr ssh add` does not write Windows' SSH settings: use `nfltr ssh` there.

### Or connect without saving it

```bash {run skip="needs a machine enrolled in an organisation (nfltr join)" demo="ssh laptop"}
$ nfltr ssh build-box/ssh -- 'echo hello from $(hostname)'
hello from build-box
```

There is no prompt either way: nfltr checked the host certificate of the machine the target names, and ssh accepts only a certificate for that name signed by the organisation's issuer, and never offers a new key: another machine connected under the name `build-box`, or a LAN host also called `build-box`, cannot impersonate it. Drop the quoted command for an interactive shell; arguments after `--` go to `ssh`, as in `nfltr ssh admin@build-box/ssh -- -L 8080:localhost:80`.

## Alternative: a local port with `nfltr forward`

For tools that want a host and a port, forward a local port to build-box's SSH port:

```bash {run skip="needs a machine enrolled in an organisation (nfltr join)"}
$ nfltr forward build-box/ssh --listen 127.0.0.1:2222
```

Then connect with ssh (plain ssh does not get the organisation's host certificate trust from nfltr):

```bash {run skip="needs a machine enrolled in an organisation (nfltr join)"}
$ ssh -p 2222 -i ~/.ssh/id_ed25519 localhost
```

The same works for any TCP service on build-box: `nfltr serve db --forward localhost:5432 --e2ee --agent build-box` there and `nfltr forward build-box/db --listen 127.0.0.1:5432` here gives you `psql -h 127.0.0.1`.

## Without an organisation: ssh and rsync over an address

A machine that is not in an organisation can serve its existing sshd under a capability address (`nf1…`): whoever holds the address reaches the service, end to end encrypted, with no account on the client. On build-box, serve port 22 and save the address to a file only you can read:

```bash {run skip="needs an OpenSSH server listening on port 22"}
$ nfltr serve ssh --forward 127.0.0.1:22 --address --address-file ~/ssh.addr
Address of build-box/ssh written to /home/you/ssh.addr (mode 0600; anyone who has it can open the service; keep it secret)
```

`--address-file` writes the file with mode 0600 at every start; the address is never printed, so it stays out of terminal scrollback and logs. (`nfltr serve ssh --show-address --address-file ~/ssh.addr` writes it again later; a shell's `> file` would create a file others can read.) The address is a password: copy the file to the laptop over a channel you trust, keep it mode 0600 there (`chmod 600 ~/ssh.addr`), and revoke it by serving with `--new-address`.

On the laptop, save it under a name (`--address-file -` asks you to paste the address instead). The address is never an argument, because every user of a machine can read a command line:

```bash {run skip="needs an OpenSSH server listening on port 22"}
$ nfltr ssh add build-box --address-file ~/ssh.addr
```

nfltr keeps its own copy in a file only you can read (mode 0600); your SSH settings name the entry and never hold the address. You can delete `~/ssh.addr` then. After `--new-address`, remove the entry (`nfltr ssh rm build-box`) and save the new address.

sshd keeps its own host key, so ssh asks to confirm it at the first connection: check it against the key on build-box (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` there). Then ssh, scp and rsync work as on a LAN:

```bash {run skip="needs an OpenSSH server listening on port 22"}
$ ssh you@build-box true
$ rsync -a --delete ~/project/ you@build-box:project/
$ rsync -a --delete you@build-box:project/ ~/project-copy/
```

Where the bytes go depends on the serving machine's account:

```mermaid
flowchart TB
  %% truth: cli nfltr pipe --address-file --direct
  %% truth: cli nfltr serve --address --address-file
  %% truth: trace github.com/nfltr/relay/client/agent Learn DialUp Win DialFail
  %% truth: trace github.com/nfltr/relay-core/core/nf1anon Open Relay Cut
  accTitle: Where an address's session runs
  accDescr: nfltr pipe reads the address and asks the relay to introduce it to the serving machine. Both try a direct path. If one forms, the session runs on it, end to end encrypted. If none forms, a serving machine with an account has the relay carry the session, still end to end encrypted; with no account, nfltr pipe stops with exit 12 and the relay carries no byte.
  p["Laptop: nfltr pipe --address-file"]:::ep
  intro["Relay introduces the two machines"]:::hostile
  d{"A direct path forms?"}
  direct["Session on the direct path, end to end"]:::ep
  acct{"Serving machine has an account?"}
  relayed["Relay carries the session, still end to end"]:::hostile
  stop["nfltr pipe stops: exit 12"]
  p --> intro --> d
  d -- yes --> direct
  d -- no --> acct
  acct -- yes --> relayed
  acct -- no --> stop
```

- **No account on build-box** (no `nfltr login`), on a relay that allows it (off on nfltr.xyz for now): the relay only introduces the two machines, and the session runs only on a direct path between them. That works when the two can reach each other directly: over IPv6, or behind NATs that allow hole punching. Behind two symmetric or filtering NATs no direct path forms; `nfltr pipe` says it is waiting for one (up to 55 seconds), then exits 12 (`direct_required`) and ssh reports `Connection closed`.
- **build-box enrolled in an account** (`nfltr login`): the session takes a direct path when one forms and the relay carries it otherwise, still end to end encrypted.

## Revocation

A revoked machine is refused by ssh as soon as the organisation's CRL reaches the laptop: the laptop keeps the CRL's OpenSSH key revocation list, and `nfltr ssh` and the saved entries pass it to ssh (`RevokedHostKeys`). If the CRL lapses (nothing served the issuer for a day), the list keeps the last revocations, and a machine revoked after that is refused by ssh only when its certificate ends, at most 24 hours later.

## 4. Clean up

Stop `nfltr forward` with Ctrl+C, then stop `nfltr serve` on build-box with Ctrl+C.

```bash {run skip="needs a machine enrolled in an organisation (nfltr join)"}
# Ctrl+C in the nfltr serve terminal on build-box
```

## If it goes wrong

<table>
  <tr><th>You see</th><th>Meaning and fix</th></tr>
  <tr><td><code>nfltr: not_found: …</code>, then <code>Connection closed by UNKNOWN port 65535</code></td><td>No machine called build-box served it before <code>--open-timeout</code> ran out (10 s by default; <code>nfltr pipe</code> waits for an offline agent until then): <code>nfltr serve ssh --ssh</code> is not running there, or it runs under another name. <code>nfltr machines list</code> shows what is online.</td></tr>
  <tr><td><code>nfltr ssh: build-box gives laptop no shell</code>, with <code>Permission denied (publickey,…)</code></td><td>No access rule names the laptop for <code>build-box/ssh</code> (the first rule, <code>all all/*</code>, opens the service and gives no shell), and build-box holds none of its SSH keys. On the organisation root's machine, <code>nfltr access allow laptop build-box/ssh</code> (step 1), then connect again. With a key instead: put your public key in build-box's <code>~/.ssh/authorized_keys</code> (or the file passed to <code>--authorized-keys</code>); if ssh offers a different key, name it with <code>-i</code> after <code>--</code> (<code>nfltr ssh build-box/ssh -- -i ~/.ssh/id_ed25519</code>).</td></tr>
  <tr><td><code>kex_exchange_identification: read: Connection reset by peer</code> through <code>nfltr forward</code></td><td>The tunnel reached nfltr but not an SSH server: build-box is not connected under that name, or nothing listens on the remote port.</td></tr>
  <tr><td><code>build-box/ssh is not the machine build-box was saved for</code></td><td>The machine you saved was renamed or replaced, and another answers under its name now. If you expect that, run the two commands it prints (<code>nfltr ssh rm</code>, then <code>nfltr ssh add</code>).</td></tr>
  <tr><td><code>nfltr ssh add</code>: <code>has build-box already</code></td><td>Your SSH settings have a host of that name, in the file and line it names. Save the machine under another name: <code>nfltr ssh add box build-box/ssh</code>.</td></tr>
  <tr><td><code>Host key verification failed.</code> (with <code>Certificate invalid: name is not a listed principal</code> or <code>No ED25519 host key is known</code>)</td><td>What answered as build-box has no certificate of your organisation for that name: another machine uses the name, or build-box runs a plain sshd (step 2b). ssh refuses rather than ask.</td></tr>
  <tr><td>Your shell on build-box ends by itself</td><td>The rule that named the laptop for <code>build-box/ssh</code> was removed, or the laptop's certificate was revoked: build-box ends the shells it gave by that rule. <code>nfltr access list</code> shows the rules.</td></tr>
  <tr><td><code>e2ee_client_refused</code>: <code>no rule lets this machine use it</code></td><td>The organisation's rules do not admit the laptop to <code>build-box/ssh</code> (the first rule, <code>all all/*</code>, was removed, and no other names it): on the organisation root's machine, <code>nfltr access allow laptop build-box/ssh</code>. If a rule does name it, the nfltr on build-box is older than the code the laptop joined with: run <code>nfltr update</code> there.</td></tr>
  <tr><td><code>Error: this machine is not enrolled in an organisation</code></td><td><code>nfltr serve ssh --ssh</code> on a machine with no enrolment: enrol it with <code>nfltr join</code> and a code from <code>nfltr machines add</code>.</td></tr>
  <tr><td><code>nfltr: direct_required: …</code> (exit 12) through an <code>nf1…</code> address</td><td>build-box serves the address with no account and no direct path formed between the two networks (two symmetric or filtering NATs). Enrol build-box in an account (<code>nfltr login</code>) so the relay can carry the session, or connect from a network where a direct path forms (IPv6, or a NAT that allows hole punching).</td></tr>
</table>

## Next

- [Reach a whole private LAN](/docs/guides/private-lan) through one machine on it
- [TCP and SSH tunneling](/docs/features/tcp-ssh-tunneling)
- [Diagnose connection problems](/docs/guides/diagnostics)

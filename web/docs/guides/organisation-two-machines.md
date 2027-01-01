---
title: An Organisation with Two Machines
head_title: An Organisation with Two Machines — NFLTR Tutorial
description: "Tutorial: make an organisation on one machine with nfltr login, add a second machine with one code (nfltr machines add, nfltr join), and open an end-to-end encrypted session between them by name, admitted by the organisation's first rule."
section: Tutorials
lead: "An organisation gives each of your machines a certificate for its name and groups. A service admits the clients the organisation's access rules name; a client names the machine it wants. Every session between them is end to end encrypted, and the relay can forge none of it."
---

***

## Goal

Two machines of your account, `home-server` and `work-laptop`, in one organisation; `home-server` runs a command on `work-laptop`, which admits only the machines a rule lets in. Five commands: `nfltr login`, `nfltr machines add work-laptop`, `nfltr join`, `nfltr serve hello`, `nfltr pipe work-laptop/hello`.

## Prerequisites

- **`home-server`** (it keeps the organisation and stays on): the `nfltr` CLI.
- **`work-laptop`**: the `nfltr` CLI. On a relay you run, `nfltr machines add` mints the relay's code too when `home-server` is the relay's admin machine (the one enrolled with its first code); otherwise enrol `work-laptop` there first (`nfltr join` with a code from `nfltr relay machines code`).

## 1. Make the organisation

On `home-server`, sign in in the browser. When your account has no organisation, `nfltr login` makes one: it asks for a new passphrase for the organisation's root, twice (on a Mac with a Secure Enclave, Touch ID instead), and every machine you add joins the group `all`. A machine that is signed in already runs `nfltr org init` for the same:

```bash {run skip="signs in in a browser" demo="two-machines home-server"}
$ nfltr login
```

```bash {run tty="correct horse battery staple\ncorrect horse battery staple\nn\n" expect="Your organisation is ready" timeout="120s"}
$ nfltr org init
New passphrase of the organisation root (~/.config/nfltr/org/root-org.key, at least 12 characters):
The passphrase again:
Your organisation is ready; this machine (home-server) is in it, in group all.
The recovery key is in /Users/you/nfltr-recovery/nfltr-recovery.key: move it offline now.
The second one is in /Users/you/nfltr-recovery/nfltr-recovery.key.2: move it offline too, to another place than the first.
The two together replace the root if this machine is lost (nfltr org rotate); one of them and the root replace the other (nfltr org recovery-key). Whoever holds two of the three has the organisation.
This machine keeps it running as its service (nfltr daemon status). Next: nfltr machines add <name> adds a machine.
Are both recovery keys in a safe place off this machine? [y/N] 
```

The two recovery keys are the only way back if `home-server` is lost. Move both files to a USB key or another offline place, then answer `y`. If you cannot do it now, press Enter: `nfltr status` reminds you, and `nfltr org init` asks again.

## 2. It keeps running

`home-server` answers the machines that join, renews their certificates and signs the revocation list every hour. `nfltr org init` installed nfltr as the machine's service for that (`nfltr daemon install`: a launchd job on macOS, a systemd user unit on Linux): it keeps the machine's own certificates too, and comes back after a reboot or an update, with no terminal open. `nfltr daemon status` shows it.

In a container or anywhere without launchd or systemd, `nfltr org init` says it could not install the service and its last line names what works there: `sudo nfltr daemon install --system` on a Linux server with no systemd user session, `nfltr up` where systemd does not run. In a container, serve the organisation in a terminal of its own instead, with `nfltr up` and no config file (none in the directory you run it in):

```bash {run skip="nfltr org init's service serves it here"}
$ nfltr up
nothing to publish or reach: keeping this machine's certificates and organisation identity until stopped
INFO org issuer: serving enrolments, renewals, the CRL and the root through the relay
```

## 3. Add the second machine

On `home-server`, make one code for `work-laptop`:

```bash {run capture="CODE=(nfltr-join-v1\.[A-Za-z0-9_-]+)" demo="two-machines home-server"}
$ nfltr machines add work-laptop
nfltr-join-v1.Y29kZSBlbnJfMDEy...
On work-laptop, run nfltr join and paste this code. It works once, within 15 minutes.
```

Send the code to `work-laptop` yourself (a chat, a password manager): it enrols that one machine, once. On `work-laptop`, paste it at the prompt:

```bash {run tty="$CODE\n" expect="enrolled as work-laptop" env="NFLTR_CONFIG=$NFLTR_CONFIG_2" demo="two-machines work-laptop"}
$ nfltr join
Paste the code or invite you were sent:
enrolled as work-laptop (groups all) until 2026-12-20T17:16:33Z; this machine's nfltr service renews it, installed now (nfltr daemon status)
Next: nfltr serve <service> --forward <host:port> serves a service of this machine to the organisation.
```

## 4. A session by name

On `work-laptop`, serve one command in organisation mode:

```bash {run bg="work-laptop/hello" env="NFLTR_CONFIG=$NFLTR_CONFIG_2" demo="two-machines work-laptop"}
$ nfltr serve hello --exec --e2ee -- echo "hello from work-laptop"
```

It admits only the machines a rule lets use it; with no rule there is no session. Your organisation already has one, signed when it was made: every machine of the group `all` may use every service of the group (`nfltr access list` shows it as `group:all may use group:all/*`). To let in less, remove it and allow what each machine needs: [access rules](/docs/guides/organisations#rules).

On `home-server`, name the machine and its service:

```bash {run expect="hello from work-laptop" timeout="90s" demo="two-machines home-server"}
$ nfltr pipe work-laptop/hello
hello from work-laptop
```

The session is end to end encrypted between the two machines: `home-server` checks that it reached `work-laptop`, and `work-laptop` checks that a rule lets `home-server` in. A machine no rule lets in is refused (exit 10, with the command that allows it), and so is a revoked one (`nfltr machines revoke` on `home-server`).

## 5. Clean up

Press Ctrl+C in the `nfltr serve` terminal on `work-laptop`. The two machines stay in the organisation; to take `work-laptop` out, run `nfltr machines revoke work-laptop` on `home-server`. Leave the nfltr daemon installed on `home-server` (`nfltr daemon status`): if the organisation issuer is unreachable, sessions admitted by its rules continue for up to 1 hour, and are then refused until it runs again. Install it on `work-laptop` too (`nfltr daemon install`): it keeps that machine's certificate renewed when it only dials out.

```bash {run interrupt}
# Ctrl+C in the nfltr serve terminal
```

## Next

- [Add a person to your organisation](/docs/guides/join-an-organisation): invite someone, let them use one service, and end their access.
- [Organisations](/docs/guides/organisations): groups, people, revocation, moving the organisation and rotating the root; many machines at once.
- [Send files and messages](/docs/guides/send-files-and-messages): `cp`, `pipe` and `--exec` between machines of an organisation.
- [SSH to a machine behind NAT](/docs/guides/ssh-behind-nat): ssh with the organisation's host certificates.

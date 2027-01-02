---
title: Getting Started
head_title: Getting Started — Connect Your Machines with NFLTR
description: "Get started with nfltr on nfltr.xyz: install the CLI, sign in to enrol this machine, then share a local app, open a pipe between two machines, send a file and check the connection."
section: Guides
lead: "The `nfltr` CLI connects your laptops, VMs and private servers through the hosted relay at [nfltr.xyz](https://nfltr.xyz): every machine dials out, so nothing needs a public IP, an open port or a firewall change. This guide takes you from install to a shared app, a pipe between two machines and a file sent from one to the other."
---

The whole path: install the CLI → sign in, which enrols this machine → share a local app → open a pipe between two machines → send a file → check the connection. Each step is a few minutes; the tutorials linked at the end go further.

***

## 1. Install the nfltr CLI

On every machine that takes part (your laptop and any server), install the latest CLI (macOS and Linux, amd64 and arm64):

```bash {demo="install machine"}
$ curl -fsSL https://nfltr.xyz/install.sh | sh
$ export PATH="$HOME/.local/bin:$PATH"     # the installer's directory, when it is not on PATH yet
```

The installer puts `nfltr` in `~/.local/bin` (`NFLTR_INSTALL_DIR` changes it); `nfltr version` shows what it installed. When that directory is not on your `PATH`, it prints the `export` line and the shell startup file to add it to (`~/.zshrc` for zsh, `~/.bashrc` or on macOS `~/.bash_profile` for bash, else `~/.profile`), so new shells find it too. On an Android phone in Termux, the installer puts the client into `$PREFIX/bin` (see [Install](/install#android)). `nfltr update --apply` keeps `nfltr` current.

## 2. Sign in: your account, this machine and your organisation of one

Sign in with your Google account in the browser. The CLI makes this machine's key on the machine (it never leaves it), the relay signs its certificate, and the certificate comes back on a `127.0.0.1` callback and is saved beside `~/.config/nfltr/nfltr.json` (key file mode 0600). The certificate renews itself:

```bash {run skip="browser sign-in; the test relay's key is in the environment"}
$ nfltr login
```

After the sign-in the browser shows the machine's name and its key fingerprint, and enrols it only when you confirm. The terminal prints the same fingerprint (`SHA256:...`): confirm only if the two match. A page that names a key you did not just make is someone else's sign-in; close it.

At a terminal, a machine's first `nfltr login` then makes your [organisation](/docs/guides/organisations) of one when your account has none: this machine is its root. It runs `nfltr org init`, which asks a new passphrase for the root key (at least 12 characters) and the same again, writes two recovery keys into `~/nfltr-recovery` (mode 0600; it prints the paths, never a key: move both files offline, to two different places, since the two together replace the root if this machine is lost, and answer `y` when it asks whether they are safe), joins this machine, and installs nfltr as this machine's service, which keeps the organisation running. `nfltr org status` then exits 0, and your machines reach each other by name, end to end encrypted:

```bash {run skip="browser sign-in and a passphrase typed at the terminal"}
$ nfltr login
...
Making your organisation of one: this machine is its root, under a passphrase you choose now (skip it with nfltr login --no-org).
New passphrase of the organisation root (~/.config/nfltr/org/root-org.key, at least 12 characters):
The passphrase again:
Your organisation is ready; this machine (laptop) is in it, in group all.
The recovery key is in ~/nfltr-recovery/nfltr-recovery.key: move it offline now.
The second one is in ~/nfltr-recovery/nfltr-recovery.key.2: move it offline too, to another place than the first.
The two together replace the root if this machine is lost (nfltr org rotate); one of them and the root replace the other (nfltr org recovery-key). Whoever holds two of the three has the organisation.
This machine keeps it running as its service (nfltr daemon status). Next: nfltr machines add <name> adds a machine.
Are both recovery keys in a safe place off this machine? [y/N] 
```

When your account has an organisation already, the login makes none and says to join this machine to it (below). `--no-org` makes none (CI, automation), nor does a login with no terminal, with `--oidc-token` or on a relay that cannot say whether your account has one: each prints one line on making it later with `nfltr org init`. The login exits 0 once this machine is signed in, unless making the organisation failed (exit 1, the machine stays signed in; `nfltr org init` tries again).

On a machine without a browser, open [nfltr.xyz/dashboard](https://nfltr.xyz/dashboard), sign in, take a single-use code from **Machines → Add machines** (or run `nfltr machines add <machine>` on a machine already enrolled), and enrol with it from stdin, so it stays off the command line:

```bash
$ nfltr login --code-file - < code
```

When the login made no organisation here, install nfltr as this machine's service yourself, so its certificate and its organisation membership stay current with no terminal open, across sleep, reboot, updates and days offline:

```bash {run skip="installs a launchd job or systemd unit on the docs host"}
$ nfltr daemon install
```

It runs `nfltr up -c daemon.yaml` (in the config directory, written empty: nothing is published) as a launchd job on macOS or a systemd user unit on Linux, now, at every boot and after any exit. Give it your own up file with `nfltr daemon install -c FILE`. `nfltr daemon status` shows it and exits 0 while it runs; `nfltr update --apply` restarts it on the new binary.

A Linux user with no systemd session (a service user) is told to run `sudo nfltr daemon install --system`, the machine's own service. Without launchd or systemd (a container), `nfltr up` with no config file serves the organisation in the foreground instead.

### A second machine, reached by name

Add your next machine from the first one: `nfltr machines add` makes one single-use code, and `nfltr join` on the new machine pastes it, signs that machine in and joins it to your organisation, so it needs no `nfltr login`:

```bash {run skip="two machines; organisation-two-machines runs these steps"}
$ nfltr machines add work-laptop          # on the first machine: prints the code
$ nfltr join                              # on work-laptop: paste the code
$ nfltr serve hello --exec -- echo "hello from work-laptop"   # on work-laptop
$ nfltr pipe work-laptop/hello            # on the first machine
hello from work-laptop
```

A service an enrolled machine serves is end to end by default (`--e2ee=false` serves it plain), and admits only the machines an access rule lets in. `nfltr org init` (so your first login) has the root sign one rule, "your organisation's machines (group all) use every service of group all", which `nfltr org status` and `nfltr access list` show and `nfltr access remove all all/*` takes away; an organisation made before it has none until you add it. nfltr's out-of-the-box journey test (`TestJourney`) counts every step you type. `nfltr up -c FILE` serves several services from one file. [An organisation with two machines](/docs/guides/organisation-two-machines) walks through these steps; ssh works the same way, with no first-use prompt.

## 3. Share a local app

With a web app on `localhost:8080`, give anyone a link to it:

```bash
$ nfltr http 8080
```

Send the printed **Share URL**. It works while `nfltr http` runs and stops the moment you press Ctrl+C; it expires after 24 hours without a visit (`--share-ttl 2h` for 2 hours). `--share-preset review` protects it with a generated password. On nfltr.xyz the relay ends the share link's TLS and can read its traffic, unless this machine holds a certificate of its own for the link's host name (`--e2ee-cert`). To send a file with no account on either machine, see [Send a file without an account](/docs/guides/send-without-an-account). See [Share a local app](/docs/guides/share-local-app). On [your own relay](/docs/guides/own-relay), share links need a domain of yours (its section 7).

## 4. Open a pipe between two machines

On the serving machine, serve one session under a capability address, written to a file only you can read:

```bash
$ nfltr serve chat --address --address-file chat.addr
```

Copy `chat.addr` to the other machine over a channel you trust (it is a secret: whoever holds it can open the service), then open the session there:

```bash
$ nfltr pipe --address-file chat.addr
```

What you type on one end appears on the other, end to end encrypted. Ctrl+D ends what one end sends; the session closes once both ends have, or when either end stops with Ctrl+C. Machines enrolled in your organisation reach each other by name instead (`nfltr serve chat`, then `nfltr pipe work-laptop/chat`). `nfltr serve ssh --ssh` and `nfltr ssh` give you a shell the same way: see [SSH to a machine behind NAT](/docs/guides/ssh-behind-nat).

## 5. Send a file

On the receiving machine, serve a receiving directory:

```bash
$ nfltr serve inbox --recv ~/Downloads --address --address-file inbox.addr
```

With `inbox.addr` copied to the sending machine, send files and directories as one transfer:

```bash
$ nfltr cp report.txt ./data/ --address-file inbox.addr
```

The receiver writes nothing outside its directory and replaces nothing: a name that already exists there refuses the whole transfer. See [Send files and messages](/docs/guides/send-files-and-messages), and [nfltr-send](/docs/send), which resumes interrupted transfers.

## 6. Check the connection

```bash
$ nfltr status
```

`nfltr status` says whether this machine reaches nfltr.xyz, how fast it answers and which certificate the machine holds; when the relay is not reachable it checks DNS, TCP, TLS and gRPC in turn and names the failing layer. `nfltr services` lists what your machines serve and how many instances are up. See [Diagnose connection problems](/docs/guides/diagnostics).

## 7. Leave the account

```bash
$ nfltr logout
```

`nfltr logout` removes this machine's certificate, key and organisation membership and names each file it removed. An admin machine (its person is the organisation's owner or an admin) first revokes itself at the relay; the account's last admin machine is refused until you enrol another of your machines (`nfltr machines add`) or move this one. Any other machine stays enrolled until an admin revokes it (`nfltr machines revoke <name>`), and the command says so; a member who leaves for good runs `nfltr people leave` instead, which takes all their machines out. On the machine that keeps your organisation (where the first `nfltr login` or `nfltr org init` ran) it asks first, stops the organisation and keeps it and its keys there: your links and your inbox for others stop until you run `nfltr login` again, which [goes on with it](/docs/guides/organisations#sign-out).

## 8. Remove nfltr

The one background job nfltr installs is `nfltr daemon install`'s (step 2); otherwise `nfltr up`, `nfltr http` and `nfltr serve` run only while their command runs (or under a launchd job or systemd unit you wrote yourself). Removing nfltr is removing the service, stopping the rest, logging out, and deleting the binaries and the config directory:

```bash
$ nfltr daemon uninstall        # its launchd job or systemd unit, and its process
$ pgrep -fl nfltr                # each nfltr process still running: stop it (and its job or unit, if you made one)
$ nfltr logout
$ rm -f ~/.local/bin/nfltr ~/.local/bin/nfltr-relay ~/.local/bin/nfltr-mailbox ~/.local/bin/nfltr-accounts ~/.local/bin/nfltr-browser
$ rm -rf ~/.config/nfltr
```

On the machine that keeps your organisation, `nfltr logout` leaves the organisation in the config directory, and the last line would delete its root and issuer: first [move or close the organisation](/docs/guides/organisations#close). The installer's directory is `NFLTR_INSTALL_DIR` when you set one (`$PREFIX/bin` in Termux), and the config directory is the one holding `NFLTR_CONFIG` when that is set. If you used `nfltr ssh add`, delete the `Include` line with nfltr's directory from the top of `~/.ssh/config` too (ssh ignores it once the directory is gone).

## Next steps

- [CLI reference](/docs/cli)
- [Organisations](/docs/guides/organisations)
- [FAQ](/docs/guides/faq)

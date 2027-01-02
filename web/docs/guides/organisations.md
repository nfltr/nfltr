---
title: "Organisations: Machines by Name"
head_title: Organisations — Machines by Name, Groups and Revocation — NFLTR Docs
description: "Trust your machines by name instead of by pinned key: one organisation root you hold, an issuer on a machine of yours, 24-hour machine certificates, access rules signed by the root, groups for services, revocation and root rotation that reach every machine. Setup on a Mac or Linux, people and roles, enrolment with single-use codes, end-to-end encrypted TCP and nfltr serve ssh --ssh over SSH, the limits and every refusal."
section: Guides
lead: "An organisation lets your machines trust each other by name. You hold one root key; an issuer on a machine of yours gives each machine a short-lived certificate for its name and groups. Clients dial `web-1/pg`, an access rule the root signs lets the group `ops` use it, and a revocation or a lost root reaches every machine. The relay carries all of it and can forge none of it."
---

***

## Why organisations {#why}

End-to-end encryption needs each end to know the other's key. Doing that by hand means a pin on every client for every service, and a list of client keys on every service: for N machines and M services, about N × M values to copy and keep current. That stops scaling at a handful of machines, and a stale pin fails exactly when you need it.

With an organisation, each machine has one first step: `nfltr join` with a single-use code from `nfltr machines add`, which carries the root's and the recovery key's fingerprints. After that:

- **Names, not keys.** A client names the machine it wants; its certificate proves the name.
- **Access rules and groups.** The root signs rules that name who may use what (`nfltr access allow ops db/pg`), by group, machine or person, not lists of keys. A machine's groups are in its certificate.
- **One root you control.** It stays on your machine, and you approve each of its signatures, with Touch ID on a Mac that has a Secure Enclave and with its passphrase elsewhere.
- **Revocation and rotation reach every machine.** Revocation takes effect in seconds when the update is delivered, within 10 minutes if a relay withholds it, and within 1 hour if a relay replays an older status (clients from v2.1.104; earlier clients up to 24 hours). See [Revoke a machine](#revoke). A lost root is replaced with the recovery key, and every machine follows, the machines of [other organisations that work with yours](#rotate-partners) included.

The relay is not trusted with any of this. It carries enrolments, certificates and revocation lists, but it holds no key of your organisation, so it cannot issue a certificate or put itself in the middle of a session. The most it can do to a revocation is delay it, within the bounds above.

Organisation mode covers end-to-end encrypted TCP (`nfltr serve`, `pipe`, `forward`, `connect:` mappings) and `nfltr serve ssh --ssh` over SSH. It is the only end-to-end encrypted mode for those: pins and client key lists are gone.

## Concepts {#concepts}

<table>
  <tr><th>Piece</th><th>What it is</th><th>Lifetime</th></tr>
  <tr><td>Root</td><td>The organisation's top key (P-256). It signs rarely: the issuer's certificate, a monthly checkpoint of the audit log, a rotation's new issuer. On a Mac with a Secure Enclave it is a key made there that never leaves it; elsewhere it is a passphrase-encrypted file.</td><td>Until you rotate it</td></tr>
  <tr><td>Recovery keys</td><td>Two offline Ed25519 keys, in two files: the second has the same name ending in <code>.2</code>. Two of the root and the two recovery keys replace the third: both recovery keys make a new root, and the root with one of them makes the other anew. Keep the two files in two places. In an organisation made before v2.1.146 the first one alone makes a new root, until you <a href="#recovery-key">change that</a>.</td><td>Until you replace them</td></tr>
  <tr><td>Issuer</td><td>An automated signer under a certificate from the root. That certificate is your policy: the groups the issuer may give out, and its own end. It issues and renews machine certificates and signs the revocation list, with no touch.</td><td>30 days</td></tr>
  <tr><td>Machine certificate</td><td>A machine's name and groups, for a key the machine made itself (the private key never leaves it). It renews by itself at half its life, with a new key, also after the machine was off (up to 90 days).</td><td>24 hours</td></tr>
  <tr><td>CRL</td><td>The issuer's signed list of revoked certificates. The issuer signs a new one every hour and at once after a revoke. A machine warns once its CRL is 2 hours old, and one whose CRL is past its next update admits no one under that issuer.</td><td>24 hours</td></tr>
  <tr><td>Group</td><td>A label in the certificate, from the issuer's policy (`web`, `db`, `ci`). Access rules name groups, and a group names where a group service runs (`db/pg`).</td><td>With the certificate</td></tr>
</table>

```mermaid
flowchart TB
  %% truth: go github.com/nfltr/relay/org/orgpki NewRoot NewRecovery CertifyIssuer CrossSign SignIssuerCRL AuthLife
  %% truth: trace github.com/nfltr/relay/org/orgpki issue renew crl
  accTitle: The organisation's trust chain
  accDescr: The root certifies the issuer for 30 days. The issuer issues each machine a 24-hour certificate and signs the CRL every hour. The two recovery keys, kept offline, together certify a new root.
  rec["Recovery key, offline"]:::key
  root["Root: passphrase file"]:::key
  iss["Issuer: 30-day certificate"]:::key
  crl["CRL: signed every hour"]
  m1["web-1: 24-hour certificate, group web"]:::ep
  m2["db-1: 24-hour certificate, group db"]:::ep
  rec -. "certifies a new root after a loss" .-> root
  root -- "signs once a month" --> iss
  iss -- "issues and renews" --> m1
  iss -- "issues and renews" --> m2
  iss -- "signs" --> crl
```

## Who runs what, where {#where}

<table>
  <tr><th>Where</th><th>What</th><th>How often</th></tr>
  <tr><td>The issuer's machine: one of yours that stays on</td><td>The root and the issuer: <code>nfltr org init</code>, then <code>nfltr daemon install</code> keeps the issuer served. Tokens, revocations, the monthly <code>nfltr org issuer renew</code>, <code>nfltr org status</code> (it verifies the issuer's log) run here.</td><td>Once; always running; monthly; as needed</td></tr>
  <tr><td>Offline media in two places (two USB keys, two drawers)</td><td>The recovery key in one, its <code>.2</code> file in the other</td><td>Only after a lost or stolen key</td></tr>
  <tr><td>Each machine of the fleet</td><td><code>nfltr join</code> with the code <code>nfltr machines add</code> made on any machine of the organisation, once; <code>nfltr up</code> or <code>nfltr serve</code> then renew its certificate and follow the CRL and the root</td><td>Once; nothing after</td></tr>
  <tr><td>The relay (nfltr.xyz or your own)</td><td>Carries enrolments, answers, CRLs, the root and the sessions, through your account's mailboxes</td><td>Always</td></tr>
</table>

The issuer runs on a machine of yours, never on nfltr.xyz. The relay is the party this design does not trust: an issuer there could mint certificates for any name. The issuer lives where `nfltr org init` ran, beside the root, so pick a machine that stays on and awake (a home server or a small VM rather than a laptop that sleeps); see [Keep the issuer up](#keep-up) for why. Start there: an organisation started on a laptop can [move](#move), with a limit today that a new one does not have. Every machine uses the same relay account: enrolment, renewal and revocation travel through that account.

```mermaid
flowchart LR
  %% truth: go github.com/nfltr/relay/org/orgpki Issuer NewRecovery
  %% truth: go github.com/nfltr/relay/client/orgid Identity Verifier
  accTitle: Who runs what where
  accDescr: The root and the issuer run on an always-on machine of yours. The recovery key sits offline. Fleet machines run nfltr up. The relay carries everything between them and holds no key of the organisation.
  usb["Recovery key on offline media"]:::key
  subgraph home["Your always-on machine"]
    owner["Root and issuer: nfltr org init, nfltr up"]:::key
  end
  relay["Relay: carries enrolments, CRLs, sessions; holds no organisation key"]:::hostile
  subgraph fleet["Your machines"]
    w["web-1: nfltr up"]:::ep
    d["db-1: nfltr up"]:::ep
  end
  usb -.-> owner
  owner <--> relay
  w <--> relay
  d <--> relay
```

## The whole path, in order {#path}

[Add a person to your organisation](/docs/guides/join-an-organisation) goes from nothing to one person who may use one service and nothing else, and ends their access again. A test types that page's commands on clean machines. The sections below explain each step.

To let another company's engineer in for a time instead, see [a support visit, on the customer's terms](/docs/guides/your-software-in-customer-networks#visit).

## Set up the organisation {#setup}

### Choose the root {#root}

The root is one of two kinds, chosen at `nfltr org init` and kept until you change it with `nfltr org rotate --root`. Each signature asks you first (init and rotate ask once).

<table>
  <tr><th>Kind</th><th>Where</th><th>Each signature asks</th><th>Notes</th></tr>
  <tr><td><code>file</code> (the default where there is no Secure Enclave)</td><td><code>root-org.key</code> in the organisation's directory, mode 0600, encrypted under your passphrase (argon2id, AES-256-GCM)</td><td>The passphrase, typed at the terminal</td><td>Works on Linux, macOS and Windows; on a Mac, <code>nfltr org init --root file</code></td></tr>
  <tr><td><code>secure-enclave</code> (the default on a Mac that has one)</td><td>The Mac's Secure Enclave: the key cannot be copied</td><td>Touch ID</td><td>Part of <code>nfltr</code>: nothing else to install. The root signs on that Mac only; if the Mac is lost, the recovery key makes a new root. On a machine without an Enclave, <code>--root secure-enclave</code> refuses and names <code>--root file</code>.</td></tr>
</table>

A file root can be copied, and a copy plus the passphrase signs anywhere, with no trace on your machine. So use a long passphrase (at least 12 characters; several random words), keep the file on a machine only you use, and keep the two recovery keys offline: they replace a stolen root. The passphrase is read from the terminal only, never from standard input, an argument or the environment, so these commands need one (`ssh -t` works).

### Make it {#init}

On the issuer's machine, with your relay account configured (`nfltr login`, or `nfltr login --relay` for a relay you run). A machine's first `nfltr login` at a terminal runs it for you when the machine is in no organisation and your account has none (`--no-org` skips it; a login with no terminal or with `--oidc-token` never makes one):

```bash {run skip="types a passphrase at a terminal prompt twice"}
$ nfltr org init   # a machine with no Secure Enclave, or --root file
New passphrase of the organisation root (~/.config/nfltr/org/root-org.key, at least 12 characters):
The passphrase again:
Your organisation is ready; this machine (laptop) is in it, in group all.
The recovery key is in /Users/you/nfltr-recovery/nfltr-recovery.key: move it offline now.
The second one is in /Users/you/nfltr-recovery/nfltr-recovery.key.2: move it offline too, to another place than the first.
The two together replace the root if this machine is lost (nfltr org rotate); one of them and the root replace the other (nfltr org recovery-key). Whoever holds two of the three has the organisation.
This machine keeps it running as its service (nfltr daemon status). Next: nfltr machines add <name> adds a machine.
Are both recovery keys in a safe place off this machine? [y/N] y
Noted: both recovery keys are safe.
```

The passphrase is asked twice, a new one and again; init's two signatures (the root's own certificate and the issuer's) use the key it just made, which it forgets when it ends. With a Secure Enclave root there is no passphrase: Touch ID asks instead. The machine you ran it on joins the organisation under its account machine name (`laptop` here); a machine without a relay account is told how to join once it has one. Move the recovery key file and its `.2` file offline now, to two different places: whoever finds both can take the organisation (`--recovery-out FILE` writes them elsewhere). Then answer `y`. A yes is not taken while a file is still on this machine. Until you say yes, `nfltr status` on this machine, and the dashboard on nfltr.xyz, remind you, and `nfltr org init`, run again, only asks this question. The relay learns the answer, never a key or its place. `--groups web,db,ci` names the groups the organisation's machines may be in (default `all`): it can give out only these. With the group `all`, init also signs one [access rule](#rules): every machine of `all` may use every service of `all`. With groups of your own and no `all` there is no rule, and nothing is reachable until `nfltr access allow`. The organisation's id, the root's and the recovery key's fingerprints and the issuer's end are `nfltr org status`'s.

### Keep the issuer up {#keep-up}

The issuer answers enrolments and renewals, signs the CRL every hour and at once after a revoke, and publishes the CRL and the root through the relay. nfltr installed as this machine's service serves it (it finds the issuer's files), and comes back after a reboot or an update with no terminal open (after a reboot on Linux, once `loginctl enable-linger` was allowed; init warns when it was not). `nfltr org init` installs it as its last step on a machine that joined the organisation; where it cannot (no launchd or systemd user session), init says why and its last line names the command:

```bash {run skip="installs a launchd job or systemd unit"}
$ nfltr daemon install
```

Without launchd or systemd (a container), `nfltr up` with no config file (none in the directory you run it in) serves it in the foreground; only one process serves an issuer at a time, and the other takes over when it stops:

```bash {run skip="needs an organisation made with nfltr org init"}
$ nfltr up
nothing to publish or reach: keeping this machine's certificates and organisation identity until stopped
INFO org issuer: serving enrolments, renewals, the CRL and the root through the relay
```

If the organisation issuer is unreachable, sessions admitted by its rules continue for up to 1 hour. An issuer outage stops enrolments, renewals and revokes at once. A machine admits a client by an access rule only while the issuer's status it holds was signed in the last 60 minutes (the issuer signs one every minute), so with the issuer down that long every service refuses new sessions and ends its open ones until the issuer runs again; the refusal reads `access rules are stale: the organisation issuer is unreachable or the relay is replaying an older status`, and a machine logs a warning once the status it holds is 30 minutes old. Run the issuer on a machine that stays on. The CRL lasts 24 hours and is re-signed every hour, so after 2 hours every member warns (`nfltr status`), and machine certificates due for renewal expire after about 10 hours and renew once the issuer is back. If nothing serves the issuer for the CRL's whole day, the CRL lapses, and from then on every machine admits no one under that issuer: every organisation session in the fleet is refused and every open one is cut. This is deliberate. A machine cannot tell an issuer that is down from a relay that withholds a revocation, and the safe answer to both is to stop. It recovers by itself once the issuer runs again.

Watch it with `nfltr org status`. It exits 1 when no process serves the issuer, when the CRL has lapsed or when the issuer certificate has expired, so a cron job or a monitor can alert well before the next update:

```bash {run skip="needs an organisation made with nfltr org init"}
$ nfltr org status
organisation o-dg4lusupegx2eytlh7m6xcccmi (a vendor's engineer passes it to nfltr access request --org)
root      sha256:19b8ba4a8f21afa2626b3fd9eb884262dfda28701a2da2488867c970d0e34960
recovery  sha256:b343a8935d14b3b1e34b588cb9aa06cb714fda51ddf5c11fc5ead82e601eaee4
issuer certificate until 2026-12-11T17:15:54Z (in 720h0m0s; nfltr org issuer renew before then)
issuer key sha256:5d0c27a1f4e9b8c3a6d2e7f1b0c9a8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1 (what nfltr org issuer revoke takes, on the root's machine)
rotate position 0 (never rotated), root key 7c41e0b95a2d8f3610c9b7e4a5d2f1836e0b9c7a4d5f2e1803b6c9a7d4e5f210
log: verified 9 entries; head b79ae367…; last root checkpoint none (/home/you/.config/nfltr/org/audit.jsonl)
rules number 1
  group:all may use group:all/*
machines (2 live; nfltr machines revoke <name> ends one):
  laptop               person owner                    groups all              may all            live
  web-1                person owner                    groups all              may nothing        live
CRL #1 next update 2026-11-12T17:16:05Z (in 24h0m0s)
published CRL #1 next update 2026-11-12T17:16:05Z (in 24h0m0s)
served: yes (by nfltr on this machine: its service, or nfltr up)
checkpoint signed 2026-11-11T17:15:54Z (0s ago), lapses 2026-11-18T17:15:54Z (in 168h0m0s; an admin machine's nfltr daemon renews it from 3 days)
checkpoint names access rules 1, the ones in force
```

It lists every machine the issuer enrolled: its person (`owner` for a token's), its groups, what it may do for its person (the powers its code or invite named), and `live`, `revoked` or `expired`; nothing secret. When nothing serves it, the `served:` line reads `served: no` and names `nfltr daemon install`, and the error says no process serves the issuer and the CRL lapses at its next update, with exit status 1. A crontab line that alerts every 10 minutes:

```bash
*/10 * * * * nfltr org status >/dev/null 2>&1 || your-alert-command "organisation issuer down"
```

### Move it to another machine {#move}

The organisation's issuer (its log and key, its CRL) moves from one machine to another as one bundle sealed to the new machine. The root never moves: it stays with you on the old machine, which [renews the issuer from there](#renew), so the new machine's compromise costs the issuer only, never the root. The machines already in the organisation keep working: same root, same issuer key, same CRL series.

**A limit today:** the new issuer starts without a checkpoint of the member log, which an admin machine's service signs only once the one it holds is 3 days old. Until then `nfltr org status` on the new machine exits 1 (`the issuer carries no checkpoint of the member log`), and a machine you add after the move can neither open sessions nor admit anyone; the machines added before it are not affected. So make the organisation on the machine it will stay on, or add your machines first and move after.

Move the issuer, don't copy it: the new machine refuses a backup or copied files, since two issuers would fork the log. With the old machine lost, a backup comes back only this way: delete the old machine, wait until no CRL was published for 2 hours, and run `nfltr org move send --restored --crl <a member's crl.der> --to ...` on the restored copy; it first takes the newest of the CRL the relay holds and the members' CRLs you give it (so a relay that hides a newer one is outvoted), keeps its revocations and goes on above it, and codes made before the restore are void. Both machines use the same relay account.

On the new machine, with the root's fingerprint that `nfltr org status` prints on the old one (a machine of the organisation knows its root and needs no `--root`):

```bash {run skip="needs an organisation on another machine"}
$ nfltr org move receive --root sha256:19b8ba4a8f21afa2626b3fd9eb884262dfda28701a2da2488867c970d0e34960
receive key  nfltr-move1:Qn8b2Wm3ZB1xK0hZgS4dVqjxRqY2l9gH3a8J5p0cXtNkYv7A
fingerprint  sha256:6a1f0b...
```

Carry the receive key to the old machine yourself (paste or type it; a mistyped key is refused), and there:

```bash {run skip="needs an organisation and a receive key"}
$ nfltr org move send --to nfltr-move1:Qn8b2Wm3ZB1xK0hZgS4dVqjxRqY2l9gH3a8J5p0cXtNkYv7A
```

The old machine signs a fresh CRL (the move then has its whole day), writes a fence into its log (from then its issuer does nothing), waits for its issuer to stop, gives the relay mailboxes it held for the organisation over to the new machine's issuer, and sends the sealed bundle through the relay; run it again to send it again, or add `--out FILE` and carry the file (`nfltr org move receive --from FILE`). The new machine imports only a bundle that opens with its receive key, carries the root you named, and ends in the fence for its own key; then it serves. The new machine must be in the organisation already (`nfltr join`) to add machines after the move. Start `nfltr up` there (or `nfltr daemon install`), check `nfltr org status`, and on the old machine run `nfltr org move finish`: once the new machine has published a newer CRL, it deletes the moved issuer key there and keeps the root. A copy of the old disk made before still holds the issuer key, until its certificate ends (at most 30 days). To move it back, run the same two commands the other way, before or after `finish`.

## Enrol machines {#enrol}

### Names {#names}

A machine enrols under its name in your relay account: the name `nfltr machines` lists for it (on a relay you run, the `--name` you gave its enrolment code). Clients dial another machine's service as `<machine>/<service>`, as for any machine of your account, and check the machine part against the certificate. So the names must agree, and every machine needs a certificate of its own: machines that share one config directory are one machine of your account. On a relay you run, make an enrolment code per machine with `nfltr relay machines code --data-dir <dir> --name <machine> --account <a machine you have>`. The issuer refuses an enrolment whose token's name is not the name of the machine that sent it in your account (another machine's name, or one your account does not have), and says which, before the token is used up. An enrolled machine's `nfltr up` or `nfltr serve` refuses to start (exit 1) under another machine's certificate, naming both and the fix.

### One machine: a code and nfltr join {#login}

On a new machine, `nfltr login --join -` (paste the code or invite you were sent) is the one command: it signs the machine in and joins, and never makes an organisation of one. `nfltr join` with no sign-in first, from a code that carries no relay enrolment, says to run exactly that.

If `nfltr login` already made your organisation of one on this machine, `nfltr join` replaces it while it is still empty: this machine its only member, no other machine, person, code, invite, request or grant. Join names the organisation it replaces and asks once (with no terminal, `nfltr join --replace-org`); your relay checks the account has no other machine before it lets the organisation go, and the old root, issuer, recovery key and relay credential are moved to `~/.config/nfltr/replaced-<organisation id>`, never deleted. The new organisation is joined beside the old one and swapped in at the end, so a join that stops halfway leaves the machine in the old organisation and the same `nfltr join` finishes it. An organisation with anything more in it is refused, naming what blocks it: join the other organisation from another machine.

On any machine of the organisation, `nfltr machines add` makes one code for the new machine: its enrolment with your relay account and, beside it, the organisation's single-use token for the same name with the two fingerprints. `nfltr join` on the new machine reads it at a prompt (or `--code-file FILE|-`), signs it in and joins it to the organisation:

```bash {run skip="needs an organisation made with nfltr org init"}
$ nfltr machines add box --group web
nfltr-join-v1.Y29kZSBlbnJfMDEy...
box joins group web: it uses and serves what your access rules allow. It has no admin powers; --may admin gives them.
On box, run nfltr join and paste this code. It works once, within 15 minutes. To end it before: nfltr machines cancel 0123abcd4567
$ nfltr join   # on box: paste the code
Paste the code or invite you were sent:
The organisation's signed member log says of this code: this machine joins as box, a machine of the organisation's owner, in group web, with no admin powers: it uses and serves what the access rules allow.
enrolled as box (groups web) until 2026-11-12T17:16:33Z; this machine's nfltr service renews it, installed now (nfltr daemon status)
Next: nfltr serve <service> --forward <host:port> serves a service of this machine to the organisation.
```

Where the organisation's issuer runs does not matter (your laptop, a VM, after [a move](#move)): this machine signs the code into the organisation's member log itself, and the relay carries it to the issuer, which appends it. An admin's machine (the owner's machines, which are all those added with a code from an owner's machine, and each machine a person had when `nfltr people set EMAIL admin` made them an admin: that command delegates those machines in the member log, and `set EMAIL member` or `people remove` undelegates them) adds a machine in any group; another machine adds one only for its own person, within its own groups, and only when the code it joined with named `enrol`; a group it is not in or a power it does not hold is refused before anything is made, naming the group or power and the command that works. While the issuer is off, `nfltr machines add` says the organisation's issuer is unreachable and adds nothing; run it again once it is back. `nfltr machines revoke` works the same way from an admin's machine, or from another machine of the same person that may revoke that person's machines: one that joined by an invite, a sign-in or a phone's pairing, or whose code named `manage-own` or `admin`.

**A code says which admin powers its machine has, and by default that is none.** The code of `nfltr machines add NAME` is for that one name and one machine, works for 15 minutes, and its machine uses and serves what the access rules allow, no more: it approves no request, does no admin task at the relay, adds no machine and revokes no machine but itself, whoever made the code. That is right for a server or a CI host, which should never be able to revoke your laptop. For a laptop or phone of yours, `--may manage-own` lets it revoke your other machines, so that you can end a lost one from it. `--may approve,admin,enrol,manage-own` hands on powers (at most those the machine making the code holds itself), `--uses N` lets one code join N machines, `--ttl` makes it last longer (30 days at most), and a name ending in `*` (`nfltr machines add 'ci-*'`) lets each machine take a name that begins so (`nfltr join --machine ci-7`); each of the four asks once, naming what is handed on, and with no terminal needs `--yes`. A code for several machines carries no relay enrolment: each machine signs in to the relay first. `nfltr join` prints what the code makes of the machine, read from the organisation's signed member log, before it signs anything; a name the code does not take is refused there. `nfltr machines codes` lists the open codes (id, maker, names, groups, powers, machines left, end), `nfltr machines list` shows the code each machine joined by and its powers, and `nfltr machines cancel CODE-ID`, on the machine that made a code or an admin's, ends it. A machine added with `--may enrol` can add machines, and one added with `--may manage-own` or `--may admin` can revoke any machine of its own person, the issuer's own machine included. So give nobody a shell as the user nfltr runs as on such a machine, and never revoke the machine that serves the issuer: it could then publish nothing, and no machine could be added, renewed or revoked. [Move the issuer](#move) first. A machine that others use belongs to a person who is a member: [invite them](#invite).

`--group` names its organisation groups (default `all`). On a machine that uses a relay you run (enrolled there with a relay code), the code carries that relay's address, URL and certificate pin too, so the new machine needs nothing else; a relay you run mints its enrolment codes through `nfltr machines add` only on its admin machine (the one enrolled with the relay's first code); elsewhere enrol the new machine there first (`nfltr join` with a code from `nfltr relay machines code`) and the code joins it. The relay gets the enrolment code only; the token and the fingerprints never pass through it, which is why a code from the dashboard's Add machine signs a machine in without joining it. Send the code yourself (a chat, a password manager); it is never an argument. If the organisation's machine is off, the sign-in is kept and the same `nfltr join` finishes the join while the code lasts.

### Many machines: a token each {#one}

For provisioning (cloud-init, Ansible, a Kubernetes Secret, MDM), on the issuer's machine, one token per machine name:

```bash {run skip="needs an organisation made with nfltr org init"}
$ nfltr org token --name web-1 --group web --ttl 1h > web-1.token
Single use, for web-1, until 2026-11-11T18:16:20Z. Provision it with the root sha256:19b8… and the recovery sha256:b343….
```

The token goes to standard output and nowhere else; the line about it goes to standard error. It is single use: it enrols that one name, once, before `--ttl` ends.

Your provisioning (cloud-init, Ansible, a Kubernetes Secret, MDM) delivers the token with the two fingerprints. On the machine, with the same relay account configured:

```bash {run skip="needs an organisation and a token for this machine"}
$ nfltr org join --root sha256:19b8… --recovery sha256:b343… --token-file /run/secrets/nfltr-token
enrolled as web-1 (groups web) until 2026-11-12T17:16:33Z; nfltr daemon install renews it (no service is installed here yet)
Next: nfltr serve <service> --forward <host:port> serves a service of this machine to the organisation.
```

`--token-file -` reads the token from standard input; `NFLTR_ORG_ROOT` and `NFLTR_ORG_RECOVERY` can carry the fingerprints. The machine makes its own key, checks the root the relay hands it against the fingerprint you gave it, and keeps its certificate in its config directory (key mode 0600). Never put a token on a command line or in an environment variable: other users of the machine can read those.

From then on `nfltr up` and `nfltr serve` renew the certificate and follow the CRL and the root. Every other nfltr command on the machine reads what they keep. A machine that was off renews when it starts again, up to 90 days after its certificate expired; only after that does it join again with a new token.

```mermaid
sequenceDiagram
  %% truth: go github.com/nfltr/relay/org/orgpki NewEnrolRequest NewRenewRequest
  %% truth: go github.com/nfltr/relay/client/orgid NewVerifier
  %% truth: trace github.com/nfltr/relay/org/orgpki issue renew refuse
  accTitle: Enrolling a machine
  accDescr: The owner makes a single-use token. Provisioning gives it and the two fingerprints to the new machine. The machine checks the root, makes its own key and sends a request through the relay. The issuer checks the token and answers with a certificate, and the machine renews it by itself before it ends.
  participant O as Issuer machine
  participant P as Your provisioning
  participant R as Relay
  participant M as New machine
  O->>P: single-use token for web-1
  P->>M: token, root and recovery fingerprints
  M->>R: read the root and the CRL
  R->>M: root and CRL, checked against the fingerprints
  M->>M: make its own key and request
  M->>R: request: token id, key, proof of the token
  R->>O: request
  O->>O: check token, name, sender machine, groups and log it
  O->>R: 24-hour certificate
  R->>M: answer
  M->>M: check the chain and the key, then keep it
  loop at half its life (also after it expired, up to 90 days)
    M->>R: renewal signed with the current key
    R->>O: renewal
    O->>R: new certificate for a new key
    R->>M: answer
  end
```

### Many machines in a loop {#many}

The same two commands in a loop. Here the issuer's machine reaches each new machine over SSH, and the token travels on standard input from one command to the other, never on a command line:

```bash
ROOT=sha256:19b8…   # nfltr org status prints these
REC=sha256:b343…
for m in web-1 web-2 web-3; do
  nfltr org token --name "$m" --group web 2>/dev/null |
    ssh "$m" nfltr org join --root "$ROOT" --recovery "$REC" --token-file -
done
```

With cloud-init, Ansible or a Kubernetes Secret, write the token to a file only the machine's nfltr user can read and pass `--token-file`. A token lasts an hour by default (`--ttl`), so make tokens close to when machines boot.

### Give a machine a power it lacks {#more-powers}

A machine's powers are the ones its join code or invite named, and they do not change: `nfltr org status` shows them (`may nothing` when it has none). To let such a machine administer or add machines, join it again under a new name. Make the code on the machine you made the organisation with, or on one that holds the powers itself:

```bash {run skip="needs an organisation made with nfltr org init"}
$ nfltr machines add 'laptop-2*' --may admin,enrol
```

Then run `nfltr logout` on the machine and `nfltr login --machine laptop-2 --join -` with that code. The machine that runs the issuer stays as it is (`nfltr logout` stops the whole organisation there, until you sign in again). A person's machine that should approve requests joins again with a code made with `--may approve` on a machine that holds that power. A server that only serves needs none. On a relay you run, the new code signs no machine in at the relay: after `nfltr logout`, run `nfltr join` with a code the relay makes with `nfltr relay machines code --data-dir <dir> --name laptop-2 --account <a machine you have>` first, then `nfltr join` with the new code (`nfltr login --join -` says so).

## People {#people}

A person is someone who signs in at your organisation's IdP (Google, Microsoft, GitHub, Okta: any OpenID Connect provider) and owns machines. You, the root's holder, are the **owner**; everyone you invite is an **admin** or a **member**. The roster is the issuer's log: the IdP only authenticates a sign-in, and the issuer decides who is in. A sign-in alone enrols no one: a new person also needs your invite, and the invite never passes through the relay.

The commands below run on the root's machine, with the issuer served (`nfltr up`): each change to people or access is one root signature (Touch ID or its passphrase), which the issuer checks and logs. A sign-in rule needs none. `nfltr people remove` also runs on an admin's own machine.

### Add your IdP {#sso}

Register nfltr at your IdP as a public desktop (native) client with the redirect URI `http://127.0.0.1/callback` on any port (a loopback redirect), then name it on the issuer's machine:

```bash {run skip="needs an organisation made with nfltr org init"}
$ nfltr org sso add --id google --issuer https://accounts.google.com --client-id 1234.apps.googleusercontent.com --groups staff
sign-in rule google: people you invite sign in at https://accounts.google.com and their machines join groups staff
```

A person's machine has the name it has at the relay. `nfltr org sso list` shows the rules; `nfltr org sso pin ID` re-pins a rule with pinned keys to the keys its IdP publishes now, after the IdP changed its signing key (a refused sign-in names it); `nfltr org sso remove google` stops a rule enrolling anyone (machines it enrolled keep renewing until their sign-in ends, after 30 days).

### Invite someone {#invite}

```bash {run skip="needs an organisation with a sign-in rule"}
$ nfltr people invite ana@example.com
invited ana@example.com as member until 2026-12-04T12:00:00Z. The invite below is shown once and works once.
Send ana@example.com the invite with this: "On your computer, run: curl -fsSL https://nfltr.xyz/install.sh | sh -s -- login --join -   Paste this invite when it asks. It works once, for ana@example.com, until 2026-12-04T12:00:00Z. Step by step: https://nfltr.xyz/docs/guides/join-an-organisation#join"
invite nfltr-org-invite-v1.o-… root sha256:… recovery sha256:… sign-in google idp https://accounts.google.com client 1234.apps.googleusercontent.com
```

The invite is for one email and one role (`--admin` for an admin), valid 7 days, redeemed once, and only for a person new to the organisation: someone who is or was in it is refused. It also ends when it is cancelled, and when the admin who made it is removed or is an admin no more. Send it over a channel you trust (it is a secret until redeemed); `--out FILE` writes it to a 0600 file instead of printing it. `--sign-in RULE` picks the rule when there are several. `--sign-in` also takes your IdP's issuer URL: the invite then uses the rule at that IdP, and adds it when there is none, as `nfltr org sso add` would (its id the URL's host; `--client-id` names the nfltr app's client id there, `--group` the groups the person's machines join, default `all`), so the first invite needs no separate `nfltr org sso add`:

```bash {run skip="needs an organisation and an IdP"}
$ nfltr people invite ana@example.com --sign-in https://accounts.google.com --client-id 1234.apps.googleusercontent.com --group support
```

### Join with an invite {#join-with-an-invite}

On a relay you run whose admin machine is the issuer's, the invite carries the person's relay code too, and `nfltr join` enrols their machine at the relay first (the code lasts an hour). From another machine on a relay you run, the invite names the relay without a code, and `people invite` says how to make one for the person's machine on the relay (`nfltr-relay machines code --name ana --account ACCOUNT`): send both, and the person runs `nfltr login --join INVITE --code-file CODE`, which enrols their machine at the invite's relay and then joins (a code for another relay, or `nfltr login --join` of such an invite without a code, is refused before any change; run again after an interrupt, it joins only). `--allow MACHINE/SERVICE` (or `GROUP/SERVICE`) also signs the rule that lets the person use it, under the same passphrase or Touch ID as the invite (`nfltr access allow` adds later rules). When a rule names a machine that is not in the organisation yet, `people invite` says so: an invited machine never gets that name, a code from `nfltr machines add NAME` gives it. While your organisation still has its first rule, by which every machine may use every service, it asks whether to end it with the same signature; without `--allow` the invite says what that rule lets the person use. Otherwise, on the person's machine, `nfltr login --join -` with the invite pasted signs the machine in and then joins, and makes no organisation of one; a machine signed in already (`nfltr login`, or `nfltr login --code-file -` with a code from the dashboard's Add machine) runs:

```bash {run skip="signs in at an IdP in a browser"}
$ nfltr join
Paste the invite you were sent:
Sign in with the account the invite is for, in the browser: https://accounts.google.com/…
joined organisation o-… as ana@example.com (ana-laptop) until 2026-11-28T12:00:00Z; this machine's nfltr service renews it, installed now (nfltr daemon status)
Next: nfltr services lists what is online; nfltr pipe <machine>/<service> (or nfltr forward) uses what a rule lets you use.
```

`nfltr join` reads the invite at a prompt (not echoed), or with `--invite-file FILE` (`-` for stdin); never as an argument, which other users of the machine can read. The person signs in at the IdP in the browser (authorization code with PKCE, a loopback redirect: the relay is not on that path); the ID token names this machine's two keys, and the machine proves the invite over the same keys, so the invite itself never leaves it. A sign-in with another account than the invite's is refused, and so is a second use of the invite.

The machine has one name, `ana-laptop`, at the relay and in the organisation: the one people see in `nfltr services`, dial, name in a rule and revoke. It can use services now, and serve one with `nfltr serve`.

A name is one machine's for good. When the organisation gave this one to a machine before, or keeps it for another (an open code, an approvers entry or an [access rule](#rules) names it), the machine takes the next number: a relay you run gives it at the enrolment (`ana-laptop-2`, at both), and on nfltr.xyz the join says that the machine is `ana-laptop-2` in the organisation and still `ana-laptop` at the relay. Such a machine uses services as any other. To serve one it needs the same name at the relay: an admin of the account runs `nfltr machines rename ana-laptop ana-laptop-2`.

A machine that joined by an invite before v2.1.148 is `nfltr-1`, `nfltr-2` and so on in the organisation, and has another name at the relay. `nfltr machines revoke` takes either name: for the relay's it shows both, says whose machine it is and asks. To serve from it on a relay you run, enrol it again under the organisation's name (`nfltr relay machines code --data-dir <dir> --name nfltr-1 --account <a machine you have>` there, and on the machine `nfltr login --relay <host:port> --code-file - --replace`): the new enrolment ends with the person as the first does.

### Roles {#roles}

<table>
  <tr><th>Role</th><th>May</th></tr>
  <tr><td>owner</td><td>Everything: invite admins and members, change roles, remove anyone. The root's holder; there is one, and it changes only by moving the root.</td></tr>
  <tr><td>admin</td><td>On their own machine: remove members (<code>nfltr people remove</code>), add and revoke machines, approve members' requests. Inviting people and changing roles need the root, so an admin asks for them on the dashboard's <a href="#people-dashboard">People page</a> (the issuer checks the admin's role at each request, so a change takes effect at once).</td></tr>
  <tr><td>member</td><td>Use its machines: serve, dial, and what the access rules allow.</td></tr>
</table>

A machine may do admin tasks (manage machines, groups and access) exactly when its person is the organisation's owner or an admin: a machine that is no person's is the owner's, and a member's machine gets 403.

### List, change, remove {#people-manage}

```bash {run skip="needs an organisation with people"}
$ nfltr people list
organisation o-…; you, the root's holder, are its owner
ana@example.com                admin   ana-laptop
lee@example.com                member  invited, expires 2026-12-04T12:00:00Z
$ nfltr people set ana@example.com member
ana@example.com is member from now
$ nfltr people remove lee@example.com
cancelled lee@example.com's invite: it cannot be redeemed
$ nfltr people remove ana@example.com
removed ana@example.com, in one act:
  roster: ana@example.com left it; their invites and machine codes are void
  ana-laptop: organisation certificate revoked, in the issuer's new CRL (members end its sessions as it reaches them, seconds while nfltr up runs; at worst the CRL's life)
  grant r-…: revoked (held or approved by ana@example.com), in the new CRL
  ana-laptop (m-…): relay credential revoked, its connections cut and the nf1 addresses it served ended
Out of reach: addresses others shared with ana@example.com, and address keys copied off their machines: rotate the ones that matter (nfltr serve --new-address).
```

Somebody who is gone stays in the list, on every machine of the organisation: `removed on 2026-12-04` when the owner or an admin removed them, `left on 2026-12-04` when they left by themselves. The 200 who left last have that line; an earlier one shows as a member with `no machine`.

A removal is one act, and its list says what it ended: every machine of the person goes into the issuer's next CRL (it reaches members as a revoke does: see [Revoke a machine](#revoke)), every grant they held or approved is revoked, and the relay revokes the relay credential of each of their machines as it takes the issuer's status, cutting its connections. A relay machine is the person's when `nfltr join` ran on it (it links the machine to the person) and the organisation is bound to the relay account (`nfltr org init` on a relay machine binds it; an organisation made before its relay account binds by running `nfltr org init` there). Their later sign-ins, renewals and invites are refused. `nfltr people list` reads the log on the issuer's machine, and on a member's machine the status the issuer signed. `nfltr people remove` voids an open invite, in the organisation's member log too, so every machine refuses a join by it; the person can be invited again.

A role is on the roster, and an admin's machine also holds an admin key in the member log. `nfltr people set` and `nfltr people remove` change both. If one stops part way (the issuer went off, the relay was out of reach), run the same command again: it does what is missing and nothing twice. `nfltr org status` on the issuer's machine names each person whose role and admin key do not match, with the command that puts it right. An admin key that was taken away never comes back: to make that person an admin again, one of their machines joins under a new name first (`nfltr machines add laptop-2`).

`nfltr people limit 3` lets each member have up to three machines; until you set it there is no limit. The owner and the admins have none. The number is signed with the access rules, and the issuer checks it when a machine is added with a code or paired with a phone. A lower number ends no machine: whoever has more keeps them and adds none until they are under it. A machine that has been off so long that its certificate no longer renews takes no place. A member at the limit is told so by `nfltr machines add`, which names the machine to revoke. The issuer's machine needs v2.1.149; an older one holds nobody to the number, and the command says so. An older nfltr on the root's machine drops the number when it changes a rule: run `nfltr people limit` again after you update it. `nfltr people limit 0` ends the limit.

In an organisation whose relay renews members while the root's machine is off (the relay holds a delegation the root signed), members admit a relay-renewed machine only under the relay's stamp over the issuer's newest CRL, which is at most a day old. So `nfltr people remove` succeeds only once the relay has stamped the CRL that lists the person's machines, and then prints `in effect`. If the relay does not stamp it within two minutes, the command fails with `NOT YET IN EFFECT`: the person is removed at the issuer, but members whose root machine is off may still admit them. Keep the issuer running (`nfltr org status` says whether it reaches the relay) and run the same `nfltr people remove EMAIL` again; it only asks for the stamp. One gap remains by design: a relay host that turns malicious can keep stamping an older CRL for members that never received the new one, until the delegation ends (at most 7 days). Members that saw the newer CRL, its stamp, or a member-log checkpoint naming its number refuse the older one. The remedy is the root's: a new delegation naming another delegate key, after which that relay's stamps are refused.

### From the dashboard {#people-dashboard}

The dashboard's People page asks for the same acts (invite, change a role, remove, cancel an invite) as requests to the root's machine; the browser cannot sign them. On that machine, `nfltr access approve` lists each request with its age and what it changes, and `nfltr access approve <id>` asks for Touch ID (or the passphrase) on a prompt that says the same: who, from what to what, and which machines get or lose access. That machine works all of it out from the organisation it checked itself; no word of it comes from the dashboard or the relay. A request that does not fit, because somebody changed the organisation since or the relay altered it, is refused with why and what to run. What you approve does exactly what the `nfltr people` or `nfltr machines` command does, and nothing else is signed. The page shows the result: done, once the issuer and the organisation's member log both hold the change, or not done with why. A change that stopped part way is finished by the command that `nfltr org status` names, or by asking again. `nfltr access deny <id>` signs nothing and the page shows it declined. A request lasts 5 minutes: an older one is never signed, and the act is void at the issuer half a minute after that, so what the page shows as expired never happens later. An invite's text shows only on the root's machine.

```bash {run skip="needs an organisation and a request from the dashboard"}
$ nfltr access approve
organisation o-…: pending wishes (nfltr access approve <id>, or nfltr access deny <id>)
  w-3f9a…  asked 40 s ago
    invite lee@example.com as a member, their machines in group web
      their machine may use from the start: web on every machine of group web
$ nfltr access approve w-3f9a…
```

## A small team {#small-team}

An organisation of one becomes a team of up to about 20 with nothing to migrate and nothing to pay. There are two roles, admin and member, and you are its owner. A test types the commands below, from this page, on real machines.

You need a [sign-in rule](#sso), here one named `dev` whose people join the group `dev`. `--sign-in` names it, because the relay's own rule may be there too. Invite an admin, and make them one once they have joined; then invite the others:

```bash {run skip="needs an organisation with a sign-in rule" demo="small-team owner"}
$ nfltr people invite bea@example.com --admin --sign-in dev
$ nfltr people set bea@example.com admin
$ nfltr people invite ana@example.com --sign-in dev
```

Say who reaches what, for a group or a person, and end the first rule, by which every machine may use everything. Then, if you want one, a limit of machines for each member:

```bash {run skip="needs an organisation with people" demo="small-team owner"}
$ nfltr access allow dev bea-laptop/pg
$ nfltr access remove --yes all 'all/*'
$ nfltr people limit 3
```

A member adds their own machines, sees what they may use, and who is in the team:

```bash {run skip="needs a member's machine" demo="small-team member"}
$ nfltr machines add ana-box
$ nfltr access list
$ nfltr people list
```

**Prepare for the loss of your laptop.** At first your laptop alone holds the root and the issuer. If you lose it then, everybody loses the organisation, and the two recovery keys do not bring it back on their own. `nfltr org status` says so until you move the issuer to an admin's machine that stays on. Add the team's machines first: one added right after the move may have to [wait up to 3 days](#move) before it can open sessions. On the admin's machine, which checks what arrives against the root it knows:

```bash {run skip="needs an organisation on another machine" demo="small-team admin"}
$ nfltr org move receive
```

On yours, with the key it prints:

```bash {run skip="needs a receive key" demo="small-team owner"}
$ nfltr org move send --to <receive key>
```

And on the admin's again, so that it runs from every start:

```bash {run skip="needs a moved issuer" demo="small-team admin"}
$ nfltr daemon install
```

Keep the two recovery keys where you can reach them without the laptop. When it is gone, bring both files to the admin's machine. They make a new root there; the admin ends the old laptop and invites you to a new one:

```bash {run skip="needs both recovery keys" demo="small-team admin"}
$ nfltr org rotate --recovery-key-file nfltr-recovery.key --root file
$ nfltr machines revoke old-laptop
$ nfltr people invite you@example.com --admin --sign-in dev
$ nfltr people set you@example.com admin
```

You are an admin then, and the root is on the admin's machine. That machine alone holds the root and the issuer now, so prepare again.

A member leaves by themselves, on one of their machines. All of them are out, and a new invite brings the person back:

```bash {run skip="needs a member's machine" demo="small-team member"}
$ nfltr people leave
```

You or an admin remove somebody else, with every machine of theirs:

```bash {run skip="needs an organisation with people" demo="small-team owner"}
$ nfltr people remove cy@example.com
```

## Use it {#use}

### Services and clients {#tcp}

A service in organisation mode admits the organisation's clients its access rules let use it. On the machine `web-1`:

```bash {run skip="needs this machine enrolled in an organisation"}
$ nfltr serve pg --forward localhost:5432
```

or under `nfltr up`:

```yaml
services:
  pg: { tcp: 5432, e2ee: true }
```

A tcp service with end-to-end encryption refuses to start on a machine that is not enrolled.

#### Access rules {#rules}

The access rules are the organisation's: the root signs them and the issuer carries them in its status. A serving machine admits a client only by a rule. An organisation made with the group `all` (the default) starts with one, `all all/*`: every machine of the group uses every service of it (a shell of `nfltr serve ssh --ssh` is the exception: it needs [a rule of its own](#ssh)). Before you add people or machines you trust less, remove it and allow what each needs; with no rule there is no session. On the root's machine, while the issuer runs (`nfltr up`), each change takes one signature:

```bash {run skip="needs the organisation's root and its issuer serving"}
$ nfltr access remove all 'all/*'
$ nfltr access allow ops web-1/pg
$ nfltr access allow ana@example.com web-1/pg
$ nfltr access list
```

Who is a group, a machine or a person (an e-mail address); where is a machine or a group (every machine of it); the service is a name or `*`. `group:NAME`, `machine:NAME` and `person:NAME` say which when a name could be both a group and a machine. A rule may name a machine that is still to come, as `machine:NAME`. Only a machine that joins by a code for that name gets it (`nfltr machines add NAME`): the issuer gives it to no machine that names itself, one that joins by an invite or that a phone pairs. `nfltr access remove` drops a rule the same way; a removed rule stops admitting within 30 seconds when the update is delivered, within 10 minutes if a relay withholds it, and within 1 hour if a relay replays an older status.

A client on an enrolled machine names the service as `<where>/<service>`, where is a machine name or a group of the organisation (machine and group names must differ). Its sessions are end-to-end encrypted in organisation mode with no flag (`"e2ee":true`), and it checks that the certificate is the organisation's for the machine part, not revoked:

```bash {run skip="needs two machines enrolled in an organisation"}
$ printf hello | nfltr pipe web-1/pg
{"event":"open","target":"web-1/pg","session":"s-d20341fa","e2ee":true,"time":"…"}
hello{"event":"close","session":"s-d20341fa","bytes_in":5,"bytes_out":5,"time":"…"}
$ nfltr forward web-1/pg --listen 127.0.0.1:5432
```

So is every `connect:` mapping of its `nfltr up`:

```yaml
connect:
  pg: { target: web-1/pg, listen: "127.0.0.1:5432" }
```

A client no access rule lets use the service, revoked or expired, is refused in the TLS handshake with exit 10 (`e2ee_client_refused`). The [connect sidecar guide](/docs/guides/your-software-in-customer-networks) shows mappings in a larger setup.

### Time-limited access: grants {#grants}

A grant lets one person or machine use one service for a time, approved by a person the root named for that service. With nobody named, you, the owner, approve on the root's machine: the first `nfltr access approve` there names you. To name others, on the root's machine (one passphrase):

```bash {run skip="needs the organisation's root and its issuer serving"}
$ nfltr access approvers web-1/pg alice@example.com
```

On the requester's machine, ask; on an approver's machine, see the request and approve or deny it (deny is final). `approve` first prints the request from the organisation's signed status (who, where, the service, the duration, the reason) and asks `Approve? [y/N]` on the terminal: nothing is signed without a y (`--yes` for scripts). The approver's machine key signs the whole request, and the issuer refuses an approver the root did not name and a person approving their own request:

```bash {run skip="needs machines enrolled in an organisation"}
$ nfltr access request web-1/pg --for 4h --reason INC-1234
$ nfltr access grants                # on alice's machine
$ nfltr access approve r-…           # or: nfltr access deny r-…
$ nfltr access grants                # back on yours, once approved: fetches the grant
```

Running `nfltr access approve r-…` again is safe. It is at-least-once: a run stopped after it sent the grant and before this machine recorded it sends the grant a second time (a re-run after a finished run sends none). The duplicate is harmless: the issuer answers a request once (a second approval is refused as answered already, and the re-run reports the grant it made), and a direct grant is keyed by its request id, so the requester's machine presents one grant, of that id's one serial, and one `nfltr access revoke r-…` ends both. Then run `nfltr access grants` to see the grant.

An approver approves on one machine: the one the root's invite enrolled for them (an admin: a machine the root made an admin's), or with a [passkey](#passkey). A machine added from another machine (`nfltr machines add`: a server, a second laptop) approves nothing, whoever enrolled it, unless its code named that power (`--may approve`), so a server the owner enrolled does not answer for the owner; `nfltr access approve` there is refused and names where to approve. An approval counts while the certificate of the machine that signed it is valid, and a machine's certificate lives a day: a request for longer is granted until that certificate's end, and `approve` says when. The cap limits what a stolen approver machine can cost: once you revoke it, nothing it approved outlives its last certificate, a day at most, even on a machine that has not heard of the revoke. For a member's longer grant, approve with a [passkey](#passkey): it lasts the whole time asked. A vendor's request takes no passkey: ask and approve again.

The issuer signs a grant certificate for the requester's key until the end of the duration (at most 168h), or the end the approval names when that is earlier (a day at most when a machine approved it, as another organisation's request always is). `nfltr access grants` on the requester's machine fetches it; from then its sessions to that service present it, and the serving machine admits by it and ends the session when it ends. `nfltr access revoke <grant>` (an approver of the service, or its holder) puts it on the issuer's next revocation list, and serving machines end its sessions when they take that list; `nfltr access revoke <request>` does the same for every grant of that request and stops the issuer granting it. Revoking a machine (`nfltr machines revoke`) or removing a person revokes their grants too.

A serving machine admits a grant only for what was asked. The approval carries the request as the requester's machine signed it, and the serving machine checks both: the same person (or, for a vendor's engineer who asked with `--group`, the vendor's group), the same machine and service, and an end no later than the request's own (asked, open for a day, then its duration). Neither an approver nor the issuer can widen or lengthen it.

#### Ways to approve {#ways-to-approve}

An access request is approved in one of three ways, each only by a person the root named for the service (an admin's own machine also approves a member's request):

| approve with | what the approver does | a member's request | a request from another organisation (a vendor's engineer) |
|---|---|---|---|
| `nfltr access approve` on the approver's machine | answers `Approve? [y/N]` in the terminal; that machine's key signs, with no Touch ID prompt | yes | yes |
| the approvals page, with a [passkey](#passkey) | taps Approve, then Face ID, Touch ID or the PIN | yes | no |
| the [nfltr Android app](/docs/guides/android-app#approve) | taps Approve, then the phone's fingerprint or screen lock | yes | no |

A vendor's request names its people as the vendor's own member log does, so the terminal never leads with that. It shows the vendor's organisation id, which your machine checks, then the vendor's words as a claim in quotes: `organisation o-..., which this machine has no name for (claims: "person:eng@vendor.example")`. Check the id with the people you expect, then give the organisation a name of your own as you approve: `nfltr access approve REQUEST --vendor-name "Acme support"`. That machine keeps the name for that organisation's log and leads with it on its later requests and grants: `Acme support (your name for organisation o-...; claims: "...")`. A name is one organisation's: a second organisation cannot take it.

Approve a vendor's request in the terminal. The page and the app list it with that command in place of Approve, and your issuer refuses an approval sent from either. Denying a vendor's request and revoking its grant work in all three.

#### Approve, deny and revoke with a passkey {#passkey}

An approver can also answer a member's request from a phone, with a passkey (Face ID or Touch ID) instead of their machine. The approvals page is served from your own domain, never from nfltr.xyz: a member machine of your organisation serves it on a loopback address, and you put your own TLS and domain in front of it (a reverse proxy, or your usual ingress):

```yaml
# nfltr.yaml on a member machine (nfltr up)
approvals: 127.0.0.1:7802
```

The page lists the open requests and the grants in force only to a phone whose passkey the root enrolled: at enrolment the serving machine gives the phone's page a read token (it keeps only its hash), and it answers the list only to that token while the passkey is an approver key. A passkey you remove with `--remove-key` reads nothing more. The token belongs to the machine that serves the page: if you move the page to another machine, or that machine loses its organisation directory, enrol the phone again. The page signs nothing by itself.

Enrol a person's passkey on the root's machine. The command prints a one-time link; the person opens it on their phone and creates the passkey; the phone and the command then show the same fingerprint, and the root signs once you confirm it (one passphrase):

```sh
$ nfltr access approvers --enrol alice@example.com --origin https://approve.example.com
$ nfltr access approvers --remove-key 3f9a… --lost   # its key id; --replaced when a new phone took over; removing the person removes all theirs
```

A key answers only for the services it is enrolled for. Name them with `--scope WHERE/SERVICE` (repeat it for more; each one the person approves, or the command refuses before printing a link). Without `--scope` the key answers for the one service the person approves; when they approve none or several, the command refuses before printing a link and names the command to run (with a `--scope` for each service they approve). A service the person approves later is not added to an enrolled key. The issuer and every serving machine refuse that key's acts on any other service, and the refusal names the command to run. The nfltr Android app's approver key is enrolled the same way, with the same link opened in the app:

```sh
$ nfltr access approvers --enrol alice@example.com --origin https://approve.example.com --scope db-1/ssh
```

On the page, one tap on Approve, Deny or Revoke and the passkey's prompt signs that act. The issuer and every serving machine take it only from a person who could make it with their machine: an approver the root named for the service (a revoke: also the grant's holder); a passkey is never an admin. The signature names the act itself, the page's origin and your domain, and needs the person's Face ID or PIN each time; an act signed on another origin is refused, a replayed act changes nothing, and a removed passkey signs nothing that is taken. The page says an act took effect only once your issuer answered; while the issuer is unreachable it says it is waiting. The passkey never joins a machine or signs in, and the phone's browser remembers which passkey is its own: clear its site data and you enrol again.

### Pass access on {#pass-on}

Somebody who may use a service can let a colleague, or one command, use it for a while, without asking anybody. The root allows that per rule, and by default nobody may:

```bash {run skip="needs the organisation's root and its issuer serving" demo="pass-on home"}
$ nfltr access allow ana@example.com db-1/pg --pass-on 1
```

`1` means that Ana may pass it on and whoever she gives it to may not. With `2` or `3` it can go on that many times in a row. `--pass-on 0` ends it, and with it every pass given on that rule.

**To a colleague.** Ana names the service and the colleague's machine, or the colleague's address when they have one machine. nfltr prints one line, which she sends any way she likes:

```bash {run skip="needs machines enrolled in an organisation" demo="pass-on ana-laptop"}
$ nfltr access pass db-1/pg ben-laptop --until fri
ben-laptop may use db-1/pg until Fri 1 Jan 18:00. It cannot pass it on.
Send ben@example.com this line; it works on ben-laptop only, and shows its reader who may use what:
  nfltr access take nfltr-pass1.eyJ…
End it: nfltr access revoke p-7f3a…
```

On `ben-laptop`, Ben runs it:

```bash {run skip="needs machines enrolled in an organisation" demo="pass-on ben-laptop"}
$ nfltr access take <the pass>
ana@example.com lets you use db-1/pg until Fri 1 Jan 18:00.
Try it: nfltr pipe db-1/pg
```

From then on every command on `ben-laptop` reaches the service: `nfltr pipe`, `nfltr forward`, `nfltr ssh` and the others. Nobody else can use the line, because the session also needs the key of `ben-laptop`. It is not a secret, but it does show who may use which service, so send it where that may be read.

A pass lasts two hours unless you say more (`--for 8h`, `--until 18:00`, `--until fri`), 7 days at most, and never longer than Ana's own access. For SSH, a pass lets Ben reach the server, which then asks for his SSH key as any server does: the shell that needs no key goes only to whom a rule names.

**To a command.** An agent or a script gets the service for one run:

```bash {run skip="needs machines enrolled in an organisation" demo="pass-on ana-laptop"}
$ nfltr access pass db-1/pg --for 2h -- ./nightly-report
nightly-report may use db-1/pg at $NFLTR_DB_1_PG until 16:10 or until it ends.
```

nfltr opens a port on this machine, puts its address (`127.0.0.1:PORT`) in the variable and starts the command. The key for the run is made on the spot and stays inside the nfltr process: it is in no file, no variable and no argument, so the command cannot leak it. When the command ends, the pass ends, and nfltr exits as the command did. If nfltr is killed, the port and the key are gone at once, and what is left of the pass ends at the time you gave (`--for`). A run lasts 24 hours at most.

- Other programs on this computer can reach the port while the command runs, as with `nfltr forward`.
- A command that runs as you can read your own nfltr key, and use what you may use. To hold an agent to the one service, run it as another user or in a container that reaches the port only.

#### To somebody of another organisation {#pass-on-outside}

A vendor's engineer can get the service the same way. The root allows that in a word of its own, since the rule above lets the access go to colleagues only:

```bash {run skip="needs the organisation's root and its issuer serving"}
$ nfltr access allow ana@example.com crm/web --pass-on 2 --outside
```

Your organisation does not know the engineer's key, so it comes first. The engineer prints it and sends it to Ana. She calls the engineer on a number she already has, and they compare a code:

```bash {run skip="needs two organisations on one relay"}
eng$ nfltr access key
Send this line to the person of another organisation who lets you in. Nothing in it is secret:
  nfltr-key1.eyJ…
It says that this machine's key is of eng@vendor.example, organisation "vendor" (o-7k2m…). For them that is only your word, so they ask you by phone for this code:
  RYLA-BYGT-GFEZ-DWIB

ana$ nfltr access pass crm/web nfltr-key1.eyJ… --for 4h --more 1
This key says it is of "eng@vendor.example" of organisation o-7k2m…, which calls itself "vendor". Both names are their own word.
Call them on a number you know. On their machine nfltr access key shows this code:
  RYLA-BYGT-GFEZ-DWIB
Did they read you the same code? [y/N] y
"eng@vendor.example" of organisation o-7k2m… may use crm/web until 18:10. They may pass it on once, to a colleague of their organisation. The audit records every session.
Send them this line; it works on that machine only, and shows its reader who may use what:
  nfltr access take nfltr-pass1.eyJ…
End it: nfltr access revoke p-54a4…

eng$ nfltr access take nfltr-pass1.eyJ…
eng$ nfltr pipe --org <your organisation id> crm/web
```

- The code is the only proof of who the engineer is. Whoever changes the line on its way changes the code. A script gives the code it was told with `--code`.
- The engineer names your organisation each time (`--org`; `nfltr access take` prints the command). A name without it is always a machine of their own organisation.
- With `--more 1` the engineer lets a colleague in: `nfltr access pass --org <your organisation id> crm/web fay-laptop`. It stays inside their organisation, and ends with the certificate the engineer's machine has at that moment, a day at most.
- Ana's `nfltr access` lists the engineer. The colleague is in `nfltr access log`, with everybody the session stands on; the names are their organisation's word, and its id beside them is checked.
- It ends as any other pass does, and also when the vendor removes the engineer or replaces its root. The engineer ends the colleague's with `nfltr access revoke`, through your issuer: if that is off, only Ana or an admin can end it at once.
- Your issuer has to run when Ana gives the pass, since the relay lets the vendor's machine through by the issuer's list.
- Such a session stays on the relay, encrypted end to end between the two machines.
- A machine that the relay renewed while its organisation's issuer was off cannot be checked by another organisation. It is refused, and the message says so.

**A pass or a grant for a vendor?** Take a pass when somebody who uses the service lets the engineer in on their own word. Take a [grant](#grants) when an approver has to decide each time, or when nobody may pass the service on. A grant is for one person and is never passed on.

**See and end them.** `nfltr access` lists the passes this machine gave and took, until when they last and how to end each. `nfltr access revoke p-7f3a…` ends one you gave (the first characters are enough), with everything that was passed on from it. A running session ends too, also a direct one. An admin ends anybody's by its whole name.

A pass also ends by itself:

- when its time is over;
- when Ana may no longer use the service, or leaves the organisation, or her machine is revoked;
- when the certificate of Ana's machine ends: a day at most after the machine was last on, or when her sign-in ended. The pass works again once her machine has renewed it;
- on a serving machine that hears nothing from the organisation: after an hour at most.

One limit stays. If the relay hides a revoke from the serving machine and from the issuer, that pass runs to its written end, 7 days at most.

`nfltr access log` names everybody a session stands on: `by pass p-7f3a… by person:ana@example.com for person:ben@example.com`, and for a command its name in quotes (`--name` sets it).

Passing on needs v2.1.147 on Ana's and Ben's machines and on the one that serves; to another organisation, v2.1.148 on those and on your issuer's machine. An older serving machine goes on admitting Ana by her rule and refuses the pass; Ben then reads that it needs `nfltr update`. An older issuer does not list ended passes, and `nfltr access revoke` says so.

### Services by name {#services}

A service several machines run is published under a group and dialled by its name, `<group>/<service>`. Every instance runs the same file, with `publish:` naming a group its certificate holds:

```yaml
agent: pg
services:
  pg: { tcp: 5432, e2ee: true, publish: db }   # nfltr access allow app db/pg
```

A client of the organisation dials the name; the relay picks an online instance for each session, at random among those whose service is up, and the client checks that the certificate holds group `db` and that the session names the service `pg`, never which machine:

```bash {run skip="needs machines enrolled in an organisation"}
$ nfltr services
NAME   LOCAL                                             KIND  E2EE  DIRECT  INSTANCES  UP
db/pg  pg.db.o-dg4lusupegx2eytlh7m6xcccmi.nfltr.internal  tcp   e2ee  -       2          2
$ nfltr forward db/pg --listen 127.0.0.1:5432
```

Each connection of a `target: db/pg` mapping is its own pick, so a mapping never stays on a machine that went away; an instance the client refuses is skipped and another tried until `--open-timeout`. `nfltr services db/pg` lists the instances, `--watch` follows them. To reach one machine, dial it as `<machine>/pg`. The [connect sidecar guide](/docs/guides/your-software-in-customer-networks) shows mappings in a larger setup.

### Direct paths {#direct}

An organisation-mode session can leave the relay and run straight between the two machines over UDP, under the same end-to-end TLS, falling back to the relay when that path dies. Direct paths are on by default in organisation mode: the punch tries every candidate (LAN, observed or peer-reflexive, port-mapped), and the session stays relayed only when no direct path works (symmetric NAT on both sides, UDP blocked, a multi-relay organisation without cross-relay address discovery, or `off` at the other end). Among working paths a LAN path is preferred, then the lowest handshake round trip. Each end learns the other's public and LAN addresses. `off` is the only opt-out and hides the machine's addresses from its peers: `direct: false` on a service or mapping, or `--direct=off` on `nfltr pipe` and `forward`. The flags are in the [CLI reference](/docs/cli#nfltr-pipe).

### Plain on purpose {#plain}

`--plain` (on `nfltr pipe` and `forward`) or `plain: true` (on a mapping) reaches a service that is not end-to-end encrypted, for that call or mapping only. There is no setting that turns it on for a whole machine, and nothing the relay says changes the mode. An enrolled machine that dials a plain service without `--plain` gets exit 7, and the message names `--plain`. A machine that is not enrolled opens plain sessions, and an organisation-mode service refuses them (exit 4).

### Who called: identity to the app {#identity}

An organisation-mode service can tell the app behind it who opened each session, so an internal tool needs no login of its own. `identity: http` on a service whose target speaks HTTP/1:

```yaml
agent: crm
identity_jwks: 10.0.0.2:9180   # only for an app on another host (below)
services:
  web: { tcp: 8080, e2ee: true, identity: http }
```

Every request reaches the app with these headers, taken from the certificate the client's session was admitted with. Before setting them, nfltr deletes every header the client sent whose name starts with `Nfltr-` or `X-Nfltr-`, in any case and also spelled with underscores (`Nfltr_Person`), so a client cannot make one up:

| header | value |
|---|---|
| `Nfltr-Machine` | the calling machine's name (`bob-mac`) |
| `Nfltr-Person` | the person the machine's certificate names (`bob@example.com`); absent for a machine enrolled for no person |
| `Nfltr-Groups` | the machine's groups, comma-separated (`support,dev`) |
| `Nfltr-Service` | the service's name (`web`) |
| `Nfltr-Foreign` | `1` for a caller of another organisation, let in by a grant or a pass; absent for your own members |
| `Nfltr-Assertion` | the same, signed (below) |

With `Nfltr-Foreign`, the machine, person and groups are names that the other organisation chose. They may be the same as your own members', so do not treat the caller as one of them.

The app can trust these headers only if nothing but nfltr reaches it: bind it to `127.0.0.1` or a unix socket (`forward: "unix:/run/crm.sock"`). Anyone who reaches an app listening on a network address can send these headers themselves.

**An app on another host** (`forward: 10.0.0.5:8080`) checks `Nfltr-Assertion` instead: a JWT signed with this machine's organisation key (`alg` `EdDSA`, Ed25519), with `iss` this machine's name, `aud` the service's name, `sub` the person (or the calling machine when there is none), `machine`, `person`, `groups`, `foreign` (`true`, as `Nfltr-Foreign`), `iat`, and `exp` one minute after `iat`. Each assertion also has a `jti`, random for each request. `identity_jwks:` serves the key set at `/.well-known/nfltr/jwks.json`: over plain HTTP when its address is a loopback one (`127.0.0.1:9180`), and over HTTPS only on any other address, with the machine's organisation certificate. Fetch it from `https://<identity_jwks>/.well-known/nfltr/jwks.json`, trusting only the organisation's root (`root.pem` in the machine's `org/machine` directory) and with the server name `<machine>.<organisation id>.internal`. Over plain HTTP across a network, anyone on the path could hand your app a key of their own and then sign assertions it would take. The machine's key changes when its certificate renews, so fetch the set again when an assertion names a `kid` you do not have (JWT libraries that take a JWKS URL do this). Check that `aud` is your own service, so an assertion made for another service of the machine is refused. Keep the `jti` of each assertion you take until its `exp`, and refuse one you already took: a copy of a request's assertion is then useless within its minute.

**A tcp app** that reads the PROXY protocol: `identity: proxy-v2`. Before the session's first byte the app reads a PROXY protocol v2 header with command `LOCAL` and no addresses, and the TLVs `0xE0` machine, `0xE1` person, `0xE2` groups (comma-separated) and `0xE3` service, each UTF-8. A caller of another organisation, let in by a grant or a pass, also has the TLV `0xE4` (`1`): its machine, person and groups are names that organisation chose, and may be the same as your own members', so do not treat it as one of them. No client address is sent: the address the relay reports is not proof of who called.

`identity:` needs organisation mode (`e2ee: true` on a machine enrolled in the organisation); on any other service, and on a `udp:` service, `nfltr up` refuses to start and names the key.

### SSH with nfltr serve ssh {#ssh}

`nfltr serve ssh --ssh` on an enrolled machine presents an SSH host certificate for its name, signed by the issuer and renewed with the machine's certificate. On an enrolled client, `nfltr ssh` to the machine:

```bash {run skip="needs two machines enrolled in an organisation"}
$ nfltr ssh web-1/ssh -- 'echo hello from $(hostname)'
hello from web-1
```

`nfltr ssh` trusts the organisation's host certificates itself, from this machine's own organisation files, never from the relay. It runs ssh with `HostKeyAlias <name>.<org id>.internal` and `StrictHostKeyChecking yes`, so ssh accepts only a certificate for that name and never offers to trust a new key, and with `RevokedHostKeys`, the OpenSSH key revocation list the machine keeps of the CRL, so ssh refuses a revoked machine as soon as the CRL reaches the client, like every other organisation path. `nfltr serve ssh --ssh` serves in organisation mode, so its ProxyCommand (`nfltr pipe`) opens an organisation session: the serving machine admits the client only by an access rule before any SSH byte, and SSH runs inside, checking the host certificate itself. A shell needs a rule that names the machine and the service (`nfltr access allow laptop web-1/ssh`) or a key in `web-1`'s `authorized_keys`: the first rule, `all all/*`, opens the service and gives no shell. `web-1/ssh` is the service `ssh` on the machine `web-1`; plain `ssh` reaches it through a `~/.ssh/config` entry with `ProxyCommand nfltr pipe web-1/ssh`, without that trust in the organisation's host certificates. The [SSH tutorial](/docs/guides/ssh-behind-nat) walks through it step by step.

### Machine ids by name {#resolve}

A program that keys its own state by machine (an access list, a key it accepts) asks the relay for the machine id behind a name of the account, with a machine's certificate (`C` as in the [HTTP API examples](/docs/guides/api-examples#authentication)):

```bash
curl -s "https://nfltr.xyz/api/v1/machines/resolve?name=web-1" "${C[@]}"
```

```json
{"id":"…","name":"web-1"}
```

Without `name`, the answer is the calling machine's own id. A name the account does not have answers `404`. The route is in the relay's OpenAPI document (`MachinesService`).

## Manage it {#manage}

### Keep it in one file {#file}

`nfltr org export` writes the organisation as one YAML file: its people with their roles and groups, the groups of other machines, the access rules with how far they may be passed on, who approves requests, and how many machines a member may have. Keep it in git, change it there, and make the change on the owner's machine:

```bash {run skip="needs an organisation, its root and its issuer serving"}
$ nfltr org export > organisation.yaml
$ nfltr org diff organisation.yaml
To apply:
  invite cy@example.com as a member, their machines in group staff
  let group staff use db-1/reports
Next: nfltr org apply organisation.yaml, on the owner's machine
$ nfltr org apply organisation.yaml
```

`export` and `diff` run on any machine of the organisation and change nothing. `diff` exits 0 when the two are the same, 1 when they differ and 2 when the file or the organisation could not be read. `apply` shows the same words, asks once at the terminal and signs everything under one passphrase or Touch ID. If somebody else changed the organisation meanwhile, it signs nothing, shows the new differences and asks again. An admin's own machine can apply the removal of members, as with `nfltr people remove`; everything else needs the owner's.

- **A new person** gets an invite, which `apply` prints once for you to send. With several sign-in rules, `--sign-in RULE` says which one it is for. Until they join, `diff` lists them as not joined yet, which is no difference. A machine in the file that has not joined is listed the same way, with the command that prints its code.
- **What the file leaves out stays.** `diff` lists it. `nfltr org apply --prune` removes the people, invites, rules and approvers that the file leaves out, after you type what goes, such as `remove ben@example.com`. A machine is never removed this way: `nfltr machines revoke` ends one.
- **A machine whose groups are not settled** is named by all three commands: its groups differ in the issuer's records and in the member log, which an older version could leave. `apply` changes nothing about that machine. [`nfltr machines move`](#machine-groups) on the root's machine ends it.
- **Who is an admin** changes only after you type that person's address. A file that leaves the organisation without an admin it has now is refused, and so is one that removes the person whose machine applies it.
- **The file is read strictly.** An unknown field, a field given twice or an empty list where it could be misread is refused with its line number.

A CI job can check the file with `nfltr org diff --check organisation.yaml`. That reads the file alone, so the job needs no key and no machine of the organisation. No CI job can apply it: `apply` needs a person at a terminal, and has no flag that answers for them.

Keys, codes, invites, passes, grants and your sign-in rules are not in the file.

### Monthly: renew the issuer {#renew}

The issuer's certificate lasts 30 days. Once a month, on the issuer's machine:

```bash {run skip="types a passphrase at a terminal prompt"}
$ nfltr org issuer renew
Passphrase of the organisation root, to renew the issuer (30 days) and checkpoint the audit log:
issuer renewed: groups ci,db,web, until 2026-12-11T17:21:32Z; log checkpoint c5f0fbb6…
```

Two signatures under one passphrase: the new issuer certificate, and a checkpoint of the audit log signed by the root. `nfltr org status` shows the days left.

`--groups` changes the policy: name every group the issuer should give out, the ones it has too (`nfltr org issuer renew --groups web,db,ci,labs` adds `labs`). The issuer's machine adds machines to a new group as soon as renew returns (`nfltr machines add NAME --group labs`). The organisation's other machines can once the issuer's service has published the renewal, within 10 seconds while it runs; until then they refuse the group and name both commands.

After a [move](#move) the root is on another machine than the issuer. The issuer asks, the root's machine answers (the same two signatures, checked against the issuer it knows and the last certificate it signed for it), the issuer installs:

```bash {run skip="needs an organisation moved to another machine"}
$ nfltr org issuer renew --request-out req.json          # on the issuer's machine
$ nfltr org issuer sign --request req.json --answer-out ans.json   # on the root's machine
$ nfltr org issuer renew --answer ans.json               # on the issuer's machine
issuer renewed: groups ci,db,web, until 2027-01-10T17:21:32Z; log checkpoint 4b1d93e0…
```

Each takes `-` for stdin or stdout, so ssh can carry them. The issuer installs only an answer for its own key and log.

`nfltr org issuer sign` says what changed: `nothing changed since the newest certificate of it on record here, 2026-12-03`. A request for a group that certificate does not name is refused before the passphrase, and the refusal names the new group and the command that signs it (`--groups` with every group). Run that command only if you added the group.

### Revoke a machine {#revoke}

```bash {run skip="needs an organisation made with nfltr org init" demo="revoke home"}
$ nfltr machines revoke db-1
revoked db-1:
  relay credential: ends with the organisation's new status (your own relay keeps no machine list)
  organisation certificate db-1: revoked, in the issuer's new CRL: members end its sessions within seconds when the relay delivers the CRL, …
  grants of db-1: revoked with it
```

Every unexpired certificate of the name goes into a new CRL, and the name can never renew. The issuer publishes the CRL within 10 seconds. Every machine holding a session with `db-1` ends it when the CRL reaches it, and new sessions are refused (exit 10):

- within seconds through the relay's push;
- within 10 minutes if the relay withholds the push: each machine also reads the CRL afresh every 10 minutes;
- within 1 hour if the relay replays an older status: a machine's access rules end 60 minutes after the issuer signed them, and it then admits no one by a rule until it holds a newer status (clients from v2.1.104; earlier clients up to 24 hours);
- also within 1 hour for a removed access rule of a machine the relay renews, if the relay keeps back what you signed: the relay's stamp names the newest version you signed, and a machine that does not hold it admits no machine the relay renewed until it does. One limit remains. A relay that signs a false stamp, naming the version before, can keep the removed rule working until the machine sees the next [checkpoint](#checkpoint), which names the new version: up to 3 days, and up to 7 if it keeps that back as well. A revoked machine is not affected: the list above ends it.

### Move a machine to other groups {#machine-groups}

On the root's machine, with one Touch ID or the passphrase:

```bash {run skip="needs an organisation with another machine"}
$ nfltr machines move web-1 --group db
moved web-1 to groups db; it renews into them by itself. Next: nfltr access list shows what they may use
```

The groups you name are all that the machine has from then on, so name those it keeps too. Its certificate from before is refused as soon as the other machines hold the new list of revoked certificates. A move that somebody asked for on the dashboard is the same act: `nfltr access approve` shows it, and you approve it there.

`nfltr org status` on the issuer's machine says so when a machine is in other groups in the issuer's records than in the member log. A move approved from the dashboard before v2.1.152 left that. nfltr does not guess which is right, and the machine gets no new certificate until you name its groups with the command above.

### What a checkpoint adds {#checkpoint}

The issuer passes on your access rules, and the relay passes on the version of rules and members. Each also says itself that what it passes on is the newest, so either could keep back a rule you removed. A checkpoint does not depend on their word: an admin's machine signs one every 3 days, and it names the number of the newest rules and version signed by the root.

- A machine shown a checkpoint keeps the numbers on disk. From then on it lets nobody in by older rules or an older member list, also after a restart.
- A checkpoint lasts 7 days. A machine that is shown no new one stops letting anybody in, so keeping it back gains at most 7 days.
- **What it cannot do:** between your change and the next checkpoint, a relay or an issuer that lies can keep a machine on the older rules. That is up to 7 days, and nothing on that machine shows it until the checkpoint arrives.

Afterwards you can see it. The machine logs a warning that names both numbers, and `nfltr org status` there names the newest it was shown and exits 1 while it holds an older one. On the issuer's machine `nfltr org status` compares what the checkpoint names with what is in force. If they differ after a change, it says until when a machine could be kept on the older rules:

```text
checkpoint names access rules 1; in force: access rules 2. The next checkpoint names those; until a machine has it, at most until 2026-11-18T17:15:54Z, a relay or an issuer that lies can keep that machine on the older ones
```

A machine whose CRL is past its 24-hour life admits no one under the issuer.

A service can also bound its sessions by the CRL's age: `fresh: 2h` on an organisation-mode service of `nfltr up` (`pg: { tcp: 5432, e2ee: true, fresh: 2h }`) refuses new sessions and cuts open ones once the CRL its machine holds was signed 2 hours ago, and admits again when a newer one arrives. It takes 2h to 24h: the issuer re-signs every hour and a machine may read the relay's copy up to 15 minutes later, so a shorter bound would cut sessions while everything is up. Without it nothing changes. Other services of the machine keep their sessions; an issuer outage longer than the bound stops that service.

The name is never used again. To bring the machine back:

- **A person's laptop:** run `nfltr people invite` with the same address. The person joins with the new invite, on that laptop or a new one, and keeps their role and what they may use. This works once none of their machines is left; while one is, the person runs `nfltr machines add` on it.
- **A server, or a machine of yours:** enrol it under a new name with a new code (`nfltr machines add`).

### Following revocations {#revoked}

A machine removed from the relay account (`nfltr machines revoke`, or the dashboard) is refused by the relay at once. A program that keeps per-machine state of its own (keys it accepts, sessions it holds) follows the account's revoked machines, with a machine's certificate:

```bash
curl -s https://nfltr.xyz/api/v1/machines/revoked "${C[@]}"
```

```json
{"revoked":[{"id":"…","until":1795669955}],"cursor":"…"}
```

The list only grows while a revocation is in force; `until` is the Unix time the relay's refusal lasts to. With the answer's `cursor` and `wait_ms` (at most 25000), the call is a long-poll: it answers the new list as soon as a revocation reaches the relay, or, when the wait ends with none, only the same cursor. A cursor the relay does not know (after a restart) answers the list at once. This is the relay account's revocation; the organisation half of the same `nfltr machines revoke` travels in its CRL, above.

### Someone leaves {#leaving}

- **A member who leaves by themselves:** `nfltr people leave` on one of their machines. It removes their other machines first and that one last, and finishes when it is run again after a stop. `nfltr people list` then says `left on` and the day, and a new invite brings them back. An admin is made a member first (`nfltr people set <email> member`). It is refused, before anything changes, while a phone or a passkey of theirs approves access or a code somebody else made for them is open: remove them instead. If such a code is made while they leave, the last machine stays and says so.
- **A person you invited:** `nfltr people remove <email>` ([above](#people-manage)). It ends their machines, invites and grants in one act.
- **A machine added by code:** `nfltr machines revoke <name>`. One act revokes the machine's relay credential and, run on a machine of the organisation, its organisation certificate. `nfltr logout` on the machine itself removes its keys there but does not revoke it, so revoke its name too.
- **Someone who could reach the issuer's machine or the root:** rotate the root as below.
- **A vendor:** `nfltr access revoke <grant>` ends its access now; an invite that is still valid lets it only ask again, and `nfltr access approvers <machine>/<service>` with no name leaves nobody who can approve.

### Sign out on the issuer's machine, and in again {#sign-out}

`nfltr logout` on the machine that keeps the organisation, also when it is your only one, stops the organisation and keeps it. It asks one question first:

```bash {run skip="needs an organisation made with nfltr org init"}
$ nfltr logout
Signing out stops your links and your inbox for others until you sign in again.
Your organisation and its keys stay on this computer; nfltr login goes on with it.
Sign out? [y/N]
```

When other people or machines are in the organisation, the question names them. While you are signed out, no new machine joins, renewals and removals wait, and within an hour the machines stop admitting each other, because the hourly status of the rules is not signed. To have the organisation go on without this machine, [move the issuer](#move) instead. In a script, `nfltr logout --yes` answers the question.

`nfltr login` with the same account goes on with it: the same organisation, members, grants and links. A machine whose certificate ran out meanwhile gets in again by itself, up to 90 days after. If you were signed out for more than 30 days, the sign-in may ask for `nfltr org issuer renew`, which needs the root.

The root and the issuer's key stay where they were made, as locked as before: a file root needs its passphrase, and an Enclave root this Mac. The issuer's directory (`org` in the config directory) is called `org.signed-out` meanwhile, and nothing of nfltr serves or signs from it. Do not delete it: it is the organisation. Somebody who signs in with another account is told whose organisation lies there and is signed out again, and it stays as it was.

On a relay you run, the account is its first machine. `nfltr logout` prints the two commands for the relay: first make a code in the same account (`nfltr relay machines code --data-dir <dir> --name <name> --account <account>`), then revoke the old enrolment, since an account with no machine gets no code. A few seconds later `nfltr login --code-file` with that code goes on with the organisation.

### Close the organisation {#close}

To keep the organisation and give up only this machine, [move the issuer](#move) first. No command ends an organisation: `nfltr logout` on the machine that serves the issuer only [stops it](#sign-out). To retire one, remove each person (`nfltr people remove`), revoke each other machine (`nfltr machines revoke`) and check with `nfltr org status` that only this machine is `live`. Then, on the issuer's machine, `nfltr daemon uninstall` stops it and nothing is admitted from then on. Keep or destroy its config directory and the recovery key files as your own rules on keys say. The relay account stays that organisation's: a new organisation needs another account.

### A lost or stolen root: rotate {#rotate}

If the root (the Mac, or a copy of the root file and its passphrase) is lost or stolen, make a new one with both recovery keys on the issuer's machine:

```bash {run skip="types a passphrase at a terminal prompt twice" demo="root home"}
$ nfltr org rotate --recovery-key-file /Volumes/USB-A/recovery.key --recovery-key-file /Volumes/USB-B/recovery.key.2
rotated: root sha256:e318… (file "org-20261111T172109"), certified by both recovery keys; a new issuer. Machines renew into it on their next contact.
…
Send /home/you/.config/nfltr/org/rotation.json to the organisations that work with this one (its vendors and customers), by hand: a relay can keep the rotation from them, and nfltr org partner FILE on their machines takes the file with no relay.
```

When the `.2` file lies beside the first one, naming the first is enough. A recovery key that you keep on paper as 24 words works too: type the words into a file and name that. An organisation made before v2.1.146 takes the first recovery key alone, as before, until you [replace a recovery key](#recovery-key) or rotate with both.

The new root is of the same kind (a file root asks for a new passphrase, twice; an Enclave root on a machine without an Enclave becomes a file root), and certifies a new issuer. Touch ID asks once for all its signatures. Each machine checks the change by itself, against the member log it holds: it takes the new root only when both recovery keys signed it there, ends sessions under the old root and renews into the new issuer once the rotation reaches it. Revoked names stay out. The access rules carry over: the new root signs the ones the old root signed again in the same act, so sessions are admitted under the new root as before. Approved grants do not: each ends with the old issuer, and the person asks again. A relay can delay a rotation by withholding it, so a machine stays on the old root until the rotation reaches it, or until it lets nobody in for want of a [checkpoint](#checkpoint), 7 days at most.

### A lost or stolen recovery key: replace it {#recovery-key}

Do this when you no longer have one of the two recovery keys, or when somebody else may have seen it. On the machine with the root, name the recovery key you still have:

```bash {run skip="asks a question and a passphrase at the terminal" demo="root home"}
$ nfltr org recovery-key --keep /Volumes/USB-A/recovery.key
Recovery key 2 of the organisation, 00e27da1…, is replaced by a new one, written to /home/you/nfltr-recovery/nfltr-recovery.key.2. The key in /Volumes/USB-A/recovery.key stays: it and the root sign the change. The old key signs nothing from then on. Go on? [y/N] y
recovery key 2 is replaced: 91c0f7aa… in place of 00e27da1….
The new key is in /home/you/nfltr-recovery/nfltr-recovery.key.2: move it offline now, to another place than the other recovery key. Whoever holds two of the root and the two recovery keys has the organisation.
When both recovery keys are in a safe place off this machine, run nfltr org init and say so. nfltr status and the dashboard remind you until then.
Next: nfltr org status here and on a member machine shows the new key and its date.
…
```

That is all: the machines take the change by themselves. Your answer that both keys are in a safe place was for the keys of before, so nfltr asks you again. If the command stops half way, run it again and it finishes. Which key to replace, and how:

<table>
  <tr><th>What happened</th><th>What to do</th></tr>
  <tr><td>One recovery key is lost or stolen</td><td><code>nfltr org recovery-key --keep FILE</code>, where <code>FILE</code> is the other one</td></tr>
  <tr><td>The root is lost or stolen</td><td><a href="#rotate"><code>nfltr org rotate</code></a> with both recovery keys</td></tr>
  <tr><td>One recovery key and the root are stolen, and you still have all three</td><td><code>nfltr org rotate</code> with both recovery keys at once, then <code>nfltr org recovery-key --keep FILE</code>. Be quick: the thief can replace the recovery key they do not have, and whoever comes first wins</td></tr>
  <tr><td>Two of the three are lost</td><td>Nothing brings the third back: make a new organisation. One key alone is not enough, for you or for a thief</td></tr>
</table>

`nfltr org status` on every machine lists both recovery keys, and for one that was replaced the date and the key it replaced. If you see a change you did not make, somebody holds two of your three keys.

If you replaced the first recovery key, join codes and invites you made before name the old one and are refused with `Ask for a new code`: make them again.

**An organisation made before v2.1.146.** There one recovery key alone makes a new root, so a thief of one key can take the organisation. The first time you replace a recovery key, or rotate with both, that ends for good: from then on it takes two keys. There is no way back. A machine with an older `nfltr` does not take the change: it still trusts the key you replaced, goes on for up to 7 days, and then lets nobody in until it is updated. After a rotation with both keys it lets nobody in at once. So update first, in this order: your own relay if you run one (an older one refuses your access rules after such a rotation, and then nobody is let in), the issuer's machine, then the machine of an admin (its `nfltr daemon` signs the checkpoints), then all others. The command says this and asks before it does anything. If you ever rotated with one key alone, replace the root with both recovery keys first; the command tells you.

#### Other organisations follow the rotation {#rotate-partners}

Another organisation works with yours when its people reach your machines or yours reach its machines: a [vendor and its customers](/docs/guides/your-software-in-customer-networks). Their machines follow your rotation by themselves. A vendor's machine that reaches yours reads the rotation from the relay, beside your root, each time it starts. A customer's serving machine takes it from every session a machine of yours opens to it.

What they take is the rotation's record, a few lines of your member log: its first entry, which names the recovery keys, and every later change of a key with the signatures of the two that made it. Only your two recovery keys move another organisation's machine to a new root (one of them, in an organisation made before v2.1.146 that still has that rule). A machine that took one change refuses a record that leaves it out, and only a person can say otherwise, with `nfltr org partner FILE`. Each machine keeps the root it holds for your organisation and its rotate position (0 before any rotation, higher with each one) on disk, and never goes back to an older root, also after a restart.

<table>
  <tr><th>Who rotates</th><th>Carries over</th><th>Ends</th></tr>
  <tr><td>The vendor</td><td>The customer's grants to the vendor's people. The vendor's machines renew into the new root by themselves where their service runs (<code>nfltr daemon install</code>); one that has not renewed yet is refused, and its <code>nfltr</code> names that command.</td><td>Sessions under the old root. The engineer opens them again.</td></tr>
  <tr><td>The customer</td><td>Nothing the vendor holds.</td><td>Every grant the customer's old root, or the issuer under it, signed. The vendor's engineer asks again by the organisation's id (<code>nfltr access request WHERE/SERVICE --org o-…</code>), and the customer approves as before.</td></tr>
  <tr><td>Either</td><td>A removal: a person or machine the organisation removed stays removed.</td><td></td></tr>
</table>

`nfltr access invite` is still refused after a rotation, since an invite does not carry the rotation yet: the vendor's engineer asks by your organisation's id, which `nfltr org status` prints.

**The limit.** A relay can keep the rotation from another organisation's machine. What happens then depends on why you rotated:

- **The root was lost or retired, not stolen.** The old root signs nothing more. The other machine stops trusting it when the last statement it holds of the old root ends: within 24 hours, the life of the old issuer's revocation list, on a vendor's machine and on a customer's serving machine alike. From then it refuses your organisation, and the refusal names what to do.
- **The root was stolen and the relay is hostile.** The thief can go on signing fresh statements with the stolen root. A machine the relay keeps the rotation from goes on trusting the stolen root, with no time limit, until the record reaches it another way.

So after a theft, send the file. `nfltr org rotate` wrote the record to `rotation.json` and printed its path. The file holds no secret. Send it to each organisation that works with yours by a way that is not the relay, and a person there takes it on each of their machines that works with yours:

```bash {run skip="needs a machine that works with another organisation and that organisation's record file"}
$ nfltr org partner rotation.json
organisation o-dom6ugdoicnt3cnxb6juwtwk7i: this machine now holds root key 8e7c9b34…2488 (rotate position 8, made 2026-12-24T14:47:10Z). Sessions under another root of it end, and its machines are admitted under this one only.
Next: nfltr org status shows it; compare the root key with nfltr org status on that organisation's machine.
```

`nfltr org partner FILE` needs no relay and checks the record as any other copy. It prints the root key the machine now holds and its rotate position: compare the root key with the `rotate position` line of `nfltr org status` on your machine. A record older than the one the machine holds is refused and changes nothing.

`nfltr org status` shows where each side stands. On the owner's machine the `rotate position` line gives the root's rotate position, with `(never rotated)` or the rotation's date, and the root's key id. On a machine that holds other organisations it lists each one: its id, the root key held, the rotate position and when the machine last confirmed that root. A machine that is far behind shows there before anything is refused.

A machine that follows an organisation only by its id (`nfltr access request --org o-…`, with no invite) keeps the first member log the relay shows for that id. If it is later shown a second one, it refuses that organisation and `nfltr org status` says `REFUSED: two member logs were shown for this id`: someone holding the organisation's first root key signed a second log, and the machine cannot tell which is the owner's. Check with the owner, then take the owner's record file with `nfltr org partner FILE`: it names both member logs and asks a yes at the terminal before it replaces the one the machine follows (`--yes` in a script).

A machine new after the rotation joins with a code made after it, which carries the new root's fingerprint (`nfltr org status` prints it). Its code names the organisation, which keeps its id across rotations, so the machine finds the organisation's root on the relay and checks it against that fingerprint. Tokens made before v2.1.58 name no organisation and are refused: make a new one.

```mermaid
sequenceDiagram
  %% truth: trace github.com/nfltr/relay/org/orgpki revoke crl
  %% truth: trace github.com/nfltr/relay/client/orgid rotate
  %% truth: go github.com/nfltr/relay/client/orgid Follow FollowEvery CRLMailbox
  %% truth: go github.com/nfltr/relay/org/orgpki CrossSign RefuseRevoked
  accTitle: Revocation and rotation
  accDescr: A revoke makes a new CRL that the relay pushes to the service machine, which cuts the revoked client's session within seconds. If the relay withholds the push, the service reads the CRL afresh within 10 minutes, and once the CRL lapses (at most 24 hours) it admits no one. A rotation carries a new root certified by the recovery key, which machines accept only from that key, and they renew into the new issuer.
  participant O as Issuer machine
  participant R as Relay
  participant S as Service machine
  participant C as Revoked client
  C->>S: session, organisation TLS
  O->>O: nfltr machines revoke db-1
  O->>R: new CRL, within 10 seconds
  R->>S: CRL push
  S->>C: session cut, seconds
  Note over R,S: if the relay withholds the push
  S->>R: fresh read of the CRL, every 10 minutes
  Note over S: a CRL past its life (24 hours) admits no one under the issuer
  O->>O: nfltr org rotate, with both recovery keys
  O->>R: new root, signed by both recovery keys
  R->>S: rotation
  S->>S: accept only what both recovery keys signed in the member log, end old-root sessions
  S->>R: renewal into the new issuer
```

### Audit {#audit}

```bash {run skip="needs an organisation made with nfltr org init"}
$ nfltr org status
…
log: verified 28 entries; head c5f0fbb6…; last root checkpoint 2026-11-11T17:21:32Z (/home/you/.config/nfltr/org/audit.jsonl)
…
```

On the issuer's machine, `nfltr org status` checks the issuer's log: its hash chain and every signature, and exits 1 when they do not verify. The log file it names holds every act as a JSON line: tokens, enrolments, renewals, revocations, CRLs, issuer renewals and rotations. The log is hash-chained, and the monthly issuer renewal signs its head with the root, so a stolen issuer key cannot rewrite what came before.

### Sessions {#sessions}

```bash {run skip="needs an organisation made with nfltr org init"}
$ nfltr access log --service pg --since 24h
2026-11-27T09:00:00Z  db-1/pg  bob@example.com (bob-mac) groups ops  by grant r-3fA9 by alice@example.com  1m30s in 300 out 4000 closed relayed
$ nfltr org audit-sink set /var/log/nfltr-sessions.ndjson
```

Every organisation session leaves a record on the machine that served it: who opened it, which service, the rule or grant that admitted it, when, how long, the bytes each way and why it ended. Never the content. The machine signs and numbers each record and sends it sealed to the issuer, so the relay carries it without reading it. `nfltr access log` on the issuer's machine shows the sessions (`--service`, `--person`, `--machine`, `--since`, `--until`, `--json`) and exits 1 with a finding: a record lost, edited, out of order or held back, or a machine silent with sessions open. `nfltr org audit-sink` exports the records as JSON lines to a file or an https URL; a sink that is down gets them once it is back. A session whose serving process was killed is closed by the machine's next `nfltr up` or `nfltr serve` and shows as `lost` (its bytes unknown). One that ended without a word from its client, such as a command stopped with Ctrl+C or a lost connection, shows as `cut`: the machine does not know why. It shows as `revoked` only when the access was revoked before the session ended. `nfltr org move` carries the records with the issuer.

A member the machine refuses (no rule for that service, or revoked) leaves a `refused` record too, with the reason. To keep a client that retries in a loop from filling the disk, the machine writes the first refusal of a client and service at once and counts the ones in the minute after it. When that minute is up, it writes them as one more record, with `(N more since the line before)`, also when the client never comes back. So a client and service makes at most two records a minute, and every refusal is in one. If the serving process is killed within that minute, the count it was holding is lost; the first record is not. A client whose certificate the organisation did not issue gets no record, so strangers cannot fill the log.

## Limits {#limits}

Stated plainly, so you can judge whether they matter for you:

- **SSH keeps the last revocations when the CRL lapses.** ssh reads the revocation list each machine keeps of the CRL, not the CRL itself, so when the CRL lapses ssh does not refuse everyone as the other paths do: a machine revoked after the lapse stays trusted by ssh until its host certificate ends (up to 24 hours).
- **The CRL fails closed.** If nothing serves the issuer for more than a day, every organisation session in the fleet is refused until it runs again (members warn after 2 hours, and machine certificates due for renewal expire after about 10). Run the issuer on a machine that stays on, and alert on `nfltr org status`.
- **The issuer starts beside the root.** The issuer runs where `nfltr org init` ran. To run it on a separate always-on machine, [move it](#move) (machines added after the move wait up to 3 days for a checkpoint): the root stays where it was and renews the issuer from there.
- **One relay account, one organisation.** Every machine of an organisation uses one relay account: its mailboxes carry enrolment and revocation. An account holds one organisation: `nfltr org init` in an account that has one changes nothing and refuses, since the relay could never refuse a machine a second organisation there revokes; make the second signed in with its own relay account.
- **Invites and roles need the root.** `nfltr people invite` and `nfltr people set` run on the root's machine; from an admin's own machine only `nfltr people remove` does, and `nfltr people list` runs on every machine of the organisation. A person's machine signs in to your relay account first (`nfltr login`), and removing a person does not remove that relay sign-in (`nfltr machines revoke`).
- **Codes and invites.** Machines enrol with single-use codes (`nfltr machines add`), or a person's first machine with an invite and a sign-in. Cloud instance identity and Kubernetes service-account tokens are not supported.
- **Names follow the account.** A client dials a service as `<where>/<service>`: a machine's (`web-1/pg`) or a group's (`db/pg`). An organisation machine name that resolves from anywhere in the account is not offered: dial the service by name instead.
- **Service health is a port check.** `nfltr up` connects to each published service's target every 5 seconds and tells the relay when it goes down or up: the relay then picks among the instances that are up, and one that is down only when none is up; `nfltr services` shows which are down. It sees a port that refuses, not a program that answers wrongly. A service published with `nfltr serve --publish` is not probed and always counts as up.
- **A stolen root and a hostile relay.** Other organisations' machines [follow a rotation](#rotate-partners) by themselves. If the root was stolen and the relay keeps the rotation from one of them, that machine goes on trusting the stolen root until the rotation's record reaches it another way: after a theft, send `rotation.json` to the organisations that work with yours. A root that was only lost or retired stops being trusted within 24 hours on a vendor's machine and on a customer's serving machine.
- **Invites do not follow a rotation.** After `nfltr org rotate`, `nfltr access invite` is refused. A vendor's engineer asks by your organisation's id (`nfltr access request WHERE/SERVICE --org ID`), or joins as a person.
- **No command deletes an organisation.** [Close it](#close) by ending its members and stopping its issuer.
- **What the relay still sees.** It cannot read or change organisation-mode sessions, but it sees which machine talks to which, when, and how much, and it can refuse to carry anything.

## Troubleshooting {#troubleshooting}

<table>
  <tr><th>You see</th><th>Meaning and fix</th></tr>
  <tr><td><code>nfltr pipe</code> exit 10, <code>e2ee_client_refused</code></td><td>The service refused this machine's certificate: no access rule lets it use the service, or it is revoked or expired. The service's log names which (<code>db-1 is revoked</code>).</td></tr>
  <tr><td>exit 7, <code>the server is not machine web of the organisation … valid for web-1…</code></td><td>The machine part of the address and the certificate's name differ: a typo, or a machine enrolled under another name than its account name. Dial <code>&lt;machine&gt;/&lt;service&gt;</code> with the machine's account name; enrol machines under their account names.</td></tr>
  <tr><td>exit 7, <code>the service is not in organisation mode; --plain …</code></td><td>The service is plain. Add <code>--plain</code> (or <code>plain: true</code>) if that is what you mean.</td></tr>
  <tr><td>exit 4, <code>takes end-to-end encrypted sessions only: open them from a machine of the agent's organisation</code></td><td>This machine is not enrolled: <code>nfltr join</code> with a code from <code>nfltr machines add</code>.</td></tr>
  <tr><td>join refused, <code>the account has no machine named web-1</code>, or <code>nfltr up</code> exits 1, <code>this machine is web-1 in its organisation, but the machine certificate in use is account machine …</code></td><td>The machine has two names: <a href="#join-with-an-invite">give it that name at the relay</a>. Or it runs on another machine's certificate (a copied config directory): enrol each machine with its own certificate, named as its organisation name, or make the code for the machine's own account name.</td></tr>
  <tr><td>exit 3, <code>"code":"not_found"</code></td><td>Nothing served the address before <code>--open-timeout</code> ran out (10 s by default): the client waits for an offline agent until then. Check the address, <code>&lt;where&gt;/&lt;service&gt;</code>, where is a machine name or a group of the organisation.</td></tr>
  <tr><td>exit 6 while a session is open</td><td>The session was cut: often a revocation, a certificate that ended, or a lapsed CRL.</td></tr>
  <tr><td><code>nfltr org move receive</code>: <code>the log ends in no fence</code>, or <code>the log's fence names receive key …</code></td><td>A copy, not a move, or a move fenced for another machine: run <code>nfltr org move send --to</code> with this machine's receive key on the old machine.</td></tr>
  <tr><td><code>nfltr org status</code> on the old machine: <code>moved to receive key …; not served here</code></td><td>The move's fence. Run <code>nfltr org move finish</code> there once the new machine serves.</td></tr>
  <tr><td>exit 2 on an enrolled machine</td><td>The enrolment exists but cannot be read; nfltr refuses rather than open the session plain. Check the files' owner and mode under the config directory's <code>org/machine</code>.</td></tr>
  <tr><td><code>… this machine is not enrolled in an organisation (…; enrol it with nfltr join)</code></td><td>The service's machine needs <code>nfltr join</code>, with a code from <code>nfltr machines add</code>, first.</td></tr>
  <tr><td><code>… signed with a key sign-in rule ID does not pin (the IdP changed its signing key) …</code></td><td>The IdP signs with a key published after the rule's pin. The organisation's owner runs <code>nfltr org sso pin ID</code> on the issuer's machine; then sign in again.</td></tr>
  <tr><td><code>join: the root or recovery certificate is not the pinned one</code></td><td>A fingerprint is mistyped or truncated, or carries a trailing carriage return. Use the two that <code>nfltr org init</code> printed. Fingerprints from before a rotation still work: the recovery key signed the new root. Those from before the first recovery key was <a href="#recovery-key">replaced</a> do not: make a new code with <code>nfltr machines add</code>.</td></tr>
  <tr><td><code>join: the organisation's root is not the pinned one, nor certified by the pinned recovery key</code></td><td>The relay gave a root your recovery key did not sign. Check the fingerprints with <code>nfltr org status</code> on the issuer's machine.</td></tr>
  <tr><td><code>join: the organisation's root: … (is the issuer running …?)</code></td><td>Nothing serves the issuer (<code>nfltr org status</code> on its machine), or this machine uses another relay account.</td></tr>
  <tr><td><code>join: no answer from the organisation's issuer within 2m0s</code></td><td>The issuer is not served or does not reach the relay; <code>--wait</code> waits longer. Run the join again with the same token: it keeps its key, and the issuer answers that key again.</td></tr>
  <tr><td><code>an nfltr organisation token of the v1 format (before v2.1.58), which names no organisation</code></td><td>The token was made before v2.1.58. Make a new code with <code>nfltr machines add</code>.</td></tr>
  <tr><td><code>join: the issuer refused: refused: the token expired</code></td><td>Make a new code, closer to when the machine joins.</td></tr>
  <tr><td><code>join: the issuer refused: the token is for web-1, machine m-… of the account, but machine m-… posted the request</code></td><td>The token names another machine of your account. Make a new code for this machine's account name (<code>nfltr machines</code>), or one for web-1 to join on web-1.</td></tr>
  <tr><td><code>join: the issuer refused: … is enrolled already (the token was redeemed, or another token's was)</code></td><td>Another machine used the token first, or the name was revoked or renewed since. The issuer's log (<code>~/.config/nfltr/org/audit.jsonl</code>, named by <code>nfltr org status</code>) shows when. If that wasn't you, revoke the name; enrol the machine with a new code.</td></tr>
  <tr><td><code>join: this machine is enrolled already</code></td><td>It keeps its enrolment; nothing to do.</td></tr>
  <tr><td><code>… refused: web-1 is enrolled already; a token is for a new name</code></td><td>Names enrol once. Revoke and pick a new name to replace a machine.</td></tr>
  <tr><td><code>… refused: groups [prod] are not all in the issuer's policy</code></td><td>Add the group with <code>nfltr org issuer renew --groups …</code>.</td></tr>
  <tr><td><code>this machine was off for more than 90 days</code></td><td>Make a new code (<code>nfltr machines add</code>) and join with it (<code>nfltr join</code>).</td></tr>
  <tr><td>Every organisation session refused or cut</td><td>The CRL lapsed (nothing served the issuer for a day; <code>nfltr org status</code> exits 1) or the issuer certificate expired (more than 30 days since <code>nfltr org issuer renew</code>). Install nfltr as the issuer's machine's service (<code>nfltr daemon install</code>, or <code>nfltr up</code> in the foreground), and renew the issuer.</td></tr>
  <tr><td><code>this organisation's root is in the Secure Enclave of its owner's Mac</code></td><td>Run the command on that Mac. If the Mac is lost: <code>nfltr org rotate --recovery-key-file FILE --recovery-key-file FILE.2</code> on the issuer's machine makes a new root there.</td></tr>
  <tr><td><code>this machine is a member of its organisation, and this runs on the machine that holds the organisation's root and issuer</code></td><td>Run it on the owner's machine, where <code>nfltr org init</code> ran.</td></tr>
  <tr><td><code>holds only N: no rule admits until it holds the newer ones</code>, or <code>older than the newest this machine was shown</code></td><td>The machine was shown a <a href="#checkpoint">checkpoint</a> of newer rules or members than it was given. It clears by itself once they arrive. If it stays, compare <code>nfltr org status</code> on this machine and on the issuer's: when the issuer has the newer number, the relay keeps it back; when the issuer has the lower one, it runs from an old copy, and any <code>nfltr access allow</code> or <code>remove</code> on the root's machine signs rules above both.</td></tr>
  <tr><td><code>it names no version of the organisation's access rules and members, as an nfltr before v2.1.142 signs it</code></td><td>No admin's machine was updated yet. Update the issuer's machine and an admin's machine; the admin's service signs a new checkpoint when it starts.</td></tr>
  <tr><td><code>the issuer carries no checkpoint of the member log</code> after a <a href="#move">move</a></td><td>The machines from before the move keep working. A machine added after it works once an admin machine's service has signed a checkpoint, within 3 days.</td></tr>
  <tr><td><code>access invite: this organisation's root was rotated …</code></td><td>Invites do not follow a rotation yet. The vendor's engineer asks by your organisation's id instead (<code>nfltr access request MACHINE/SERVICE --org ID</code>; <code>nfltr org status</code> prints the id), or you add the engineer as a person: <code>nfltr people invite EMAIL --allow MACHINE/SERVICE</code>, joined on a machine in no other organisation.</td></tr>
  <tr><td><code>organisation o-… under the root this machine holds (rotate position N, last confirmed …): … If it rotated its root since, the relay keeps the rotation from this machine</code></td><td>The other organisation's statements under the root this machine holds have ended or do not verify. Ask its owner whether it rotated, and for <code>rotation.json</code>; <code>nfltr org partner FILE</code> takes the file with no relay (<a href="#rotate-partners">Other organisations follow the rotation</a>).</td></tr>
  <tr><td><code>nfltr org status</code>: <code>REFUSED: two member logs were shown for this id</code></td><td>This machine follows that organisation by its id only, and someone holding its first root key signed a second member log. Check with the owner, then take the owner's <code>rotation.json</code> with <code>nfltr org partner FILE</code> (it asks a yes before it replaces the member log followed).</td></tr>
  <tr><td><code>this machine already holds a newer root of organisation o-…</code></td><td>The file is of an older rotation; nothing was changed. Ask the owner for the file of its newest rotation.</td></tr>
  <tr><td><code>the file root's passphrase is read from a terminal, and none is attached</code></td><td>Run the command in a terminal, or over <code>ssh -t</code>.</td></tr>
  <tr><td><code>nfltr join: the invite is read from a terminal, and none is attached</code></td><td>Give the code or invite in a file: <code>nfltr join --code-file FILE</code> (<code>--code-file -</code> reads stdin).</td></tr>
  <tr><td><code>nfltr org status</code> on a member machine</td><td>It prints the organisation, this machine's name and groups, and the status the relay holds; the whole organisation's status is on its issuer's machine.</td></tr>
  <tr><td><code>root-org.key: mode 0644, want 0600</code></td><td><code>chmod 600</code> the file, and ask who could have read it: a copy and the passphrase can sign.</td></tr>
  <tr><td><code>people invite: the issuer has no sign-in rule</code></td><td>Add your IdP first: <code>nfltr org sso add</code>.</td></tr>
  <tr><td><code>join: … the invite was redeemed already</code>, <code>the invite expired</code>, or <code>the invite is for ana@…, not bob@…</code></td><td>Sign in with the account the invite is for, or ask whoever invited you for a new invite.</td></tr>
  <tr><td><code>people invite: … is in the organisation already, with the machine …</code></td><td>For a further machine, the person runs <code>nfltr machines add</code> on the one they have. If that one is lost, run <code>nfltr machines revoke</code> with its name, then the same invite again. A role changes with <code>nfltr people set</code>.</td></tr>
  <tr><td><code>people invite: … was removed, and a removed person stays out under that address</code></td><td>A removal is for good. To let the person back in, invite another address of theirs: <code>nfltr people invite OTHER-EMAIL</code>.</td></tr>
  <tr><td><code>orglog: the entry is dated ahead of the organisation's issuer</code></td><td>The clock of this machine and the clock of the issuer's machine are more than an hour apart. Set the wrong one and run the command again.</td></tr>
  <tr><td><code>a newer nfltr made it: update nfltr on this machine</code></td><td>The organisation's member log holds an entry of a kind this version does not know. The machine keeps the organisation as it was before that entry. Run <code>nfltr update</code>.</td></tr>
  <tr><td><code>join: the invite is never an argument</code></td><td>Run <code>nfltr join</code> and paste it at the prompt, or <code>nfltr join --invite-file FILE</code>.</td></tr>
</table>

## Next {#next}

- [SSH to a machine behind NAT](/docs/guides/ssh-behind-nat): `nfltr serve ssh --ssh` step by step
- [End-to-end encryption](/docs/features/end-to-end-encryption): what each path protects
- [Organisations: trusting machines by name, not by pinned key](https://blog.nfltr.xyz/organisations-trust-machines-by-name): the design, its threat model and the evidence

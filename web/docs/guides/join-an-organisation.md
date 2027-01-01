---
title: Add a Person to Your Organisation
head_title: Add a Person to Your Organisation — NFLTR Tutorial
description: "Tutorial: make an organisation, share a service with one person, let them join on a new machine with an invite, and take them out again. They reach the service you allowed and no other."
section: Tutorials
lead: "You make an organisation and invite one person. They join on their own machine, reach the one service you allowed, and are refused the others. When you remove them, their access ends."
---

***

## Who does what

- **You, on `home`.** You own the organisation. `home` keeps it running, so use a machine that stays on.
- **A server, `db-1`.** It has a database on port 5432 and a wiki on port 3000. Both listen on `localhost` only.
- **Ana, on `ana-laptop`.** She may use the database. She may not use the wiki.

Install `nfltr` on each of the three machines. Nothing else is needed:

```bash {run skip="downloads the release"}
$ curl -fsSL https://nfltr.xyz/install.sh | sh
```

## 1. Make the organisation {#make}

On `home`:

```bash {run skip="needs a relay account and an IdP" demo="organisation home"}
$ nfltr login
```

Sign in in the browser. Then choose a passphrase for the organisation. You type it again whenever you change who may do what. On a Mac with Touch ID, your finger replaces it.

The command names two recovery key files in `~/nfltr-recovery`. They are the only way back if you lose `home`. Move both to a USB key or another offline place, then answer `y` when it asks whether they are safe. If you cannot do it now, press Enter: `nfltr status` reminds you, and `nfltr org init` asks again.

On [your own relay](/docs/guides/own-relay), run `nfltr join` with [the relay's first code](/docs/guides/own-relay#key) instead of `nfltr login`.

`nfltr` now runs in the background on `home`. If the command said that it could not install its service (in a container, for example), leave this running in a second terminal:

```bash {run skip="home's service does it" demo="organisation-foreground home"}
$ nfltr up
```

## 2. Share the server {#share}

Make a code for the server:

```bash {run skip="needs a relay account and an IdP" demo="organisation home"}
$ nfltr machines add db-1
```

On `db-1`, run `nfltr join` and paste the code. It works once, for 15 minutes. Then share the database:

```bash {run skip="needs a relay account and an IdP" demo="organisation db-1"}
$ nfltr join
$ nfltr serve pg --forward localhost:5432
```

Leave it running. Share the wiki in a second terminal on `db-1`:

```bash {run skip="needs a relay account and an IdP" demo="organisation db-1"}
$ nfltr serve wiki --forward localhost:3000 --agent wiki
```

No port is opened on the server. A new organisation lets every machine in it use every service: today that is only yours.

## 3. Invite Ana {#invite}

On `home`:

```bash {run skip="needs a relay account and an IdP" demo="organisation home"}
$ nfltr people invite ana@example.com --allow db-1/pg
```

It asks whether to end the rule by which every machine may use every service. Answer `y`: then Ana may use `db-1/pg` and nothing else. Your own machines then need a rule too, for example `nfltr access allow home db-1/pg`. One passphrase signs the invite and both changes.

Ana proves her address by signing in. On nfltr.xyz she signs in with Google, and nfltr.xyz vouches for her address. To use your own sign-in provider, or on a relay of your own that names none, add `--sign-in` and `--client-id` to the first invite: see [Add your IdP](/docs/guides/organisations#sso).

Send Ana the line that starts with `invite` and the words printed above it, in a chat or a password manager. The line is a secret until she uses it. It works once, only for her address, for 7 days. On your own relay, she has one hour.

## 4. Join {#join}

This part is for Ana. Install `nfltr` as above, then:

```bash {run skip="needs a relay account and an IdP" demo="organisation ana-laptop"}
$ nfltr login --join -
```

Paste the invite and press Enter. Sign in in the browser with the address you were invited by. If no browser opens, open the address that the command prints, on the same machine.

You are in when it says `joined organisation`. Connect to the database:

```bash {run skip="needs a relay account and an IdP" demo="organisation ana-laptop"}
$ nfltr pipe db-1/pg
```

This joins your terminal to the service; Ctrl+C leaves it. For a database program, run `nfltr forward db-1/pg --listen 127.0.0.1:5432` and connect the program to `127.0.0.1:5432`.

The wiki was not allowed, so it is refused:

```bash {run skip="needs a relay account and an IdP" demo="organisation ana-laptop"}
$ nfltr pipe db-1/wiki
nfltr: e2ee_client_refused: db-1/wiki: no rule lets this machine use it ...
```

The refusal names the command that would allow it. Only the owner can run it.

## 5. See who is in {#see}

On `home`. The second command shows who used what. A connection appears there after up to 30 seconds:

```bash {run skip="needs a relay account and an IdP" demo="organisation home"}
$ nfltr people list
$ nfltr access log
```

## 6. Remove Ana {#remove}

On `home`:

```bash {run skip="needs a relay account and an IdP" demo="organisation home"}
$ nfltr people remove ana@example.com
```

Her open connection to the database ends within 30 seconds. A new one is refused. On `ana-laptop`:

```bash {run skip="needs a relay account and an IdP" demo="organisation ana-laptop"}
$ nfltr pipe db-1/pg
nfltr: auth: the relay no longer accepts this machine (revoked, or offline for more than 90 days) ...
```

This is final for that address: to let Ana in again later, invite another address of hers.

If Ana only lost her laptop, do not remove her. Revoke the laptop instead (`nfltr people list` shows its name), and then invite her again under the same address:

```bash {run skip="needs a relay account and an IdP"}
$ nfltr machines revoke ana-laptop
$ nfltr people invite ana@example.com
```

She joins with the new invite as in step 4, on a new laptop or on the old one, and keeps her role and what she may use.

## If something is refused {#refused}

| It says | Do this |
|---|---|
| `not an nfltr invite` | Paste the whole line, from `invite` to its end. |
| The code is `unknown, used up or expired`, before you have joined | The owner runs `nfltr people remove` with your address, then invites you again. If you were in the organisation before and your laptop was revoked, the owner only runs `nfltr people invite` again. |
| `redeemed already` | The invite was used. If that was not you, tell the owner at once: `nfltr people remove` with your address ends it. |
| `this machine is in organisation ... already` | One machine is in one organisation. Run `nfltr logout`, then join again. |
| `this computer is signed out, and organisation ... stays on it` | The organisation that this computer keeps is [signed out](/docs/guides/organisations#sign-out). Run `nfltr login` to go on with it; to join another one, use another computer or another user account. |
| `no process serves the issuer` | `home` is off, or `nfltr` does not run there. Run `nfltr daemon install` on `home`. |

## Next

- [Organisations](/docs/guides/organisations): roles, groups, access for a limited time, and how it all works.
- [Your software in customer networks](/docs/guides/your-software-in-customer-networks#visit): let another company's engineer in for a time.
- [SSH to a machine behind NAT](/docs/guides/ssh-behind-nat): a shell instead of a service.

---
title: nfltr on Android
head_title: nfltr on Android (preview) | NFLTR
description: "The nfltr Android app, a preview: a phone joins an organisation with a code or an invite, forwards the organisation's services (and services another organisation granted it) to local ports, sends and receives files with progress, approves requests, and asks for access by QR. How it is installed and checked, and what it does not do yet."
section: Guides
lead: "The nfltr Android app runs the released `nfltr` command on an arm64 phone with Android 8.0 or newer. The phone joins an organisation as a machine of its own; apps on the phone then reach the organisation's services through local ports, and files go to and from other machines. It is a preview."
---

***

## The download {#download}

Each release that includes the app publishes `nfltr-android-<version>.apk` beside the command line downloads, listed with its SHA-256 in that release's signed `SHA256SUMS` and `manifest.json`. The [homepage](/) links the newest one with its SHA-256 and the SHA-256 fingerprint of the certificate it is signed with.

The APK is signed with nfltr's Android release key. Android installs an update only when it is signed with the same key as the installed app, so every later release installs over this one.

## Installing {#install}

1. The APK is downloaded on the phone from the homepage's link, or on a computer and copied over.
2. On a computer, `shasum -a 256 nfltr-android-<version>.apk` prints the SHA-256 to compare with the one the homepage lists. `apksigner verify --print-certs nfltr-android-<version>.apk` (Android SDK build tools) prints the signing certificate's SHA-256 digest, the fingerprint the homepage lists.
3. Opening the APK on the phone installs it. Android first asks to allow installs from the app that opened it (the browser or the file manager), once.

## The screens {#screens}

The bar at the top holds Join, Forwards, Inbox, Approve, Scan QR and About. A phone that has not joined opens on Join.

## Joining an organisation {#join}

The phone joins as a machine of the organisation. On the organisation root's machine:

```bash
nfltr machines add phone --group mobile
```

prints a single-use code that works within 15 minutes. The Join screen takes the code pasted, or a photo or screenshot of its QR picked with *Pick a photo of its QR*. Screenshots of the screen are blocked while the field holds the code.

*Next* reads the code before anything changes and shows one review screen: the organisation, its root key's fingerprint (the first 16 hex digits, and the whole key), the machine name the phone becomes, and what the phone may and may not do. `nfltr org status` on the sender's machine shows the same root key. A damaged code, a code that names no organisation, or text that is not a code is refused on the Join screen, naming what to paste; *Cancel* changes nothing. *Join* runs `nfltr login --join` with the code in a file only the app can read, deleted after; the code is never on a command line or in a log. The organisation's access rules decide which services the phone may use.

### Joining by invite {#invite}

An invite from `nfltr people invite` works in the same field. The review screen then names the sign-in page where the invited account signs in, and the phone joins as that person's device.

## Adding another phone {#add-phone}

A phone that has joined can add the next one. On the joined phone, *Add a phone* asks for the new phone's name and its group. The groups come from the joined phone's own (`nfltr org status`). The app runs `nfltr machines add NAME --group GROUP --review` and shows only what nfltr prints. If nfltr refuses, for example for a group outside the phone's own, the app shows nfltr's error.

The code then fills the screen as a QR, with a countdown to the end of its 15 minutes. Screenshots of the screen are blocked. The QR is cleared when the app goes to the background or the time runs out. The code is never put on the clipboard, in a log or in a notification. Its text appears only after *Show code*, and there is no share button. *Cancel* runs `nfltr machines cancel`, which spends the unused code so that no phone can join with it. It keeps the key it spends the code with in memory only and writes nothing; if it is cut off, running it again finishes the cancel. The name is then used up, so add the phone again under a new name. If another phone joined with the code first, cancel fails with "code already used: revoke NAME".

On the new phone, the Join screen reads the QR from *Take a photo* (the phone's own camera app) or from a picked image. The review before joining shows the organisation and the machine name. Nothing changes until you tap *Join*. Before the phone signs anything, nfltr reads what the code makes of it (its name, its person, its group, and what it may do for the organisation, which is nothing unless the code's maker named a power) from the organisation's signed member log, and refuses a code that is used, cancelled or ended. `nfltr join` on a computer prints the same line before joining.

nfltr no longer writes unsigned claims into a code: `nfltr machines add --review` is still taken and adds nothing, so the app's review no longer shows a group or who added the phone before the join. A code is cancelled by its id (`nfltr machines codes`, then `nfltr machines cancel CODE-ID`) on the phone that made it.

When the new phone joins, the phone that added it shows "NAME joined". It finds this out with `nfltr machines joined NAME`. If you did not expect that join, *Remove* runs `nfltr machines revoke NAME`. A phone added with a code that named no power cannot remove another: use the phone or computer you joined first, or an admin's machine. If the new phone's join fails with "code already used", someone else joined with the code first. The new phone shows the alarm "code already used: remove the machine NAME" with a *Remove* button.

## Forwards {#forwards}

The Forwards screen lists the services the relay lists for the phone. Each row has a port on the phone (2222 suggested for a service named `ssh`, else the first free port from 8000) and a switch. The forwards that are on run in one `nfltr up` process, each the same as `nfltr forward <name> --listen 127.0.0.1:<port>`: an SSH client or a browser on the phone connects to that port, end to end encrypted to the serving machine. A listed service can still refuse the phone until an access rule admits it, and the row then shows the refusal. Forwards run in a foreground service with a persistent notification, and the ones that were on come back after a reboot or an app update.

### Services another organisation granted {#other-organisations}

A service another organisation granted this phone is a row of the same list, under its name and that organisation's id, with its port and switch like any other. The same name in your own organisation is a row of its own. When the grant ends, the row goes away. The app has no screen to ask another organisation for a grant; `nfltr access request --org` on a computer asks for one.

## Sending and receiving files {#files}

- **Send:** in Android's share sheet, "nfltr: send" sends one or several files, of any type, to a service the relay lists or to a typed `<machine>/<service>`, with `nfltr cp`, one file at a time. A refusal (no rule, a name already there) is shown as such, and a summary such as "2 of 3 files sent" ends a send of several.
- **Inbox:** a switch serves `<phone>/inbox`, where machines a rule admits may send files. A rule on the root's machine admits a sender, for example `nfltr access allow desk phone/inbox`. Received files stay in the app's private storage, with Open, Share, Save and Delete.
- **Progress:** a file being sent or arriving shows a bar with its percent and how much of its size has moved (for example "40% · 2.0 MiB of 5.0 MiB"), on the screen and in the notification; before its size is known, the bar runs without a percent.

## Approving from the phone {#approve}

The Approve screen lets a person of the organisation approve, deny and revoke access from the phone. It needs Android 11 or newer and a phone that keeps keys in secure hardware: the app makes an approver key there and refuses to enrol a phone that keeps keys in software only.

Enrolling takes a single-use link from the root's machine:

```bash
nfltr access approvers --enrol <person> --origin https://<approvals page> --scope <machine>/<service>
```

`--origin` is the approvals page the organisation serves, and each `--scope` a service the key may answer for. The link pasted into the Approve screen enrols the phone; the screen then shows the approver key's fingerprint, which the root's machine shows too, and the list opens once the root's owner confirms it.

Approve only requests from your own organisation here. A request from another organisation (a vendor's engineer) is approved with `nfltr access approve` on the approver's machine: the app lists it with that command in place of *Approve*. An older app offers *Approve*; your issuer refuses it and names the command. *Deny* and *Revoke* work for both ([ways to approve](/docs/guides/organisations#ways-to-approve)).

Each open request shows the requester's organisation and key fingerprint, the service, how long it asks for and the requester's reason. *Approve* and *Deny* answer it, and each grant in force has *Revoke*. Every tap is one act the approver key signs after the phone's fingerprint or screen lock; the screen says the act is done only when the organisation's issuer answers. A grant opens once the serving machine verifies it; a revoke ends sessions when the serving machine takes the next list. *Remove this phone's approver key* deletes the key after a confirmation that names it; `nfltr access approvers --remove-key <key id>` on the root's machine removes it there too.

### Show QR {#show-qr}

*Show QR* on the Approve screen shows a QR for a person of the same organisation to scan. It carries only public material: the organisation, the approver key's fingerprint, a one-time value, when it ends, and the relay. It is no key and no grant. A QR works once, within 15 minutes: the first request that carries it gets *Approve*; a second request with the same QR, a request after its 15 minutes, or one naming a QR this phone never showed is marked refused and offers only *Deny*. The QR proves no one's identity: the requester's key fingerprint, shown with the request, is what to check with them.

## Scan QR {#scan-qr}

Scan QR is the other side: a phone that joined the organisation asks an approver for a service. It reads the approver's QR from a photo or screenshot picked on the phone, shows the approver key's fingerprint, the organisation and when the QR ends, and takes the service as `<machine>/<service>` and how long (1h unless changed). *Ask for access* runs, and shows,

```bash
nfltr access request <machine>/<service> --for 1h --qr <the QR's text>
```

which refuses a QR of another organisation or one that ended before anything is sent. The request grants nothing until the approver approves it on their Approve screen. An image with no QR in it, or a QR that is not an approver's, is refused on the screen with what to pick instead.

## Without the app: Termux {#termux}

The same client runs in [Termux](https://termux.dev) (installed from F-Droid) on an arm64 phone. The installer sees Termux and puts `nfltr` into `$PREFIX/bin`:

```bash
pkg install curl
curl -fsSL https://nfltr.xyz/install.sh | sh
nfltr join --code-file -
termux-wake-lock
nfltr forward desk/ssh --listen 127.0.0.1:2222
```

`nfltr join --code-file -` reads the code from `nfltr machines add phone` on its input (paste, Enter, Ctrl+D). `termux-wake-lock` keeps Android from suspending Termux while the phone sleeps. The machine key and certificate are files under Termux's home (`~/.config/nfltr`).

## What it is not {#limits}

- **A preview.** Screens and behaviour can change from one release to the next.
- **Connect-only, apart from its inbox.** The phone reaches services of the organisation; the only service it offers is its own inbox, and only while that switch is on.
- **Its key is a file in the app's private storage,** not in Android's hardware-backed Keystore, until a later build moves it there. A rooted phone can read it. Revoking the phone, `nfltr machines revoke phone` on the root's machine, ends its access; *Leave organisation* (About) deletes the key, certificate, forwards and saved addresses on the phone only.
- **Not kept alive by Android.** Android may stop the foreground service to save battery; exempting nfltr from battery optimisation keeps forwards running.
- **arm64 only.** No build for other processor types.

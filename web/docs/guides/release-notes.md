---
title: Release notes
head_title: Release Notes | NFLTR
description: "What changed in each nfltr release: behaviour changes first, then fixes and additions to the CLI, the relay, the dashboard and relays you run yourself."
section: Guides
lead: "What changed in each release, newest first. A behaviour change that can stop something that worked before comes first in its release. `nfltr version` prints the version you run; `nfltr update` updates it."
---

***

<!-- nfltr-doccheck: skip-file historical -->

## v2.1.171 {#v2-1-171}

### Fixes {#v2-1-171-fixes}

- **Machines of one organisation go direct again inside a private network.** Since v2.1.155, an organisation whose own relay is at a private address, with sites behind routers in that network, had every session between two sites go through the relay. The sessions worked, but slower. They now go direct as before. Nothing changes through nfltr.xyz's relay, or for links and capability addresses ([what each end may ask](/docs/guides/threat-model)).

## v2.1.170 {#v2-1-170}

### Improvements {#v2-1-170-improvements}

- **Apps built on `send/peer` can carry calls and games.** `Session.SendDatagram` sends up to 1,100 bytes that arrive at once or not at all, so a lost packet delays nothing after it. They go on a direct path only: through the relay the call returns `ErrNoDatagrams`, and your app uses a stream there ([guide](/docs/guides/peer-to-peer-app#datagrams)).
- **A direct session of two apps has no hour any more.** It lasts until one side closes it. Through nfltr.xyz's relay a session still lasts an hour, now counted by the relay, and `Session.Ending` tells your app 5 minutes before. On your own relay `NF1_ANON_APP_LIFE` sets that time, `0` for no limit ([guide](/docs/guides/peer-to-peer-app#life)).
- **Removing the other side ends an open session at once.** `Session.Remove` does it, and both apps read `ErrRemoved`.

## v2.1.169 {#v2-1-169}

### Improvements {#v2-1-169-improvements}

- **A relay of your own gets its public certificate by itself.** `nfltr relay serve --tls-auto --tls-name relay.example.com --http-port 443` asks Let's Encrypt for one and renews it with no restart. Until the first one is there the relay runs on its self-signed certificate and says why. Machines that pinned the self-signed certificate go on as they are ([your own relay](/docs/guides/own-relay)).
- **Two apps that paired once meet again without a code.** In the Go package `send/peer`, each side keeps what `Session.Pairing` gives it, and `peer.Meet` connects the two again later, also after a restart. Deleting it on either side ends the pairing ([guide](/docs/guides/peer-to-peer-app)).
- **A vendor's visit, set up from nothing, is one page.** [The vendor access guide](/docs/guides/your-software-in-customer-networks) has every command in order, for both sides. `nfltr access grants` names the commands that approve, deny and end an access, and `nfltr machines add` prints the whole command for a relay that the other side runs.
- **Whoever waits for access sees what to send the approver.** A request that waits prints the exact `nfltr access approve` line, one for each request, and `--json` carries it as `approve`.

### Fixes {#v2-1-169-fixes}

- **`nfltr machines add` gives the right advice when your own relay stops answering.** The command it printed put the new machine in an account of its own, where the organisation's code then failed.
- **`nfltr access approve` with a mistyped id says at once what it looks for.** It was silent for up to 30 seconds. An id that cannot be one is refused right away.
- **`nfltr join` names both things you can paste:** a code starts with `nfltr-join-v1.`, an invite with `invite nfltr-org-invite-v1.`

## v2.1.168 {#v2-1-168}

### Improvements {#v2-1-168-improvements}

- **Build a peer-to-peer app: the guide is on this site.** The Go package `send/peer` connects two copies of your app with a code, with no account and no server of yours. [The guide](/docs/guides/peer-to-peer-app) shows a whole chat program, every call you need and the limits. The README of the public repository shows the program too.

### Fixes {#v2-1-168-fixes}

- **The Go packages are silent when you give them no logger.** The direct path wrote a line to your program's own log, for example when a connection was made before the search for a direct path had ended.

## v2.1.167 {#v2-1-167}

### Fixes {#v2-1-167-fixes}

- **Nothing changes in the commands you use.** This release carries our own upkeep: its tests run the relay of v2.1.166, the check that our backup restores works before a first purchase exists, and the watch on file sharing reports again. The public repository's README starts with an example. There is no need to hurry with this update.

## v2.1.166 {#v2-1-166}

### Improvements {#v2-1-166-improvements}

- **A transfer through the relay leaves a bad route.** A connection keeps the internet route it was given, and some routes lose so much that a transfer crawled to its end. Now nfltr tries another connection after about 10 seconds of crawling and goes on with the faster one. Both sides need this version for both halves of the way.
- **A sender far from the relay sends faster through it.** The relay lets up to 16 MiB be on its way from a sender, before 8 MiB. In our tests 1 GB from a sender 100 ms away took 9 seconds, before 17.

## v2.1.165 {#v2-1-165}

### Fixes {#v2-1-165-fixes}

- **Sign-in and API keys work on your own domain.** The relay removed every cookie and `Authorization` header before a visit reached your service, so an app there could not keep anybody signed in. Now it removes only its own credentials ([what your service receives](/docs/guides/custom-domains#what-your-service-receives)).
- **`nfltr pipe` no longer reports a failure after everything arrived.** On a connection that lost many packets, one side could leave before its last confirmation had arrived, and the other exited with an error although it held every byte. Update both sides.

## v2.1.164 {#v2-1-164}

### Fixes {#v2-1-164-fixes}

- **The inbox keeps its folder when the Ferryit computer app switches it off and on.** Before, the app could start again with its own folder in place of the one you had chosen.
- **A phone that switched off a computer and then removed it goes from that computer's list.** Before, the computer went on listing it. This needs the new version on the computer before the phone switches it off.

## v2.1.162 {#v2-1-162}

### Improvements {#v2-1-162-improvements}

- **A phone that cannot fetch files from its computer can learn why.** When the files wait on a computer, no direct path is found and they are over what the relay carries for free, the computer now says so. Before, the phone could only say that the computer did not answer. The next version of the Ferryit apps shows it. Update the computer too.

## v2.1.160 {#v2-1-160}

### Behaviour changes {#v2-1-160-changes}

- **`nfltr machines revoke NAME` refuses a name that two machines share.** It revokes nothing, lists both with their ids and prints the command that revokes one of them by id. Before, it revoked the organisation's machine and only mentioned the other.

### Fixes {#v2-1-160-fixes}

- **A relay host written with `:443` works.** On a relay you run, such an entry in the list of session hosts made the relay refuse every address of that host.
- **A change to an organisation waits for the member log after a slow answer.** One slow first answer could use up the whole wait, and an out-of-date list was the last word.
- **A session ends sooner when the machine it was connected to has restarted,** in about 1 second in place of up to 3.

## v2.1.159 {#v2-1-159}

### New {#v2-1-159-new}

- **A relay can pause free transfers for the month.** On a relay you run, `--nf1.anon.month_free_relay_bytes` sets how much it carries in a calendar month (UTC) for people without an account. At that amount it takes no new free transfer until the 1st. Transfers under way finish, and direct transfers go on. The relay at nfltr.xyz pauses at 15 TB.

## v2.1.158 {#v2-1-158}

### Improvements {#v2-1-158-improvements}

- **A direct transfer has no size limit.** `nfltr send` without an account sends files of any size when the two devices connect directly. The limit of 5 GB is for what the relay carries, and nothing over it is sent through the relay.
- **A full inbox no longer turns a sender away at once.** The sender waits for its turn, up to 10 minutes, and then hears that the inbox is busy. While others wait, the slowest transfer gives up its place after 5 minutes, keeps what arrived and goes on by itself.

### Fixes {#v2-1-158-fixes}

- **A direct transfer that takes over an hour is no longer cut.**
- **A resumed download of a page that nfltr changes on its way is whole.** The page is sent again from the start, never in parts that do not fit together. Parts of other files are sent as before.
- **An app's answer that is one piece long ends at once through the relay.** It hung or was cut before.
- **A send stops when the other side has asked for nothing for an hour** (longer for large sends).

## v2.1.157 {#v2-1-157}

### New {#v2-1-157-new}

- **[Kubernetes guide](/docs/guides/kubernetes).** Run nfltr in a cluster from the public container image, and reach a service in it without opening a port.

### Improvements {#v2-1-157-improvements}

- **A transfer survives a lost network.** When a connection is gone for a while, the session waits, connects again and goes on where it was.
- **Small files start sooner,** on a direct connection and through the relay.

## v2.1.156 {#v2-1-156}

### Behaviour changes {#v2-1-156-behaviour}

- **What an organisation signs for a relay names that relay.** The proofs that join an organisation to a relay account, or link one to another, now say which relay they are for: the name your machine dialled and verified, or the certificate's fingerprint. A dishonest relay can no longer use one at another relay. The relay and the machine that signs both need this version: update your own relay first, then the administrator's machine.
- **A machine's id counts only at the relay account that gave it.** A relay could otherwise choose an id that matches a machine somewhere else.
- **A machine in another relay account no longer learns from the relay that an approver removed somebody.** It learns it from the organisation's signed list or from another machine of the organisation.
- **When an organisation moves to another relay account, `nfltr up` may ask an administrator to run `nfltr org delegate`,** so that the new account can sign for it.

## v2.1.155 {#v2-1-155}

### Behaviour changes {#v2-1-155-behaviour}

- **Your own relay takes at most 50,000 connections at once on each public port,** from all addresses together. A relay that serves more raises `security.conn_limit.total_max`.
- **Your own relay counts a whole IPv6 site together.** The networks of one IPv6 /48, what one customer usually gets, hold at most half of a relay's shares at once, and can try at most four times as many wrong share codes in an hour as one network may. Before, one line could use up every open code.
- **A name that the receiving disk cannot hold, or that nfltr keeps for its own records, is refused before anything is sent.** Both sides are told which name it is. Before, such a transfer ended with an error that did not say why.
- **A direct path over private addresses needs both machines in one network.** Before, the other side could have your machine send packets to any private address it named. Between two private networks that a router joins, or from a container to a machine beside its host, a session now uses public addresses or the relay.
- **`nfltr update` asks before it replaces a build that is no release.** It cannot tell which of the two is newer, so it wants `--allow-older`.
- **`nfltr http ./dir` serves no hidden files and nothing outside the directory.** Names that start with a dot, and links that lead out of it, are not served. `--dotfiles` (`dotfiles: true`) serves the dot names, and the start line says what is served.
- **Your app's own Content-Security-Policy reaches the browser,** beside nfltr's. It was dropped before, so a page that breaks its own policy shows it now.
- **`--allow-path` refuses a path that an app could read as another one:** `;`, an encoded `/`, `\` or `.`, and double encoding.

### Fixes and additions {#v2-1-155-fixes}

- **Removed access stays removed after a relay is restored from a backup.** A machine that was off or asleep when somebody was removed asks for the newest list before it lets anyone in. If you run your own relay and restore it, the machine that keeps your organisation puts everything newer back within one round.
- **A restored relay that renews your machines does not take an old list of what is revoked for today's.** This concerns an organisation that uses `nfltr org delegate`. After the relay is restored from a backup, start your issuer (`nfltr daemon install` on its machine), or sign with the root (`nfltr org delegate` on the root's machine). Until one of the two is done, the machines the relay renews keep working for at most 24 hours after its last list, and are then refused; the refusal names both commands. If you run your own relay and restore it, write the time of the restore to the file `restored` in `org.hosted_signer_dir` before you start it: `date -u +%Y-%m-%dT%H:%M:%SZ`.
- **A terminal over `nfltr ssh` behaves like a local one.** It follows the size of your window, signals reach the command that runs, and a lost connection ends its shell. Shells no longer get the machine's key in their environment.
- **The `--basic-auth` password stays with nfltr,** and so does the cookie that keeps a visitor signed in. Your app no longer receives them.
- **HTTP trailers of your app reach the visitor.** They were dropped before. Update the agent, and the relay if you run your own.
- **A download that goes on, and a compressed answer, arrive unchanged.**
- **`sudo nfltr daemon install --system` writes files the service can read.** Run it again to repair an earlier install. On a Mac, the service's log is cut at 10 MiB, and one older file is kept.
- **When another machine takes over an agent, nfltr says so,** and what to do when a configuration was copied. A share's address with a dot at its end works.
- **On a Mac, a connection no longer waits up to 10 seconds for nothing.** macOS could give nfltr a UDP port that another program held, and the answers went to that program. nfltr now takes a port that is free. Update nfltr on the Mac.
- **A session goes on when its direct path fails.** After the other side restarted, or where a network lets packets through one way only, a session could stand still for some seconds or end, although the relay still carried it. It stays on the relay now until the direct path is proved. A router that forgets connections every minute no longer interrupts a session each time.
- **A direct path that is slower than the relay is left,** as over a slow VPN, and an unused one closes after 30 seconds.
- **A relay that answers nothing over QUIC is reached over TCP after 5 seconds,** and an agent behind a proxy uses the proxy. A relay can be named by an IPv6 address such as `[::1]`.
- **A received file never replaces one of yours in the Ferryit app for computers.** When two files of one name were saved at the same moment, one could replace the other.
- **A full disk or a wrong size loses no file.** The sender is not told that a file arrived before it is saved. A folder on another disk is received there, and one on a disk that cannot hold the transfer safely is refused before the first byte, with what to do.
- **What you are asked to accept is what you get.** File names are shown without the characters that hide or reverse text, and the question says how many hidden files and programs are among them.
- **`nfltr-send pair` reads the pairing line from a question or from stdin,** so that other users of the computer do not see it in the list of processes. The line on the command works as before.
- **`nfltr inbox off` and `on` keep the folder you chose.**
- **A sender that gets stuck no longer blocks your inbox.** Its place is free again after two minutes without progress, so the next file can come in. Before, eight stuck senders could close an inbox in a bucket to everyone.
- **A faulty or hostile receiver cannot make your computer send the same files again and again,** or hold much of its memory with a long list.
- **Your own relay ends a connection that should end, whatever the other side does.** A client that stopped reading kept its connection after its key was revoked, and kept a stopping relay from stopping. Both now end within seconds, and a visitor who never reads an answer is cut after `http.server.write_timeout`.
- **Your own relay writes no share code to its log.** A line names a share by its id. A log you kept from an earlier version can hold codes of shares that are still open.
- **A web page can no longer read your local status page or a folder you serve on this computer** by giving its own name to your computer's address. It gets a refusal that names the right address.
- **An update that never ends is stopped** at 512 MiB, and nothing is installed.
- **One slow or broken party no longer holds up the others at your own relay.** A sign-in provider that does not answer delays only its own sign-ins. A slow disk no longer stops every share. A request that fails unexpectedly ends alone. A new list of trusted certificates no longer cuts machines that had only renewed theirs. Update the relay.

## v2.1.154 {#v2-1-154}

### Behaviour changes {#v2-1-154-behaviour}

- **A relay on another machine is reached with TLS or not at all.** `--tls=false`, `RPC_TLS=false` and an `http://` relay address are refused unless the relay is on the same machine: without TLS, anyone on the way could read and change what you send. For your own relay with a certificate of its own, save its fingerprint: `nfltr login --relay HOST:PORT --cert-sha256 FINGERPRINT`. A relay on `localhost` works as before.
- **`nfltr tcp-connect --cert-sha256` checks the fingerprint on a resumed session too.** Go checks it only on a full handshake unless told otherwise.

### Fixes and additions {#v2-1-154-fixes}

- **What a visitor sends cannot change where a share leads.** A share of one service reaches that service only, whatever headers the visitor's request carries, and your app gets the visitor's address from the relay, in every spelling of the header. If you run your own relay, update the relay.
- **The owner's computer says itself what a request from the dashboard changes.** `nfltr access approve` works out from the organisation it checked itself who and what changes, and which machines get or lose access. It shows that before you approve, and in the Touch ID or passphrase question. A request that does not fit, such as one made before another change, is refused with the reason and what to run.
- **A phone can stop a paired computer from sending to it, and allow it again.** The computer is told that the phone does not let it send. The switch comes to the Ferryit apps with their next version.
- **`nfltr join --code-file` keeps the machine's enrolment when the file is gone,** so a service can start again with the same command.
- **A machine that can renew no more signs nothing for the organisation.** When a person's sign-in had ended, or a machine had been off for longer than a renewal waits, its old key could still make a code, and a new machine joined by it. The issuer now refuses both the code and the join until the person signs in again. The machine can still leave. Update the issuer's machine.
- **A laptop handed on does no admin task.** When a second person joined from a laptop that had been an admin's, the relay went on counting it as the admin's until somebody was removed. It now does no admin task for either of them, and the refusal says what to run: `nfltr logout` there, then join again. If you run your own relay, update the relay.
- **`nfltr machines revoke NAME` on the issuer's machine ends the machine you named.** If that machine is no member itself, a relay that listed another machine under the name could have that one revoked, and the one you named stayed in. Now the organisation's name decides.
- **A machine that changes networks is reached again at once.** Rarely, a relay answered it only after 5 seconds. If you run your own relay, update the relay.

## v2.1.153 {#v2-1-153}

### Fixes and additions {#v2-1-153-fixes}

- **You can sign out on the computer that keeps your organisation, and in again.** `nfltr logout` was refused there, so a person with one computer could not sign out at all. Now it asks one question, stops your links and your inbox for others, and ends the session. Your organisation and its keys stay on the computer as they were, and `nfltr login` with the same account goes on with it: the same members, grants and links. If other people or machines are in the organisation, the question names them and says what waits meanwhile; `nfltr org move` is the way to have it go on without this computer. Somebody else who signs in there is told whose organisation it is, and changes nothing. A script that ran `nfltr logout` there and expected the refusal now needs `--yes` to sign out, and without a terminal it is still refused. Ferryit for computers has the same Sign out in its menu. See [the guide](/docs/guides/organisations#sign-out).
- **The organisation in one file.** `nfltr org export` writes your organisation as one YAML file to keep in git: people, groups, access rules, approvers and the machine limit. `nfltr org diff FILE` says in words how the file and the organisation differ, and `nfltr org apply FILE` makes the changes on the owner's machine after one question and one passphrase or Touch ID. What the file leaves out stays unless you say `--prune` and type what goes. A CI job can check the file with `nfltr org diff --check FILE`; it can never apply it. See [Keep it in one file](/docs/guides/organisations#file). Where an older version left the groups of a machine different in the issuer's records and in the member log, all three name the machine and `nfltr machines move`, which ends it: neither `diff` nor `apply` picks a side.

## v2.1.152 {#v2-1-152}

### Behaviour changes {#v2-1-152-behaviour}

- **A machine whose groups were changed from the dashboard may need one command from you.** Until now a move to other groups that you approved with `nfltr access approve` was shown in `nfltr org status`, and the machine still renewed into its old groups and kept the access they give. Now the change holds. Where an earlier one left a difference, `nfltr org status` on the issuer's machine names the machine and both sets of groups, and the machine gets no new certificate until you say which is right: run `nfltr machines move NAME --group GROUPS` on the root's machine. Update the issuer's machine and the root's machine. Until both are updated, a move that you approve is refused with a message that says so, or does not hold.

### Fixes and additions {#v2-1-152-fixes}

- **You can put a machine into other groups with one command.** `nfltr machines move NAME --group db,ci` on the root's machine asks for one approval. The groups you name are all that the machine has from then on; it renews its certificate by itself, and the one before is refused. See [Move a machine to other groups](/docs/guides/organisations#machine-groups).
- **A machine that you revoke from the dashboard is out of the member log too.** Its certificate was refused before, but the organisation's member log still held its key. If `nfltr org status` warns of such a machine, `nfltr machines revoke NAME` finishes it.
- **An issuer that stops in the middle of a change finishes it.** If it stopped after it had recorded a move or a removal and before it acted on it, the old certificate could stay accepted until it ended. Now it finishes at its next start.

## v2.1.151 {#v2-1-151}

### Fixes and additions {#v2-1-151-fixes}

- **A sender learns that the files it left were fetched.** Files for a phone whose Ferryit is closed can wait on a computer of its owner's (`nfltr inbox on --for-phones`). Until now the sender only ever saw that they wait. Now `nfltr inbox` lists such sends below what arrived, and says of each that it waits, and until when, that the phone has it, or that it waits there no longer. It says that the phone has the files only when the phone itself signed that, so the computer in between cannot claim it. Update the computer that keeps the files, too.

- **`nfltr http --insecure-skip-verify` is about your local service only.** On an enrolled machine it also turned off the check of the relay's certificate, and so did `INSECURE_SKIP_VERIFY=true`. Now the relay's certificate is always checked. If you run your own relay with a self-signed certificate, pin it as [the guide](/docs/guides/own-relay) shows.

## v2.1.150 {#v2-1-150}

### Fixes and additions {#v2-1-150-fixes}

- **A computer sends to a phone that is paired with it.** `nfltr inbox send --to "Ana's phone" photo.jpg` sends files from this machine to a phone that you paired once with `nfltr inbox pair`, without a code. The phone's person allows it when they pair, or later under My devices. If Ferryit is closed there, the send waits and goes on by itself when it opens. This needs the next version of Ferryit on the phone; `nfltr inbox grants` shows which devices allow it.
- **Your computer keeps files until your phone is ready.** After `nfltr inbox on --for-phones delete`, this computer takes what others send to a phone paired with its inbox while Ferryit is closed there. The files wait locked, and only the phone can open them; it fetches them when Ferryit opens, and then they are deleted here (`--for-phones copy` leaves a copy that this computer can open, and senders are told so before). What no phone fetches is deleted after 30 days. It is off until you turn it on, here and then in Ferryit on the phone, and any number of your computers can do it. The phone needs a version of Ferryit that has it, which comes later. See [the guide](/docs/guides/send-files-and-messages#for-phones).
- **A device paired again is listed once.** A phone that was paired a second time with the same machine stood twice in `nfltr inbox grants`, and could still send after one of the two was revoked. Now the new pairing takes the place of the old, and one `nfltr inbox revoke` ends it.
- **Files whose names differ only in case all arrive.** A folder from Linux with `Photo.jpg` and `photo.jpg`, or one name in two Unicode forms, could not be received on a Mac, on Windows or on a phone's shared storage: the receive ended with an error that did not say why, and two folders such as `Docs` and `docs` became one without a word. Now the second is saved beside the first as `photo (1).jpg` or `docs (1)`, `nfltr receive` says so, and nothing is replaced.
- **`nfltr people list` says whether somebody left or was removed, and when.** `left on 2026-12-04` is a person who ran `nfltr people leave`, and `removed on 2026-12-04` one whom the owner or an admin removed. Until now somebody who had left showed as a member with no machine. For a member's machine to show who left, the issuer's machine needs this version too.
- **Machines agree on who is in after a recovery key was replaced in two runs.** Two machines that serve could differ about a machine that an admin added between the two runs, when that admin was removed later: one let it in, and the other did not. Now neither does, and the refusal says how to add it again. What such an admin removed between the two runs is out everywhere as well. Update the machines that serve.
- **A home's phones and computers fit beside each other at a relay.** A relay kept two addresses without an account for one network, so two phones and a computer on one Wi-Fi did not all fit. It keeps eight now, for relays you run yourself too.
- **Limits on a hosted relay count for the account that they belong to.** Checks of a custom domain, mailbox names and push subscriptions are bounded for each account, so nobody can use up another's. Saving one global setting leaves the others as they are.

## v2.1.149 {#v2-1-149}

### Fixes and additions {#v2-1-149-fixes}

- **A program can sign you in and make your organisation.** `nfltr login --json` and `nfltr org init --json` do what they do at a terminal, and write each step and question as a line of JSON for the program that runs them. Ferryit for computers uses them, so that its Inbox needs no terminal. Both can be stopped at any point and run again: they go on from where they were.
- **A recovery key can be kept on paper.** `nfltr org init --json` gives each recovery key as 24 English words, the same key as in its file. `nfltr org rotate --recovery-key-file` and `nfltr org recovery-key --keep` take a file with the words in place of the key's own file. A wrong word is refused, and so is nearly every mix-up of their order.
- **A file you took out of the inbox comes again when it is sent again.** For 7 days the inbox answered "done" to the same files from the same phone or link, also when you had moved or deleted them, and nothing arrived. While they are still there, they are not sent twice.
- **You can limit how many machines a member adds.** `nfltr people limit 3` lets each member have up to three; until you run it there is no limit, as before. The owner and the admins have none, and a lower number ends no machine. A member at the limit is told which machine to revoke, or to ask you. The issuer's machine needs this version. An older member's machine goes on as before. See [List, change, remove](/docs/guides/organisations#people-manage).
- **A member can leave by themselves.** `nfltr people leave` on one of their machines takes all of them out of the organisation. Stopped half way, it finishes when it is run again. Older machines take it as the removals it is made of. An admin is made a member first.
- **A member sees who is in the team and what they may use.** `nfltr people list` works on every machine of the organisation, and `nfltr access list` on a member's machine shows what that machine may use. Both told you to run them elsewhere, or even to make an organisation.
- **You are told when losing one laptop would lose the team.** While one machine holds both the root and the issuer, `nfltr org status`, `nfltr status`, `nfltr people list` and `nfltr people invite` say so and name the command that prepares for it. `nfltr org move receive` needs no `--root` on a machine of the organisation. The words that the recovery keys alone bring the organisation back were wrong and are gone. See [A small team](/docs/guides/organisations#small-team).
- **`nfltr people invite --admin` names the last step.** An invited admin could remove nobody until you ran `nfltr people set EMAIL admin`, which only `nfltr org status` said.
- **`nfltr machines add` on an invited person's laptop needs no `--group`.** It asked for the group `all`, which was refused when the laptop is not in it. The new machine now takes the laptop's own groups.
- **A removed admin undoes nothing another admin did.** With the help of a relay, an admin who had been removed could bring back a machine that another admin removed, for up to 7 days. Update the machines that serve.
- **On a Mac too, a login that ends takes everything its command started with it.** A process that a command was just starting when the access ended could go on running.
- **On a Mac, nfltr no longer closes a file it still uses.** When it stopped watching a folder just as a file in it was replaced, it could close another of its own open files, and what used that file failed with "bad file descriptor".

## v2.1.148 {#v2-1-148}

### Fixes and additions {#v2-1-148-fixes}

- **A paired phone shows your computer by its own name.** It showed the name the computer has in your organisation, such as `cli-7f3a`. It is now the name in System Settings on a Mac, else the host name. A phone that is paired already takes it by itself after its next send, once the computer and the app on the phone have this version. For a computer with no account, pair again.
- **Pairing asks the same thing on both screens.** The phone says to confirm on your computer, and the button there says "Yes, my phone says so"; in a terminal it is still Enter. `nfltr inbox pair` also counts only an Enter pressed after its question. One typed or pasted earlier paired whoever read the QR.
- **A phone that finishes pairing first is paired on your computer too.** The phone could say it was paired while the computer reported an error, when the phone closed the connection a moment before the computer did.
- **You can pass your access on to somebody of another organisation, such as a vendor's engineer.** The engineer sends you the line that `nfltr access key` prints. `nfltr access pass crm/web LINE --for 4h` lets them in after you compared a code by phone, and `--more 1` lets them hand it to a colleague of theirs. It ends at its time, when you revoke it, when you lose the access, and when the vendor removes the engineer. The audit names everybody a session stands on. The root allows it per rule with a word of its own: `nfltr access allow WHO SERVICE --pass-on 1 --outside`. The rules you have stay as they are and let access go to colleagues only. See [Pass access on](/docs/guides/organisations#pass-on-outside).
- **Passing on to another organisation needs this version** on both people's machines, on the one that serves and on your issuer's machine. An older one refuses it by name, and the message says which machine to update. Your relay needs no update.
- **An app learns when a caller is of another organisation.** A service with `identity: http` gets the header `Nfltr-Foreign: 1` for a caller let in by a grant or a pass of another organisation, and `foreign` in the signed assertion. The names in the other headers are then that organisation's own. `identity: proxy-v2` had this already for grants.
- **A removal counts also after a recovery key was replaced in two runs.** `nfltr org recovery-key` says to run it again when the organisation changed in the meantime, and then the same replacement is signed a second time. A machine that had already been handed the first one refused the second and everything after it, among it the removal of a machine. It went on letting that one in for up to 7 days, and after that it let nobody in. Such a machine now takes both as one replacement. The key you replaced gets nothing back. An organisation that works with yours follows the replacement as well. Machines that were stuck this way go on by themselves after `nfltr update`.
- **`nfltr forward` goes on after your organisation's machine was away for a day.** When the list of revoked machines ran out within ten minutes of its last session, a running `nfltr forward`, or a `connect:` entry of `nfltr up`, could refuse every new session for minutes, though a new list was there. It now reads it before the next session.
- **A removal ends everything a machine or a person has at the relay.** A machine that enrolled with the relay more than once, or that signed in to it after it joined the organisation, could keep one of its relay enrolments when it was revoked or its person removed. It reached nothing in the organisation, but it was still a machine of the account. `nfltr machines revoke` and `nfltr people remove` now end all of them, also one that is made later. If you run your own relay, update the relay; then update the machines.
- **A machine has one name.** A laptop that joined by an invite was called `nfltr-2` in the organisation and by its own name at the relay, and `nfltr machines revoke` with one name could leave the other. A new one has its relay name in both. If the organisation gave that name before, the machine takes a number: `ana-laptop-2`. Machines you already have keep their names, and `nfltr machines revoke` takes either.
- **Lost your only laptop? An invite brings you back.** An admin revokes the lost machine and runs `nfltr people invite` with your address again; you join with it on the new one and have the role you had. Until now somebody who had no machine left could not come back under their own address. Every refusal on the way names this one way. The issuer's machine needs this version. See [Join an organisation](/docs/guides/join-an-organisation).
- **`nfltr access log` says `revoked` only when a revoke ended the session.** A session whose client was stopped with Ctrl+C, or lost its connection, could be written as `revoked`. It now says `cut`: the client went without an end. A program that reads the log or the audit export sees `cut` as a new reason.
- **A revoked session always says so.** `nfltr pipe` with its input still open, to a service that had finished sending, ended with exit 0 and no word when the access was revoked. It now says why and exits with 6.
- **A length of time can be in days and weeks.** `--for 2d`, `--ttl 1w`, `--since 3d`, and the same in an `nfltr up` file. One that nfltr does not understand is refused with the ones it does.
- **`nfltr access log` uses your name for a vendor,** the one you gave with `--vendor-name`, beside the organisation id. A short session of theirs no longer has a refused `nfltr-direct` line beside it.
- **`nfltr access grants` no longer lists access that `nfltr org rotate` ended.** Nobody was let in on it.
- **`nfltr machines add` says what the new machine can do:** use and serve what your access rules allow, with no admin powers. It said "may do nothing for you".
- **The access you passed on rests while your own machine has no certificate in force.** A pass went on for its whole time, up to 7 days, when the sign-in of the person who gave it had ended or their machine was past its renewal. It now rests once that machine has been off for up to a day, and works again when it is back and has renewed. Update the machines that serve.
- **A removal ends every machine of the person.** A laptop that enrolled again while its certificate was being renewed could keep its enrolment at the relay, and a machine code made for the person before could still enrol a machine while the removal was under way. An invite that was used without a word to the organisation's list of people left somebody in whom `nfltr people list` showed as invited, and `nfltr people remove` did not end their machine. The issuer now refuses such a join, and a removal ends the machines that joined that way before. Update the issuer's machine, then remove the person again if you removed somebody who was shown as invited.
- **A laptop that two people used ends with either of them.** When one person's laptop was handed to another and joined again, removing one of them could leave its enrolment at the relay live. The removal of either person now ends it, and whoever is still a member joins again.
- **An invited machine gets no name that is kept for another.** The issuer refuses a machine that asks for a name with an open machine code, a name in `approvers`, or a name that only an access rule has. For a name in a rule, an admin runs `nfltr machines add NAME` and gives the code to the person. The invite is not spent, nor is it on the name of a revoked machine. Update the issuer's machine.
- **`nfltr machines revoke` ends the machine you named.** With a relay that lists one id under two names it could revoke the other. A revoke by the relay's id on a machine of an organisation now says the name and asks first; in a script, where nobody can answer, give the name.
- **A machine that follows another organisation takes its changes after a recovery key was replaced in two runs,** also from a record that leaves out an earlier change. It could refuse every later one until somebody took a record by hand.
- **Words from elsewhere are one plain line on your terminal.** The reason of an access request, a machine's name in the access log, what a relay or the other end of a transfer answers, and the giver of a pass could bring line breaks or terminal codes with them, and so look like nfltr's own lines. They are now escaped. `--json` is as before.

## v2.1.147 {#v2-1-147}

### Fixes and additions {#v2-1-147-fixes}

- **A removal counts on every machine that gets it, whatever else the relay handed it.** When a machine is removed just as something else changes, the removal is signed twice. A relay that kept the first copy could hand it to a machine, which then refused later changes as well, among them the removal of another machine. It went on letting that one in for up to 7 days, and after that it let nobody in. Such a machine now takes the removal at once and goes on working. It needs a relay that means harm, and we know of no case. Update every machine: each one decides for itself.
- **A session on a grant goes direct too.** Access that somebody approved for a time stayed on the relay for its whole life, and ended when that connection was lost. It now goes direct between the two machines where that is possible, comes back over the relay when the direct path is lost, and still ends with the grant. Only the machine that serves needs this version.
- **A small file sent into an inbox from a browser arrives in seconds.** One of 1.2 MB could take over 10 seconds when the relay was far away: the page changed to the direct path when the file had already gone, and waited to hear that it had arrived. It now stays on the relay unless a second or more is left to send, and it starts sooner. The page also says that it connects to the machine, not to a sender. The machine needs this version for all of it.
- **A transfer that lost its direct connection gets it back in seconds.** When the Wi-Fi went off and on, or a device got a new address, a share went on over the relay and could stay there for up to 20 seconds, sometimes a minute, although the two devices could reach each other again. It is direct again about 1 to 2 seconds after the network is back, and about 5 seconds when the device does not notice the change itself. Nothing is sent twice or lost. Both devices need this version for the shortest times.
- **An invite is shown even when its access rule could not be sent.** `nfltr people invite ana@example.com --allow db-1/pg` makes the invite first and then sends the rule. When the relay went away in between, or the issuer was slow, the command ended with an error and never showed the invite, although it was made. It is now shown as soon as it is made. The error then says what did not happen and names the command that finishes it. An invite that could not be written to its `--out` file is shown on the terminal as well, and `nfltr machines add` shows its code when only the relay's part of it failed.
- **`nfltr login --machine NAME --join` keeps the name.** With a code made for several names (`nfltr machines add 'ci-*'`), or with a relay's own code, the login dropped NAME and the machine joined under another one. A name that the code is not for is now refused before the sign-in.
- **You can pass your access on, for a while.** `nfltr access pass db-1/pg ben-laptop --until fri` prints one line; on `ben-laptop`, `nfltr access take LINE` uses it. Nobody has to approve it, and the audit names both of you. `nfltr access revoke` ends it, also in a running session. The root allows it per rule: `nfltr access allow WHO SERVICE --pass-on 1`. Until then nobody can pass anything on. See [Pass access on](/docs/guides/organisations#pass-on).
- **A command can use a service with no key of its own.** `nfltr access pass db-1/pg --for 2h -- ./report` gives the command a port on this machine in `$NFLTR_DB_1_PG` and ends the access when the command ends. The key stays in the nfltr process.
- **Passing on needs this version on both people's machines and on the one that serves.** An older serving machine reads the new rule as the rule it was and refuses a pass.
- **A revoke of somebody's grant reaches the serving machine sooner while the issuer is off.** In the first seconds after a grant's first session it could take ten.
- **After `nfltr machines revoke`, the next person can join again.** A machine that joins by an invite is named `nfltr-1`, `nfltr-2` and so on. Once one was revoked, the next to join was given its name again, and the organisation's issuer never certifies a revoked name: every new invite was refused with `nfltr-2 is revoked`. The next machine now takes a name nobody had. Update the machine that joins.
- **After `nfltr org rotate`, a machine that only uses services gets in again.** A laptop that serves nothing took the new root but not the new issuer's revocation list, so every `nfltr pipe` from it was refused with `no CRL of the issuer: fail closed`, for as long as nothing else on it fetched the list. It now reads the list before its first session. Its first command after the rotation also waits, up to 10 seconds, until the laptop's service renewed it; it was refused, and the second one worked. Update the laptop; nothing changes on the machines that serve.
- **`nfltr org rotate` asks for the new passphrase twice, not three times.** Whoever pressed Enter at the third question had an organisation that let nobody in until the command was run again.
- **Pass access on by address.** `nfltr access pass db-1/pg ben@example.com` finds the colleague's machine when they have one. A machine that joined by an invite is called `nfltr-2` or the like, which few people know. A name that is no machine of the organisation is refused with the names that are.
- **An invite on your own relay says when it really ends.** The words to send named the invite's week, but the relay code in it lasts an hour.
- **A machine that joined by an invite is told what it can do next.** On your own relay it cannot serve before it has its organisation name there too. `nfltr join` said "Next: nfltr serve" all the same, and `nfltr serve` then named a command that was refused. Both now name commands that work.
- **Refusals that name the next command.** `nfltr relay machines code --account NAME` lists the machines the relay has when it has no NAME, and says which user to run as when it may not read the relay's files. `nfltr join` says to use the same code again when the relay did not answer. `nfltr people invite` for somebody who is already in says what to do when they have no machine left.
- **`nfltr login --relay HOST:PORT --code-file` takes the rest from a relay code.** The code carries the relay's URL and the fingerprint of its certificate, so `--proxy-url` and `--cert-sha256` can be left out. Without the second, a relay with a self-signed certificate was refused.
- **An approved request says how to fetch the grant.** `nfltr access request` and the refusal both name `nfltr access grants`, which the machine that asked runs once. A request to another organisation for longer than a day says that it gets a day at most.
- **`nfltr machines revoke` gives the same times as the guide:** seconds, 10 minutes when the relay withholds the change, 1 hour when it replays an older status. It said up to 24 hours.
- **`nfltr org init` no longer claims to run after a restart** when Linux refused to let it (`loginctl enable-linger`), and prints that warning once.
- **A sender that cancels in the middle of a file is no longer told that the other side may not know.** The other side had read the cancel, took it for a refusal and hung up before it confirmed it.
- **Pairing a phone on a bad connection ends the same way on both sides.** Where one packet in eight was lost, the computer could say "paired" and the phone "pairing lost". The computer hung up right after its last word, and a lost packet took that word back. It now waits until the relay holds it. If the connection breaks at that very moment, both say that they are not paired. This is for `nfltr inbox pair` and the computer app.
- **The way for a phone to send to your own computer without an account is in place.** No app uses it yet, and it is off at nfltr.xyz until one does. When no direct connection is possible, such a file goes on by a one-time share, inside the free limits, and goes on where it was after the connection or the app was gone.

## v2.1.146 {#v2-1-146}

### Behaviour changes {#v2-1-146-behaviour}

- **In a new organisation, replacing the root takes both recovery keys.** `nfltr org rotate` takes `--recovery-key-file` twice, or finds `FILE.2` beside `FILE`. So keep the two files in two places: until now one of them alone was enough to take an organisation over. Machines that join an organisation made with this version need this version.
- **Organisations you already have go on as they are, with one recovery key, until you change it.** The first time you replace a recovery key, or rotate with both, two keys are needed from then on. There is no way back. The command says so and asks first.
  - **Update every machine before you do it:** the issuer's machine first, then an admin's, then the rest. If you run your own relay, update it before all of them: an older one refuses your access rules after a rotation with both keys, and then nobody is let in. If another organisation works with yours, its machines need this version as well.
  - A machine not updated by then does not take the change. It still trusts the key you replaced, goes on for up to 7 days, and then lets nobody in. After a rotation with both keys it lets nobody in at once. Its log says to update; `nfltr update` there puts it right.
- **A member can no longer shut out a machine that is added after them.** A member who may add machines could keep a later machine of somebody else out of the organisation for good. A member still removes their own machines, but a removal made aside from the organisation's own log no longer reaches a machine that joined another way; a removal by an admin or the owner counts everywhere, as before. Remove a lost or stolen machine from an admin's machine: that also ends what it signed aside from the log. Machines on an older version go on refusing the machine that was shut out, until they are updated. So update everything, not only the machine that is refused.
- **Every machine now checks what only the issuer's machine checked.** Once two keys decide your organisation (a new one, or after your first replacement), every machine refuses a code or an invite that is good for more than 30 days, a code of the old form (one that names no machines) and whoever joins with one, and a new machine whose name is not made of `a-z`, `0-9` and `-`. What your organisation already has stays as it is.

### Fixes and additions {#v2-1-146-fixes}

- **A lost or stolen recovery key can be replaced.** `nfltr org recovery-key --keep FILE` on the machine with the root: `FILE` is the recovery key you still trust, and a new one takes the place of the other. Until now the two recovery keys could never be changed. nfltr then asks again whether both keys are in a safe place. See [A lost or stolen recovery key](/docs/guides/organisations#recovery-key).
- **`nfltr org status` shows both recovery keys on every machine,** and when each was replaced. A change you did not make means that somebody holds two of your organisation's three keys.
- **Later versions can add to an organisation without stopping older machines.** Each new kind of entry in the member log now says whether a machine has to understand it. One that need not is passed over, and `nfltr org status` names it as unknown to this version. One that must be understood stops the machine with `nfltr update`, as before.
- **Another organisation that works with yours cannot flood it with requests.** It could ask for a service, give the request back and ask again without end, and in hours your list of revoked access grew too large for the relay. One organisation can now ask 16 times a day, all others together 128 times.
- **A list of revoked access that is too long says so.** The relay keeps a copy of that list for the time its mailbox does not answer. A list over 64 KiB did not fit, and the older one stayed there without a word. Now the copy says that it is incomplete, and a machine that reads that goes to the mailbox. While the mailbox does not answer, such a machine keeps the list it has and lets nobody in once that list is a day old, as before.
- **One person can no longer fill that list.** Somebody who asked for access and gave it back all day long made it grow by two lines each time. One person can now have 512 requests whose access has not ended yet; the next one is refused, with the reason. Access that was given back leaves the list when it would have ended anyway. Revoking always works.
- **A removed member cannot hold its removal back.** With entries that count for nothing it could keep the news from machines that only hear it from other machines. What counts now goes first.
- **`nfltr machines revoke` says when it did half of the work.** On the issuer's machine without an admin's key, the machine stays in the member log. The command names the one for an admin's machine.

## v2.1.145 {#v2-1-145}

### Behaviour changes {#v2-1-145-behaviour}

- **`nfltr login` writes the recovery keys where `nfltr org init` does.** A first login that makes your organisation puts both files into `~/nfltr-recovery` instead of `~/nfltr-org-recovery.key` in your home directory. Like `nfltr org init`, it now makes no organisation when your home directory is a git work tree, where a commit would publish the keys: the machine stays signed in, and the message names the command that takes another place. Files from earlier versions stay where they are and stay good.
- **`nfltr org init` and a first `nfltr login` end with one question:** are both recovery keys in a safe place off this machine? Enter means not yet. Only a terminal is asked; a script sees one more line of output.

### Fixes and additions {#v2-1-145-fixes}

- **nfltr reminds you of the recovery keys until they are safe.** If the machine with your organisation is lost, the two recovery keys are the only way back. `nfltr status` on that machine says so until you have moved both files away and answered yes; `nfltr org init`, run again, asks. A yes is not taken while a file is still in its place on this machine. This includes organisations made with earlier versions. The relay learns whether you said yes, and nothing else about the keys.
- **Inviting somebody can end the rule that lets everyone use everything.** A new organisation lets each of its machines use every service. `nfltr people invite ana@example.com --allow db-1/pg` now asks whether to end that rule, and signs the invite and both changes with one passphrase or Touch ID. An invite without `--allow` says what the person will be able to use.
- **The words that go with an invite are one command.** They install nfltr and ask for the invite: the person you invite needs to read nothing first.

## v2.1.144 {#v2-1-144}

### Fixes and additions {#v2-1-144-fixes}

- **An inbox in a bucket: `nfltr up` stays under 300 MiB with 4 senders at once.** The guide said 256 MiB. On a machine that is very busy with other work we measured up to 267 MiB.
- **A share opens in Chrome by its code or link again.** The page said that the relay could not be reached. The apps and `nfltr receive` were not affected.
- **Links to and from an inbox open in Chrome also when your machine uses nfltr.xyz itself as its relay.** The page said that the relay could not be reached, and `nfltr inbox link` said that a browser cannot open the link. The page is fixed for links you already gave out.
- **An inbox can keep its files in S3 storage.** `nfltr inbox on --store s3://my-files/inbox --endpoint https://s3.example.com` receives as before and puts the files into a bucket: Amazon S3, Cloudflare R2, Hetzner, MinIO or another store with the S3 interface. A machine with 512 MB of memory and little disk is enough, also for files larger than both. The keys stay on that machine, in `~/.aws/credentials`. Senders notice nothing and need no update. A file shows in the bucket only once it is whole, and a transfer that was cut goes on where it was. Links, codes and `nfltr inbox send` give out what lies there. When the store fails, the sender and `nfltr inbox` say so, and a link stays good until it is back. In the bucket the files are as they were sent, so your provider can read them. See [Send files and messages](/docs/guides/send-files-and-messages#bucket).
- **A link to a file in a bucket can come straight from the bucket.** It works with the inbox's machine off, for 7 days, and downloads under the file's own name. The storage provider sees each download and could read the file, and downloads are not counted. This is the default where others can reach the bucket over HTTPS; `--link-from machine` on `nfltr inbox send` or `nfltr inbox on` gives links through the machine as before, end to end encrypted, counted, and ended when you say. What is printed says which kind you got. `nfltr inbox revoke 1 --rename` ends one straight from the bucket. See [the two kinds of link](/docs/guides/send-files-and-messages#bucket-link).
- **A change of the inbox while `nfltr up` starts is no longer missed.** `nfltr inbox on` right after the service started could be left unserved until the next change.
- **One link for the files you choose from the inbox.** `nfltr inbox send 3/photo.jpg 5 7` makes one link to a file of item 3 and to all of items 5 and 7. Whoever has it sees and downloads those files and nothing else of these items. `--once`, `--code` and sending to a machine work the same way: `nfltr inbox send 3 5 7 laptop`. The link's 7 days, 20 downloads and 5 GB are for all the files together, `nfltr inbox` lists it once, and one `nfltr inbox revoke` ends it. If two files have the same name, each arrives in a folder of its item, such as `item-3/photo.jpg`. Files that lie in a bucket can be chosen too; that link goes through your machine. Only the machine that has the files needs this version. See [Send files and messages](/docs/guides/send-files-and-messages#several-files-one-link).
- **In `nfltr inbox send`, a number is always an item.** To send to a machine that is really named `5`, write `nfltr inbox send 3 5/inbox`.
- **`nfltr up` and `nfltr http` no longer stop when the computer sleeps for some seconds just as they start.** They waited for their share address while the computer slept, found the time over when it woke, and ended with "no share URL". They now ask again.
- **A program that serves with the SDK no longer waits 10 minutes to close a connection whose client has gone.** It could happen to a connection opened just as the relay was slow to reach the machine. Closing now returns at once, with an error, as the client did not take the end.
- **A share the sender cancels always says so.** Now and then the receiving device said "the receiver refused" instead.
- **`nfltr up --drain 2m` lets open sessions run for the 2 minutes.** When the service stopped, sessions through the relay were cut after 30 seconds, however long a `--drain` you gave. The machine that serves needs this version; the relay does not.
- **A rolling update keeps the old process's sessions for its `--drain`, up to 10 minutes.** When the new process reached another replica of the relay, the sessions of the old one were cut after 30 seconds. Both the serving machine and the relay need this version. With an older relay the 30 seconds stay, and the old process warns of them when it stops.
- **`nfltr up` starts when the relay is slow to give out share addresses.** It asked for them before it answered the relay, so a start with many shares that took over 45 seconds ended with an error. It answers the relay first now, and visitors who come meanwhile. If the connection drops during the start, it connects again and asks for the missing address again.

## v2.1.143 {#v2-1-143}

### Behaviour changes {#v2-1-143-behaviour}

- **The link to something in an inbox is now an `https://` link.** `nfltr cp --link` and `nfltr inbox send 3` print `https://ferry.nfltr.xyz/i#...` where v2.1.142 printed `nf1...`. In a script, add `--address` to get the plain address as before. Links you gave out stay good. `nfltr receive` of v2.1.142 takes only the plain address: update it, or open the link in a browser.

### Fixes and additions {#v2-1-143-fixes}

- **A link to something in an inbox opens in a browser.** Whoever you give it to clicks it, sees what it gives, how large it is and from which machine, and downloads, with no account and nothing to install. The machine that made the link has to be on, and needs this version. It still counts the 20 downloads and the 7 days itself; the relay stores nothing. The apps do not open these links yet. See [Send files and messages](/docs/guides/send-files-and-messages).
- **A link for one device.** `nfltr cp report.pdf nas/inbox --link --once`, or `nfltr inbox send 3 --once`: only the first device that accepts gets the files. Everybody after it reads that the link was already used, and `nfltr inbox` shows you when that was.
- **Whoever has a link into your inbox can send files from a browser.** `nfltr inbox link Support` on your machine prints it, as before. They click it, see whose inbox it is and how much it takes, and choose or drop files and folders, with nothing to install. The page says that the files arrived only once your machine has them whole; if the connection drops it goes on by itself. As with `nfltr-send`, they cannot see or change anything that is there, and your machine keeps the limits. Links you made with v2.1.142 work in the page too, once your machine has this version. The apps do not open these links yet. See [Let somebody outside send to you](/docs/guides/send-files-and-messages#let-somebody-outside-send-to-you).
- **A send into an inbox stops when that machine goes away.** If the machine was restarted in the middle of a file, the sender could go on sending the rest of it to nobody before it noticed, and then not know whether the file had arrived. Now it stops at once and sends only what is missing when the machine is back. This needs this version where the files are sent from.
- **A link that is over says why.** It has expired, was used up, was ended by its owner, or its files have changed. Until now it looked the same as a machine that was off.

## v2.1.142 {#v2-1-142}

There is no v2.1.141: its changes are in this release.

### Behaviour changes {#v2-1-142-behaviour}

- **If you have an organisation, update the issuer's machine first, then an admin's machine, then the rest within 4 days.** The checkpoint an admin's machine signs has a new form, and there is no way back to the old one. The issuer's machine is the one where you ran `nfltr org init`, unless you moved the issuer; for most people it is also the admin's. Its service signs the new checkpoint as soon as it starts, and nothing is interrupted.
  - A machine updated before that lets nobody in and opens no organisation session until the new checkpoint exists. It then works again within seconds. `nfltr org status` on it says so.
  - A machine not yet updated keeps working on its last checkpoint. That runs out 4 to 7 days after you updated the admin's machine, and then the machine lets nobody in until it is updated.
  - If the admin's machine was updated before the issuer's, restart its service after the issuer's update, or wait up to an hour.
  - Where members of another organisation use your machines, or you use theirs, both organisations have to update. While only one has, sessions between the two can be refused; sessions inside each are not affected.
  - The relay can be updated at any time; it makes no difference here.

### Fixes and additions {#v2-1-142-fixes}

- **A link to what you sent, served by the machine that received it.** `nfltr cp report.pdf nas/inbox --link` ends with a link, and your machine can be switched off then. Whoever has the link runs `nfltr receive` and pastes it, with no account. It is good for 7 days or 20 downloads, up to 5 GB, and survives a restart of `nas`. The owner of `nas` allows it once with `nfltr inbox on --links`; `nfltr inbox revoke` ends a link. `nas` and your machine need this version. The browser page and the apps do not open these links yet. See [Send files and messages](/docs/guides/send-files-and-messages).
- **Send on what an inbox received.** `nfltr inbox` now numbers what arrived. `nfltr inbox send 3 laptop` sends item 3 to another machine's inbox as `nfltr cp` does, and `nfltr inbox send 3` makes a link to it. What arrived before this version has to be sent with `nfltr cp`.
- **A short code for something in an inbox.** `nfltr cp report.pdf nas/inbox --code` ends with a code, and the same code as a link: for one device and 10 minutes, up to 5 GB. The Ferryit apps, a browser and `nfltr receive` open it as they are, and `nas` shares the files, so your machine can be switched off. `nfltr inbox send 3 --code` on `nas` makes one for any item, and `nfltr inbox revoke 3` ends it. `nfltr inbox on --links` now allows codes too: where links are already on, whoever may send into that inbox can ask for a code to what they sent. `nas` and your machine need this version. See [Send files and messages](/docs/guides/send-files-and-messages#a-code-for-a-phone-from-the-inbox).
- **`nfltr inbox on` without `--dir` keeps the directory the inbox has.** Until now it went back to `~/Downloads/nfltr`.
- **Somebody outside your organisation can send files into your inbox, and do nothing else with it.** `nfltr inbox link Support` prints a link for a support page: whoever has it runs `nfltr-send send '<link>' logs.tar`, with no account. `nfltr inbox pair` shows a QR that lets one computer of yours in, and no copy of what it read: `nfltr-send pair`, then `nfltr-send send --to nas report.pdf`. The sender gets a receipt with the hash of what arrived. It cannot read or list what is there, and learns no name. Each transfer lands in a directory of its own. You set how much, for how long and how many bytes a day through the relay; `nfltr inbox grants` lists who can send, and `nfltr inbox revoke g1` ends one, which the sender is told. The machine with the inbox and `nfltr-send` need this version. The browser page and the apps cannot send into an inbox yet. See [Send files and messages](/docs/guides/send-files-and-messages).
- **An `nfltr up` that another one replaced stops as soon as its last session is over.** On a busy relay it could stay for up to half a minute longer, although every client had left, and an update that waits for it took that much longer. Now and then the relay did not tell it that a session was over. Nothing that was sent was lost. This needs this version on the relay.
- **A removed access rule ends within 7 days even if the issuer and the relay both hide it.** Each of them says itself that the rules it passes on are the newest. The checkpoint, which an admin's machine signs every 3 days, now names the newest rules and members the root signed. A machine that has seen it lets nobody in by older ones, also after a restart. What remains: until the next checkpoint reaches a machine, a relay or an issuer that lies can keep it on the old rules, for at most 7 days, and you see it only afterwards. [How to see it](/docs/guides/organisations#checkpoint).
- **`nfltr org status` shows which rules the last checkpoint names and which are in force.** On a member it shows the newest it was told of, and exits 1 while it holds older ones.
- **Restoring an issuer from an old copy keeps your newest access rules.** It takes them from what it last published, not from the copy.
- **A phone that leaves the app before the other person entered the code no longer loses the transfer.** You make a code, switch to another app to send it, and come back when the other person has entered it. When the code was entered at another relay than yours, both screens could then wait for 45 seconds and say that the other side did not finish connecting; about 1 in 100 did. This needs this version on the relay, not on the devices.
- **A Mac that sends fast over Wi-Fi keeps its direct connection.** macOS refuses to take a packet for a moment when its Wi-Fi queue is full. nfltr took that for the end of the connection: every few seconds the transfer went silent for about 5 seconds and then went on through the relay, more slowly, until a new direct connection was there. Now it waits for the queue. This is for every direct connection, not only `nfltr send` and `nfltr cp`. The machine that sends needs this version.
- **A machine that changes networks is reached again at once.** When its new connection began while the old ones were still closing, the relay could go on sending on the old ones for a while.

## v2.1.140 {#v2-1-140}

### Fixes and additions {#v2-1-140-fixes}

- **In the browser, a transfer now starts even when the connection drops just after the code was entered.** The page connects again by itself and goes on with the same code; before, it could say that the code was already used, or wait without end. This needs this version on the relay. The apps and `nfltr` do the same when the code was entered at another relay than the sender's. A sender that says nothing more is given up after a minute. The code still works for one device only.
- **`nfltr cp` goes on after a lost connection.** It could wait 30 seconds and then fail with "refused". Now it connects again and is on its way within a few seconds, sending only what is missing. The machine that receives needs this version.
- **`nfltr cp` no longer hangs when the other machine's inbox is switched off or its nfltr stops.** It could show the same progress for almost two minutes. Now it says at once that the inbox was switched off, and after 10 seconds (`--open-timeout`) that a machine is not online, each with the command to run next. When the connection ends just before the answer, it says that the files may have arrived and how to check; until now it said that nothing was delivered.
- **`nfltr inbox` lists a file as soon as it is there.** When the sending `nfltr cp` was stopped right at the end, the entry came up to 15 seconds after the file.
- **A change of network before the transfer starts no longer holds it up.** You hand over the code and walk off, and your phone leaves the Wi-Fi before the other person accepts. Until now their Accept reached you only about 40 seconds later, and both screens did nothing meanwhile. Now it arrives within a second or so of the phone having a network again, on either side. If the system does not say that the network changed, as after a restart of the router, it can still take up to 45 seconds. The device that changes its network needs this version.

## v2.1.139 {#v2-1-139}

### Behaviour changes {#v2-1-139-behaviour}

- **One person can have 32 access requests open, and make 256 a day.** The next one is refused until one is answered, given back or a day old. A request may be at most 16 KiB.
- **Where the relay renews your organisation's machines, update the relay first, then every machine within a day.** The relay's signature has a new form. A machine not yet updated lets in the machines the relay renewed for up to 24 hours after the relay's update, and then no more until it is updated. A machine updated before the relay refuses them until about 10 minutes after the relay is updated, and if the relay renewed it, it cannot reach any other machine until then either. Machines your own issuer renews keep reaching each other. If the relay is out of reach for an hour, access rules end for the machines it renewed, as they already did for all others.

### Fixes and additions {#v2-1-139-fixes}

- **A transfer goes direct sooner.** With 90 ms between the devices, it now takes about 1 second after the receiver accepts, before 1.7 seconds. Both devices need this version for the whole gain.
- **A transfer on a poor Wi-Fi rarely crawls from its start any more.** When packets were lost in its first second, the relay could take the low speed of that moment for the speed of the line, and needed up to half a minute to find the real one. This needs this version on the relay.
- **An organisation's rules reach its machines however many requests are open.** The issuer publishes the access rules, the members and the open requests together, and a relay takes at most 1 MiB of it. A very long list of requests made it too large, and machines would have stopped using the rules after an hour. The issuer now leaves out requests first, from whoever has the most.
- **`nfltr access revoke` ends a grant at once also when the issuer is off.** A revoke reaches the machine that serves directly. Until now it ended only grants that had reached it directly too; one the issuer had passed on ran for up to a day more.
- **A revoked machine is on every machine's SSH revocation list at once.** Where the relay renews an organisation's machines, one could miss the newest list for up to an hour, and longer while the issuer was off.
- **A session of a machine its own organisation removed ends sooner.** When another organisation's machine is let in by a grant, news of that organisation now has every open session checked again. Until now only a new root did, and the session could go on for up to a day.
- **An access that ended while a machine slept ends within a minute of it waking.** The timer of a session stood still during the sleep, so an open session or shell could go on for as long as the machine had slept.
- **A machine can join only under a name that works.** A code that allowed any name also took `web/1` or `*`, which no rule or address can name, and the name stayed in the member log for good. The issuer now refuses it, and the code can be used again with another name. Names already there keep working.
- **A removed access rule ends within an hour also for the machines the relay renews.** A relay that kept back what you signed could keep the old rule working for up to 7 days, and the old member list with it. The relay's signature now names the newest version you signed. A machine that does not hold that version lets in no machine the relay renewed until it does, and rules end an hour after the relay last confirmed them. Only a relay that signs something false can still keep an old rule, for up to 7 days; `nfltr access remove` says so.
- **When access to a shell ends, everything its command started ends too.** `nfltr serve --ssh` closed the connection and stopped the shell when the access rule was removed, but a program the shell had started could run on. It now stops the whole process group. A connection the user drops still leaves a command without a terminal running, as with OpenSSH.
- **A grant sent directly to a machine runs at most 7 days.** The machine that serves checks this itself now. Before, changed software on both the requesting and the approving side could agree on a longer one.
- **Requests that are refused over and over no longer fill the issuer's log.** It keeps at most 16 a day from senders it does not know and 64 from each machine or person it does, and says how many more there were.
- **A transfer whose start fails on a bad line tries again by itself.** When the first connection was lost, by poor Wi-Fi or a network that went away for a moment, the transfer ended before its first byte and needed a new code. The receiving device now tries for up to 4 minutes, as a running transfer does, with the same code and without asking again. The sending device tries for some seconds before it shows a code. A wrong code or a refusal still ends at once.
- **Leave the app to pass the code on, and the code still works.** A phone pauses an app soon after it leaves the screen, and about a minute later the share was over: the code just sent in a message was dead, and so was a transfer under way. Now the share waits up to 10 minutes for the paused phone. Whoever enters the code meanwhile reads that the sender's phone paused Ferryit, to ask them to open it, and how long this waits; when the sender is back the two devices connect by themselves. A transfer under way goes on where it was. After 10 minutes both devices say whose pause it was. The code itself lasts as long as before. This needs this version on both devices and on the relay, and an app that says when it is paused; with an older one on any side the share ends as before.

## v2.1.138 {#v2-1-138}

### Fixes and additions {#v2-1-138-fixes}

- **A slow save in the browser no longer moves a transfer to the relay for good.** While the receive page waited for the browser to save, that time counted against the direct path, and a fast one was given up as slow.
- **A guide takes one person into your organisation and out again:** [Add a person to your organisation](/docs/guides/join-an-organisation). On the way, `nfltr people invite --allow` now says when another rule lets the person use more, `nfltr people remove` refuses an address that was never in instead of saying "removed", `nfltr login --join` refuses a text that is no invite before it opens the browser, and an invited machine takes its host name without asking.
- **A direct connection found behind a mobile network is no longer dropped at once.** When one of the two networks gives every connection a new outside port, the devices guess at it. The sending device could close the connection a right guess had made: before the last packet that sets it up had arrived, or because two guesses were right and it kept the other one. The transfer then stayed on the relay for about 12 minutes. In our tests that was about 1 such connection in 8. This needs this version on the sending device.
- **A transfer goes direct as soon as the network allows it.** When a device joined another network during a transfer through a relay, it could take up to 10 minutes until the next try for a direct path. The next try now starts at once. When only the sending device moved and the receiver's router drops its packets, the wait is as before.
- **More phones on mobile networks get a direct transfer.** Many mobile networks give every connection a new outside port. The relay now answers on a second port, so a device can find that out and look for a direct path anyway. Before, such a transfer nearly always went through the relay.
- **A role change or a removal approved from the dashboard now takes full effect.** `nfltr access approve` changed the role or removed the person at the issuer only. A person made a member again kept the admin key of their machine, though the request said done; and the removal of an admin stopped half way, and trying again did not finish it. A request now does exactly what `nfltr people set` and `nfltr people remove` do, and says done only once the organisation's member log holds the change. If it stops part way, ask again or run the command, and the rest is done. Update `nfltr` on the machine that holds the root and on the one that runs the issuer.
- **Check your organisation once after the update:** `nfltr org status` on the issuer's machine names each person whose role and admin key do not match, with the command that puts it right. `nfltr people set EMAIL member` takes a leftover key away and now says so.
- **A removal that stopped half way can be finished.** `nfltr people remove EMAIL` again does what is missing, also on an admin's own machine.
- **An admin who was made a member can be made an admin again only with a new machine name.** The member log never gives a key its admin power back. The command used to say "is admin from now" though the machine got no admin key; it is now refused before the passphrase when no machine of the person can hold one, and names the steps.
- **Roles and removals work after the issuer moved to another machine.** From the second change on, the root's machine was told to sign it again.
- **A transfer through a relay that started on TCP goes back to QUIC while it runs.** When the first QUIC connection to the relay failed, on Wi-Fi that loses packets in bursts for example, that device used the much slower TCP for the whole transfer. It now keeps trying QUIC and moves over, as a rule within about 15 seconds of the network letting it through. Where UDP is blocked for good it stops after 40 tries.
- **A direct transfer no longer stops for good when the way between the devices starts losing large packets.** That can happen when a route changes or a VPN comes up on the way. The transfer now goes on with smaller packets within a second or two, or over the relay within about five seconds when nothing gets through. The sending device has to be on this version.

## v2.1.136 {#v2-1-136}

Update every machine of an organisation to this version, the issuer first: an older one still takes a join that the new rule refuses.

### Fixes and additions {#v2-1-136-fixes}

- **An invite to an organisation ends when it should.** A cancelled invite, and one whose maker was removed or lost the right to invite, could still be used to join. Every machine of the organisation now refuses such a join, and `nfltr people remove` writes the cancel down for all of them.
- **Expired invites and join codes are refused by every machine.** Before, only the issuer checked the date. An invite lives at most 30 days.
- **A machine that meets an organisation change it does not know stops there and says to run `nfltr update`.**

## v2.1.135 {#v2-1-135}

### Fixes and additions {#v2-1-135-fixes}

- **Sending through a relay stays fast when the sender's network loses packets.** The sender's part of the way was TCP alone, and with one packet in 200 lost and 165 ms of delay a file went at 0.2 MB/s. It now uses QUIC where UDP gets through, and goes at about 5 MB/s there; where UDP is blocked it uses TCP as before. This needs this version on the sending device and on the relay.
- **Sending files takes less memory.** At ordinary Wi-Fi speed a send holds about 60 MB at most instead of up to 180, at the same speed. The Android app gives the memory back when the send ends; before, it held it until the app was closed.
- **Direct transfers use less processor time.** While the path loses nothing, the receiver confirms data a third as often: about an eighth less processor time to receive and a fifth less to send at ordinary Wi-Fi speed. The sending side has to be on this version.

## v2.1.134 {#v2-1-134}

### Fixes and additions {#v2-1-134-fixes}

- **A sender that stopped is named sooner.** When the sending device stopped during a transfer through a relay, the receiver said "The other device stopped responding" only once everything already on its way was in: over 30 seconds later where UDP is blocked, and on a slow line never. It now says so within about 24 seconds. A transfer goes on for as long as before. A receive in the browser is unchanged.
- **A transfer goes on when a network changes its address more than twice.** When a home router or a mobile network gave the connection a new outside address for the third time, a direct transfer ended.
- **Stopping one transfer never ends the others on the same connection.** At the wrong moment, a cancelled session could close the connection it shared with others.
- **A relay gives up on time when the next relay stays silent.** When two relays passed a connection on over QUIC and the second never answered, the first waited for it without end instead of telling the device that asked.
- **Ferryit's transfer details say why a transfer is not direct.** They name what stopped it, the kind of network at each end, whether each device offered IPv6, and how this device's own connection does.
- **A transfer stops trying for a direct path sooner where none can work.** When both networks give every connection a new outside port and they do not both have IPv6, it stops after about 5 seconds instead of about 15.

## v2.1.133 {#v2-1-133}

There is no v2.1.132: its changes are in this release.

### Behaviour changes {#v2-1-133-behaviour}

- **A join code made before v2.1.128 adds no machine any more.** `nfltr join` with such a code is refused and names the command for a new one. Machines that joined with one keep working, and an existing organisation needs no step.

### Fixes and additions {#v2-1-133-fixes}

- **Two devices on the same Wi-Fi can share with no internet.** When no relay answers, `nfltr send` gives a code or link for this network, and `nfltr receive` connects straight to the sender with it, end-to-end encrypted as always. It takes up to 7 seconds to find out that no relay is there. It is never used with `--relay-only` or with a relay you named. Both devices need this version.
- **A disk that fills up during a transfer is named too.** When the receiver ran out of space after the first bytes, both people were shown a bare error, and the sender was shown a path of the receiver's computer. Both now read that the space is missing, and the sender stops sending at once.
- **A receive that stopped names the right cause.** A disk that failed was called a lost connection, and a network that was gone before the first byte was shown as a bare error.
- **Renewing an issuer that has not changed needs no `--groups`.** `nfltr org issuer sign` compares the request with the newest certificate the root signed, and signs when nothing was added. A request that adds a group is refused before the passphrase, and the message names the group.
- **The Ferryit pages use less processor time during a transfer:** the logo no longer moves.
- **A program that sent files lets go of the memory at once.** After 400 MB it kept about 120 MB for half a minute; now it keeps 18 MB. On Linux, a direct receive over an ordinary Wi-Fi also uses less processor time.
- **A share starts sooner.** With 90 ms of delay between the two devices, the first part of a file is there after about 1.2 seconds instead of 1.9, directly or through a relay, and the whole transfer ends sooner too. The apps in the stores keep working with it, as sender and as receiver.
- **A code is no longer used up by a connection that breaks at the wrong moment.** When the receiver's connection was lost just as the relay took the code, the code was spent and nobody had the share. The receiver now asks again and gets it.
- **After `nfltr up --replace`, the old process never takes the machine's name back.** An old process that had lost its connection before it was told to stop could reconnect later and push the new one out. The relay now refuses it, and it stops. This needs this version on the relay and in the old process.
- **A busy relay uses less memory.** It kept the last part of each finished share for ten minutes. It now lets go of it when the share ends.
- **A full disk is named again.** In v2.1.131, a receiver without enough space was told that the share had ended and to ask for it again. `nfltr receive` now says that the space is missing and what to do.
- **Ten people can open the same address at the same moment.** With a relay's default limits, some of them could be refused, because the connections that look for a direct path used up the address's allowance. Those now leave half of it free.
- **If you run your own relay, update it before `nfltr`.** This version of `nfltr receive` cannot receive through an older relay; the updated relay serves older versions and this one.

## v2.1.131 {#v2-1-131}

### Fixes and additions {#v2-1-131-fixes}

- **`nfltr ssh add` saves a machine to your SSH settings.** After `nfltr ssh add build-box build-box/ssh`, plain `ssh build-box`, `scp`, `rsync` and editors that use SSH reach it, and its access rule is still checked at each connection. `nfltr ssh ls` lists what is saved and `nfltr ssh rm` removes one. See [SSH behind NAT](/docs/guides/ssh-behind-nat).
- **An open session survives `nfltr up --replace` when its direct connection breaks.** In v2.1.126 to v2.1.130 such a session stood still for 10 seconds and then ended. It now goes on through the relay after a few seconds. Update `nfltr` on both machines to get this. An `nf1` address works between this version and an older one only with `--direct off`; organisation machines and file transfers work with both.
- **Receiving into a folder that other programs use is safe.** When a browser or another transfer made a file in the same folder during a receive, `nfltr receive` failed and removed the files it had just saved. It now looks only at its own files.
- **A save that stopped part way is finished.** When the disk filled up or the program was stopped while files were being saved, sharing the same files again answered "already exists". The rest is now saved, nothing is sent again, and both people are told what is saved and what is not.
- **A session whose serving machine restarted ends within seconds, with the reason.** `nfltr forward`, `pipe` and `ssh` waited about 30 seconds and then ended without one. They now say to open the session again.
- **A service whose program is stopped says so at once.** `nfltr pipe` and `nfltr forward` waited 30 seconds and then ended without a reason. They now end within a second and name the program behind the service as what to start.
- **A machine whose access was revoked is told where to look:** `nfltr forward` names `nfltr status`, which shows why and the way back.
- **Transfers use less CPU and memory:** the receiver confirms data less often while it keeps up, and the memory for checking files is reused.
- **The [own relay](/docs/guides/own-relay) guide says who can use your relay,** what works without a certificate, and how to turn that off.

## v2.1.130 {#v2-1-130}

### Fixes and additions {#v2-1-130-fixes}

- **A cut transfer goes on in more cases.** When the sender's copy of the files has another time, or a second try fails before its first byte, the receiver keeps what arrived, and the same files shared again continue from there.
- **Sending through a relay uses less CPU and memory:** the buffer each session writes through is reused instead of made again at nearly every write.
- **`nfltr logout` removes the machine's organisation membership even while another nfltr still runs on it.** It could stop part way and then say that there was nothing to log out.

## v2.1.129 {#v2-1-129}

### Fixes and additions {#v2-1-129-fixes}

- **Transfers no longer stay slow on a network whose delay jumps around, as Wi-Fi's can.** The sender could take an early slow moment for the speed of the whole path and stay there.
- **Two devices on one network connect directly sooner:** in under 2 seconds with the relay up to 150 ms away, instead of 3 to 4. Files usually start on the direct path instead of moving to it.

## v2.1.128 {#v2-1-128}

### Behaviour changes {#v2-1-128-behaviour}

- **Update every machine of an organisation within 7 days, the issuer's machine first, then make a new join code at once.** A machine that is not updated reads no change made after that code. How a machine gets a power it lacks: [Give a machine a power it lacks](/docs/guides/organisations#more-powers).
- **A machine may do only what it was given when it joined.** It holds a power (`approve`, `admin`, `enrol`, `manage-own`) only when its join code or invite names it. After the update, machines of an existing organisation hold none, except those the root delegated: they still serve and reach each other, but one that should approve requests or add machines joins again with a code that says so, for example `nfltr machines add laptop-2 --may admin,enrol`.

### Fixes and additions {#v2-1-128-fixes}

- **A join code names what it may be used for:** the machine's name or a prefix such as `site-*`, its groups and its powers, signed by whoever made it. Nobody can make a code for more than they hold themselves.
- **A machine that only serves can no longer add machines or remove your others.** Someone who takes over one server cannot use it to change the organisation.
- **`nfltr org status` shows what each machine may do,** and warns while the organisation still reads old join codes.
- **A relayed share no longer stalls** when the receiver's confirmation arrives just as the relay's buffer fills. The relay could miss it and hold the next data until a later one came.
- **On your own relay, a code never opens nfltr.xyz's sign-in.** `nfltr join` and `nfltr login --join` say which command makes the relay's own code.
- **Clearer messages** when a session is cut because the other end restarted, when the serving machine's nfltr is too old, and when you revoke a machine on your own relay.

## v2.1.127 {#v2-1-127}

### Fixes and additions {#v2-1-127-fixes}

- **An agent stays reachable when it reconnects quickly.** Two connections of one agent that reached the relay at the same moment, or a reconnect while a relay with several replicas was moving the agent between them, could leave the agent connected but not found by its clients, or end its healthy session. The relay now sets up one connection of an agent at a time, and the agent tries again when it is told to.
- **The page that sends and receives files shows one logo.** It showed a second one while a code waited and while files moved.
- **The Ferryit homepage says how to send from a computer** with `nfltr send` and `nfltr receive`, and links its release notes.

## v2.1.126 {#v2-1-126}

There is no v2.1.125: its changes are in this release.

### Behaviour changes {#v2-1-126-behaviour}

- **Update every machine of an organisation together.** Sessions between machines are now protected end to end up to their last byte, so this release and earlier ones do not connect to each other. `nfltr pipe` exits 0 only when the far end confirmed that it has everything.
- **A machine name now always means a machine of your own organisation.** To reach another organisation's machine, give its id with `--org` on `nfltr ssh`, `pipe`, `forward`, `cp` and `perf`, or `org:` in a `connect:` mapping. A refused name prints the command that reaches it.
- **Relay operators: the health and metrics ports now listen on loopback only by default.** If health probes or metrics scrapes come from another host or a container network, set `INTERNAL_ADDRESS` to the address they reach. `nfltr-relay serve` already used loopback.
- **Relay operators: back up the relay's database before you update.** It moves to a new schema that an older relay refuses to open. Machine codes, enrolment tokens and workload rules made by an admin from now on end when that person stops being an admin; make older ones again to get this.
- **An agent answers a request over its limit with 429 at once,** where the request used to wait. The answer names the limit and the setting that raises it, `CONCURRENCY` (20 by default).
- **A relay whose sign-in provider keeps its keys on another host, as Google does, no longer gives a new organisation a default sign-in rule.** `nfltr login` says so and names `nfltr org sso add`.

### Fixes and additions {#v2-1-126-fixes}

- **SSH without keys:** `nfltr access allow laptop build-box/ssh` lets that machine log in to a service run by `nfltr serve ssh --ssh`. The rule must name both the machine and the service; removing it ends the open shells.
- **Access to another organisation is easier to follow.** `nfltr access grants` shows whether a request is waiting, denied, ended or revoked, a session that was cut says why, and `nfltr access revoke` on the machine that asked gives the access back.
- **Vendors and customers follow each other's root key rotation.** After `nfltr org rotate`, machines of the other organisation take the new root by themselves. `nfltr org partner FILE` takes it by hand, from the `rotation.json` file its owner sends.
- **A group added with `nfltr org issuer renew --groups` can be used at once** on the issuer's machine, and within seconds on the others. Before, `nfltr machines add` refused it for hours.
- **`nfltr inbox on` refuses when another process already serves the machine's name,** and says how to free it. Before, it reported an inbox that received nothing.
- **Revoked access stays revoked** after a restart, a root key rotation or a restore from a backup. `nfltr machines revoke` refuses the machine that holds the organisation's issuer and says how to move it first.
- **Shares finish sooner:** a share ends when its last byte is in, not about 5 seconds later. Where UDP is blocked, a relayed share uses 8 connections, which is several times faster on a network that loses packets.
- **A share says what went wrong:** which side's network stopped answering, that a phone paused the app, or which file changed while it was sent. A path that may still pass through the relay is called "likely direct".
- **A share goes on within seconds of the network's return,** and so do agents. Before, the wait could be minutes. After a relay restart, a large fleet of agents comes back to it.
- **People behind one shared address no longer block each other's shares.** On an office or mobile network, receivers are not refused because others there are sending. Only codes that do not work count against the hourly limit for receiving, 30 by default (`nf1.anon.share_failed_claims_per_hour` on your own relay).
- **A receiver takes only the files it accepted.** An offer with unsafe or repeated file names is refused, and a file name that is not UTF-8 is refused before sending instead of being changed.
- **Receiving in a browser:** a share that was cut goes on in the same tab when the same files are shared again, and shares of several GB can be saved.

## v2.1.124 {#v2-1-124}

### Fixes and additions {#v2-1-124-fixes}

- **Shares open on networks that lose packets.** When a connection to the relay is not up after 2 seconds, another is tried beside it. A relay that never answers is now reported as out of reach.
- **A relayed transfer no longer falls back to slow TCP because one packet was lost** while its faster QUIC connection was being set up.
- **A receive keeps its files when the relay restarts in the middle of a share.** It says that the relay went away, and sharing the same files again continues from there. Before, it could blame a missing account and delete what had arrived.
- **A `nfltr forward` left idle for more than 7 days works again without a restart,** and so do the `connect:` mappings of `nfltr up`.
- **Machines no longer renew their certificates in a tight loop** in the last minute of the organisation's issuer certificate.
- **Relay operators:** a relay whose content is on a separate domain now also serves the share names listed in `nf1.hosts` under its own domain, which answered 404.

## v2.1.123 {#v2-1-123}

### Behaviour changes {#v2-1-123-behaviour}

- **Update both ends before you send files.** The transfer protocol changed: this release and earlier ones refuse each other's transfers, and each side is told to update.
- **Relayed connections now use QUIC where UDP gets through, and TCP where it does not.** On a network that loses packets a relayed transfer is many times faster. `nfltr-relay serve` therefore also listens on its port's UDP: open it in your firewall, or set `AGENT_LINK_QUIC_LISTEN=` (empty) to turn it off.

### Fixes and additions {#v2-1-123-fixes}

- **The sender's progress shows what the receiver has,** not what has left the sender, so 100% means the files arrived.
- **A share from `nfltr send` to a web browser can go direct** instead of through the relay. It stays on the relay when a direct connection fails or is clearly slower.
- **A receive waits out a relay outage** of up to 4 minutes. If it still has to stop, it keeps what arrived and says how to resume. A small file no longer fails at the first dropped connection.
- **A sender that chose relay only is told so,** not that the other side chose it.
- **`nfltr-pipe` says when the other end closed without sending anything,** and what to check, instead of reporting an unknown version.

## v2.1.122 {#v2-1-122}

### Behaviour changes {#v2-1-122-behaviour}

- **The browser page only receives.** To send files, use the app or `nfltr send`.
- **A share leaves a direct connection when the relay is clearly faster,** at least 1.5 times, and says so. A direct connection on the same local network is always kept.

### Fixes and additions {#v2-1-122-fixes}

- **A share's code appears only once the share can be received.** A sender that cannot register with the relay says so and shows no code.
- **Two phones on the same Wi-Fi connect directly again on Android 11 and later,** and a share follows the phone when its network changes. The computer app offers its local addresses again too.
- **`nfltr send` prints a link beside the code,** and the browser page shows whether the transfer is direct or relayed, and why.
- **Replies are no longer cut short on relayed connections.** When a service finished sending, the end of its reply or the data still going to it could be lost. A connection the service breaks off is now reported as broken, not as finished.
- **The browser page says when the connection to the relay was lost,** and to ask for a new code, instead of showing a raw error.
- **The computer app can update itself.** It installs an update only when its signature is valid.
- **Relay operators:** the counters of relayed shares count again. At its end each side of a share also reports the kind of app, the path and the speed to the relay, for totals only: no code, file name, size or address.

## v2.1.121 {#v2-1-121}

### Fixes and additions {#v2-1-121-fixes}

- **A share that completed is no longer reported as incomplete.** When the relay connection ended just as the last write was answered, the receiver could be told to ask the sender to share again; it now waits for the answer already on its way.
- **Relays keep their health status steadier:** the health check no longer counts a good share on a low channel number as failed.

## v2.1.120 {#v2-1-120}

### Behaviour changes {#v2-1-120-behaviour}

- **On a direct connection, `nfltr send` and `nfltr receive` now carry a share's parallel streams over the direct QUIC connection, each with the relay as its fallback,** so a stream moves between the direct path and the relay on its own, without sending again what arrived.
- **A share link can be received, and files sent, in a web browser.** The link opens a page that runs the same share engine as `nfltr receive` over the relay (WebSocket), reads the code from the link only, shows the offer before anything is received, per-file progress and Cancel, and on a failure the same sentence and next step as the app. The page also sends: pick files or a folder and it shows the code, a QR code and the link.

### Fixes and additions {#v2-1-120-fixes}

- **A share whose streams fell back from the direct path to the relay no longer sends parts of it twice.** Records could leave out of order, so the receiver asked for them again: the relay carried, and counted against the share's limits, up to 1.5 times the bytes left.
- **A receiver that ends the share (no room, declined) no longer makes the sender fail with "a record failed its integrity check".** The sender now gets the receiver's own answer when it moves the share to the direct path at that moment.
- **The first byte of a share arrives sooner:** the carrier reuses the connection that opened or claimed the share (one TCP and TLS handshake fewer). A side whose connection to the relay broke still tells the other side it cancelled.
- **A code that expired or was already used says so,** and a share whose connection to the relay cannot be reopened says "connection lost", not that the sender is gone. A code or link that is not a share code is refused before anything is claimed.
- **A proxy that removes the `Upgrade` header is named as the cause** of a failed share, instead of asking to update nfltr.
- **Android app:** losing the network names this phone's network; a share completes when Wi-Fi goes off part way (it moves to mobile data); notification titles and the app's own messages are translated, and Brazilian Portuguese counts files correctly. The app's words and failures now come from one specification shared with the iOS app and the browser page.
- **Dependencies:** pion/dtls v3.1.16, klauspost/compress v1.20.5, OpenTelemetry v1.48.0, golang.org/x/net v0.64.0 and golang.org/x/crypto v0.60.0, which fix the advisories reported against the earlier versions (GO-2026-7051 among them).

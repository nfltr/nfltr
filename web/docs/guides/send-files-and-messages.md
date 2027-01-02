---
title: Send Files and Messages Between Machines
head_title: Send Files and Messages Between Machines — NFLTR Tutorial
description: "Tutorial: push files between your machines with nfltr cp and nfltr serve --recv, send messages with nfltr serve and nfltr pipe, and run one fixed command on the other machine with nfltr serve --exec."
section: Tutorials
lead: "Move a file or a message from one of your machines to another, wherever they are. Nothing gets a public link: the other machine serves a named service, admits only machines the organisation's access rules let use it, and every byte is end-to-end encrypted between the two machines."
---

***

## Goal

From your laptop: send `report.txt` to `work-laptop`, send it a message, and run one command there.

## Prerequisites

- Two machines of your account (your laptop, and `work-laptop`) with the `nfltr` CLI, each enrolled in your account with its own certificate (`nfltr login` on each).
- Both machines enrolled in your organisation (a code from `nfltr machines add` on a machine of the organisation, then `nfltr join` on the new one; see [Organisations](/docs/guides/organisations)), your laptop's certificate in a group the organisation's access rules let use `work-laptop`'s services; here `ops`, by one rule on the root's machine: `nfltr access allow ops 'work-laptop/*'`. Without an organisation, a capability address (below) admits one client instead.

A service `serve` starts is reached as `<machine>/<service>`, so the service `inbox` on `work-laptop` is `work-laptop/inbox`. A `nfltr http` on the same machine does not take it: its agent is its own (`work-laptop-http`). Each `serve` process is its own agent: a second `serve` of the same agent on the machine is refused (exit 14) and names the running one. To run two at once, give one of them another `--agent` (`nfltr serve clip --agent clip ...` is still `work-laptop/clip`), or run both services in one `nfltr up -c FILE`; `--replace` hands the agent to the new process, and the running one exits 13. `nfltr services` and `nfltr machines list` show what is online.

## 1. Send a file

On `work-laptop`, receive one transfer into `~/Downloads`, in organisation mode:

```bash
$ nfltr serve inbox --recv ~/Downloads --once --e2ee
```

On your laptop, send it:

```bash
$ echo "Q3 numbers: 42" > report.txt
$ nfltr cp report.txt work-laptop/inbox
```

`cp` takes any number of files and directories and sends them with nfltr-send's transfer engine; a directory keeps its tree (`nfltr cp report.txt ./data/ work-laptop/inbox`), and modes and modification times land with the files. `work-laptop` writes them under `~/Downloads` and, with `--once`, exits after the one transfer; without it, it keeps receiving. Every chunk is checked against the file's BLAKE3 hash as it arrives, and nothing appears in `~/Downloads` until every file there is whole. A large transfer runs on up to four sessions at once. A cut `cp` resumes: run it again and only what is missing is sent.

The receiver writes nothing outside its directory: only files and directories are sent, and a name with `..` or an absolute path refuses the transfer. A name that already exists there refuses the whole transfer, nothing is replaced, and `cp` exits 4 (`refused`). Two sent names that the receiver's disk takes for one (`Photo.jpg` and `photo.jpg` on macOS or Windows) both arrive: the second is saved as `photo (1).jpg`, and a folder likewise. When the receiver stopped while it moved the files into place (its disk was full, it was killed), run the same `cp` again: it saves the rest and sends nothing again. `cp` sends only to a `serve --recv` service, and only end to end encrypted: it has no `--plain`.

### Always on: the inbox

To receive without a terminal open, as the Android app's Inbox does, turn the machine's inbox on. Receiving files is off until you do:

```bash
$ nfltr inbox on
Inbox on: work-laptop/inbox receives nfltr cp transfers into /Users/you/Downloads/nfltr, end to end, from those the organisation's access rules allow (nfltr access allow).
```

`nfltr up` then serves `work-laptop/inbox` with the receive of `nfltr serve inbox --recv DIR --e2ee`: the same checks, the same refusal of a name that exists. Where this machine's service is not installed yet, `nfltr inbox on` installs it (`nfltr daemon install`), so the inbox receives with no terminal open and after a restart. A running `nfltr up` starts it within 5 seconds, with no restart; where two run on the machine, one serves the inbox and the other leaves it. The directory defaults to `~/Downloads/nfltr`, made mode 0700; `--dir DIR` names another. `nfltr inbox` lists what arrived, newest first (`--json` for scripts):

```bash
$ nfltr inbox
ITEM  TIME                 SENDER  NAME        SIZE  STATUS  SENT ON
1     2026-12-07 18:45:31  laptop  report.txt  15 B  done    -
```

The item is the transfer's number and stays the same. The sender is the machine as the relay names it (its machine id where the relay sends no name). Status is `done`, `partial` (cut: a `cp` of the same files resumes) or `refused` (the reason is in `--json`). `nfltr inbox off` stops receiving; what arrived stays. A `cp` to a machine whose inbox is off exits 3 and names the command to run there: `nfltr inbox on`.

### Keep what arrives in a bucket (S3) {#bucket}

A small machine that is always on can receive for you and keep the files in object storage: Amazon S3, Cloudflare R2, Hetzner, MinIO, or any other store with the S3 interface. 512 MB of memory and 1.5 GB of free disk are enough for files of up to 78 GB each; a larger one needs up to 2 GB for itself. Create the bucket and a key at your provider, put the key on this machine, then name the bucket:

```bash {run skip="needs a bucket"}
$ mkdir -p ~/.aws && (umask 077 && cat > ~/.aws/credentials)    # paste the three lines, then Ctrl+D
[default]
aws_access_key_id = YOUR_KEY_ID
aws_secret_access_key = YOUR_SECRET
$ nfltr inbox on --store s3://my-files/inbox --endpoint https://s3.example.com
Testing s3://my-files/inbox: writing, reading and deleting a small file...
Inbox on: nas/inbox receives nfltr cp transfers into s3://my-files/inbox, end to end, from those the organisation's access rules allow (nfltr access allow).
Files travel end to end encrypted to this machine. In the bucket they are as they were sent: the storage provider, and whoever may read the bucket, can read them.
A link to a file comes straight from the bucket: it works with this machine off, and the storage provider sees each download. To give links through this machine: nfltr inbox on --link-from machine
The nfltr daemon (installed here) serves it within 5 s. Next: senders run: nfltr cp <file> nas/inbox
```

Leave `--endpoint` out for Amazon S3. When the bucket cannot be used, `nfltr inbox on` says what to do, and the inbox stays as it was.

- **For the sender nothing changes.** `nfltr cp`, links, codes, `nfltr inbox send`, `nfltr inbox link` and `pair` work as with a directory. Neither senders nor the relay learn that there is a bucket, except by [a link that comes straight from it](#bucket-link), whose address names it.
- **Who can read the files.** They are encrypted end to end on their way to this machine. In the bucket they are as they were sent: your provider, and whoever may read the bucket, can read them.
- **Where they are.** Each transfer has a folder of its own, `inbox/2026-12-27 031500 7f3a91c2/report.pdf`, so nothing is ever replaced. `nfltr inbox` lists the folder with the name. A file shows in the bucket only once it is whole.
- **The key** needs `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload`, `s3:ListBucket` and `s3:ListBucketMultipartUploads`. It is read from `~/.aws/credentials` (`AWS_PROFILE` names a section), from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, or from the machine's role at Amazon. nfltr has no flag for it and never prints it. The service does not see your terminal's environment: use the file for it.
- **When the store fails**, the sender reads that the machine cannot save files at the moment and that what arrived is kept, and `nfltr inbox` says why and what to do. The same `nfltr cp` later sends what is missing. Whoever downloads from a link or a code at that time reads that the files cannot be read now: the link stays good, and goes on from there. A transfer that nobody goes on with for 7 days is removed from the bucket too.
- **Limits.** 8 transfers at once, 25,000 files and 1 TiB in one. Memory stays under 300 MiB with 4 senders at once.

`nfltr inbox on --dir DIR` goes back to a directory; what is in the bucket stays there.

#### A link straight from the bucket {#bucket-link}

A link to a file in a bucket can come from two places. You choose with `--link-from`, for one link or as the inbox's default, and what is printed beside a link always says which kind it is:

| | `--link-from bucket` | `--link-from machine` |
|---|---|---|
| Works while the inbox's machine is off | yes | no |
| Who can read the file on its way | the storage provider | nobody: end to end encrypted |
| Good for | 7 days | 7 days or 20 downloads |
| Downloads counted | no | yes |
| You can end it | only by renaming or deleting the file, or by replacing the bucket's key | yes, at once |
| Gives | one file of any size | files and folders, up to 5 GB |

```bash {run skip="needs a bucket"}
$ nfltr inbox send 1                          # straight from the bucket, unless you chose otherwise
$ nfltr inbox send 1 --link-from machine      # through this machine
$ nfltr inbox on --link-from machine          # from now on, also for links that senders ask for
```

- **With nothing chosen**, a link to one file comes straight from the bucket when others can reach the bucket's address over HTTPS. A store in your own network, for instance MinIO on a NAS, gives its links through the machine. So do folders, several files, [files you choose from items](#several-files-one-link), `--once` and `--code`, and a bucket whose key is temporary (a cloud machine's role).
- **`nfltr cp --link`** gets what the inbox's owner set.
- **What the address shows.** Whoever has the link can read the bucket's name, the file's folder there and the id of the key in it. The secret key is not in it.
- **To end one**, `nfltr inbox revoke 1 --rename` gives the file another folder in the bucket and checks that the storage refuses the link. Up to 5 GiB; delete a larger file in the bucket instead. `nfltr inbox revoke 1` without it says until when the link works. A download under way may still finish. While another live link gives the same file, the rename is refused and names that link: end it first.

### Keep files until your phone is ready {#for-phones}

A phone gets files only while Ferryit is open. Your computer can take them in the meantime. This is off until you turn it on, and it needs the next version of Ferryit on the phone:

```bash {run skip="needs a phone paired with the inbox"}
$ nfltr inbox on --for-phones delete          # take them; delete each here once the phone has it
$ nfltr inbox on --for-phones copy            # the same, but a copy stays here
$ nfltr inbox on --for-phones off             # take nothing more; what waits still goes to the phone
```

- **Which phones.** Those paired with this inbox (`nfltr inbox pair`), once you switched this computer on in Ferryit, under "Computers that keep your files". Several computers can: files go to one that is on, and the phone fetches from each.
- **Who can read the files.** While they wait they are locked, and only the phone can open them. With `copy`, a copy that this computer can open stays in the inbox once the phone has the files; senders are told so before they send.
- **How long.** What no phone fetched is deleted after 30 days; `--phone-days N` sets 1 to 90. Nothing is deleted earlier because the disk is full: with less than 2 GiB free the computer takes nothing more, and `nfltr inbox` says so.
- **What waits.** `nfltr inbox` shows how many items wait for each phone, not their names.
- **What became of it.** Files that you sent to a phone while Ferryit was closed there stand below, under "Sent to phones": waiting and until when, done once the phone has them, or no longer waiting. `nfltr inbox` asks the phone's computers for that, each at most once an hour.

### Send on what arrived

On `work-laptop`, `nfltr inbox send` with an item and a machine sends what that transfer brought (one file, several, or a directory) to the other machine's inbox:

```bash {run skip="needs a second machine with its inbox on"}
$ nfltr inbox send 1 nas
```

It is `nfltr cp`: the same resume, messages and exit statuses, and `cp`'s flags after the machine. Only what arrived goes: a file that was moved or changed since is refused, with the command to send it as it is now. Nothing is deleted, and the list shows where an item went and when.

To send several items, or only some files of one, name them one after the other, the machine last:

```bash {run skip="needs a second machine with its inbox on"}
$ nfltr inbox send 1/report.txt 2 4 nas
```

That sends `report.txt` of item 1 and everything of items 2 and 4. `1/photos` would be a folder that item 1 brought. Without a machine you get [one link to all of it](#several-files-one-link). A number always means an item; if a machine is really named `5`, write `5/inbox`.

From another machine, run the same over ssh: `ssh work-laptop nfltr inbox send 1 nas`. With the inbox on, `work-laptop` needs an SSH server of its own for that ([step 2b of the SSH guide](/docs/guides/ssh-behind-nat), served with `--agent ssh`): nfltr's built-in one (`serve ssh --ssh`) takes the name that the inbox serves under.

### A link that does not need your machine

Send a file to a machine that is always on, and get a link that this machine serves. Yours can be switched off then. The inbox's owner allows it once, on `nas`:

```bash {run skip="needs the machine nas, enrolled in an organisation"}
$ nfltr inbox on --links
```

Whoever may send to `nas/inbox` can then ask for a link to what they just sent, and to nothing else:

```bash {run skip="needs the machine nas, enrolled in an organisation"}
$ nfltr cp report.pdf nas/inbox --link
https://ferry.nfltr.xyz/i#g1.nf1aeh...
Above is the link, served by nas until 2027-01-03 18:45, or 20 downloads. Whoever has it can download, with no account: in a browser, or with nfltr receive. Keep it as you would a password.
End it on nas with: nfltr inbox revoke 1
```

The link alone goes to stdout. Give it to somebody over a channel you trust. They click it: the page shows what the link gives, how large it is and from which machine, and downloads it once they accept. They need no account and no `nfltr`. On a machine with `nfltr`, the same link works in a terminal:

```bash {run skip="needs a link"}
$ nfltr receive
Paste the code or the link: https://ferry.nfltr.xyz/i#g1.nf1aeh...
The link, at the machine nas, offers report.pdf (1 file, 2.9 MB)
Accept? [y/N] y
```

For one person only, add `--once`. The first device that accepts gets the files, and everybody after it reads that the link was already used:

```bash {run skip="needs the machine nas, enrolled in an organisation"}
$ nfltr cp report.pdf nas/inbox --link --once
```

- **How long.** 7 days or 20 finished downloads, whichever comes first, and at most 5 GB. With `--once`, 7 days or the one download. A machine has at most 20 links at once. `nas` itself counts and ends them, not the page or the relay.
- **What it needs.** `nas` has to be on: its `nfltr up` serves the files from where they landed, so leave them there. A restart of `nas` changes nothing. While it is off, a download says so, and the same link works once it is on again.
- **A cut download** goes on from there with the same link: in `nfltr` after any stop, in a browser as long as its page stays open. After a reload the browser starts it again, with the same link.
- **With `--once`**, opening the link uses nothing up; accepting does. In a browser, the tab that accepted has to finish the download: once it is closed, nobody can use the link any more. `nfltr inbox` shows when the link was used and whether the download finished. If it was used and your recipient says it was not them, somebody else had the link: end it and tell them.
- **On `nas`.** `nfltr inbox send 1` makes the same link for any item, or prints it again, also without `--links`. `nfltr inbox` shows each link's state, never the link. `nfltr inbox revoke 1` ends it, and a download under way stops within a second or two. `nfltr inbox off` leaves links as they are.
- **Who can read it.** Only whoever has the link: the relay stores nothing, and sees neither the link's secret nor the files. The secret is in the part of the address after `#`, which a browser sends to no server. `nfltr` never takes a link on the command line, where every user of the machine could read it.
- **In a script.** `--address` prints the plain address (`nf1...`) in place of the link. `nfltr receive` and `nfltr-send receive` take either; a browser opens only the link.
- **On a relay of your own**, the link works with `nfltr receive`. The page at `ferry.nfltr.xyz` reaches the relays of nfltr.xyz only.
- **The apps** do not open such a link yet. A browser on the phone does, or end with [a code](#a-code-for-a-phone-from-the-inbox).

#### Several files, one link {#several-files-one-link}

You got five transfers and want to pass on three files from them. On the machine that has them, choose by the numbers that `nfltr inbox` shows:

```bash {run skip="needs items in the inbox and a relay a browser reaches"}
$ nfltr inbox send 3/photo.jpg 5 7
```

This makes one link to `photo.jpg` of item 3 and to all of items 5 and 7. Nothing else of item 3 can be seen or downloaded. `--once` and `--code` work as they do for one item.

- **It is one link.** The 7 days, 20 downloads and 5 GB are for all the files together. `nfltr inbox` lists it once, as an item of its own, with where the files came from. `nfltr inbox revoke` with that number ends it.
- **The same name twice.** If items 3 and 5 both have a `photo.jpg`, whoever downloads gets `item-3/photo.jpg` and `item-5/photo.jpg`. The command tells you when it does that.
- **Leave the files where they are.** Nothing is copied. If one of them is changed or deleted, the whole link stops giving files. Run the same command again to see which file it is.

### A code for a phone, from the inbox {#a-code-for-a-phone-from-the-inbox}

To get what `nas` received onto a phone, or to read a code out to somebody, end with a code in place of a link:

```bash {run skip="needs the machine nas, enrolled in an organisation"}
$ nfltr cp report.pdf nas/inbox --code
22503-memory-toast-beyond
https://ferry.nfltr.xyz/s#22503-memory-toast-beyond
Above are a code and the same code as a link, for one device until 18:55. The files come from nas: keep it on until the download ended.
```

It is a code as `nfltr send` makes: the Ferryit apps and `nfltr receive` take the code, and any browser opens the link. `nas` shares the files, so your machine can be off.

- **How long.** One device, 10 minutes. Up to 5 GB goes through the relay when it must; a larger item goes only when the device can reach `nas` directly, best on the same Wi-Fi, and ends within a minute when it cannot. The first device that uses the code gets the files, and nobody else does. A wrong try ends the code and gets nothing. A machine has at most 5 codes out at once.
- **On `nas`.** `nfltr inbox send 1 --code` makes one for any item. `nfltr inbox` shows whether a code is out, in use or was used, never the code. `nfltr inbox revoke 1` ends it, and a download under way too. A restart of nfltr on `nas` also ends it: make a new one.
- **Who may.** `nfltr inbox on --links` allows codes as well as links.
- **What it goes through.** The code is made at a public share relay, as every code is, also when your organisation runs its own relay. The relay sees neither the code's words nor the files.

### Let somebody outside send to you {#let-somebody-outside-send-to-you}

A customer, or your own phone or another computer that is in no organisation, can put files into this inbox and do nothing else with it: not read, not list, not replace. They need no account. There are two ways.

**A link**, for whoever has it, as on a support page. On `nas`, with its inbox on:

```bash {run skip="needs the machine nas, enrolled in an organisation"}
$ nfltr inbox link Support
https://ferry.nfltr.xyz/i#p1.nf1aeh...
Above is the link g1. Whoever has it can send files here until 2027-01-26, and nothing else: up to 50.0 GiB a transfer, 100.0 GiB in all.
They open it in a browser and choose files, or run: nfltr-send send '<the link>' <file>
What comes: nfltr inbox. End it: nfltr inbox revoke g1
```

They click it. The page says whose inbox it is, how much it takes at once and until when, and they choose or drop files and folders. It says that the files arrived only once `nas` has them whole.

- **A lost connection** goes on by itself while the page is open. After a reload they choose the same files again, and what `nas` already has is not sent twice.
- **`nas` has to be on.** When it is off the page says so, and the same link works later.
- **Your own relay.** The page connects to relays under `nfltr.xyz` only. For a link at another relay they use `nfltr-send`.

From a terminal, or for a script, they use [`nfltr-send`](/docs/send), and get a receipt: its number, which `nas` has in the directory's name, and the BLAKE3 hash of what arrived there.

```bash {run skip="needs a link"}
$ nfltr-send send 'https://ferry.nfltr.xyz/i#p1.nf1aeh...' logs.tar
delivered: 1 file, 48213504 bytes. The inbox's receipt, with the BLAKE3 of what it has:
g1-7f3a91c2 1f0c5b...
```

**A pairing**, for one device of yours. `nas` shows a QR and the same as text; the text works once, for 10 minutes:

```bash {run skip="needs a terminal on nas and a second machine"}
$ nfltr inbox pair
```

On the other computer, start `nfltr-send pair` and paste that text when it asks. Do not put it on the command line of a machine that others use: every user there can read each command line while it runs. `nfltr receive` asks in the same way for a code or a link. Press Enter on `nas` only once your own device says to confirm there. What you type there before the question does not count:

```bash {run skip="needs a pairing QR"}
$ nfltr-send pair
Paste the line under the inbox's QR: https://ferry-r1.nfltr.xyz/d#...
Now confirm on nas, where the QR is: press Enter there.
Paired with nas until 2027-12-27. Next: nfltr-send send --to nas <file>
$ nfltr-send send --to nas report.pdf
```

A copy of the QR, or of what the device keeps about `nas`, is worth nothing on another device: each send proves the device's own key. A phone with Ferryit reads the same QR: open My devices there, choose Add a device, and point the camera at it.

- **Where the files go.** Each transfer into a directory of its own, `g1 Support/2026-12-27 031500 7f3a91c2/` below the inbox's, readable by you alone and never executable. `nfltr inbox` lists it with the others.
- **Limits.** 50 GiB a transfer, 100 GiB in all, 2 transfers at once, 4 GiB a day through the relay (a direct path does not count), 30 days for a link and a year for a device. Change them when you make one: `--max-transfer`, `--space`, `--senders`, `--relay-day`, `--days`. Moving files out of the inbox makes room again.
- **Who can send.** `nfltr inbox grants` lists the links and devices, never a link itself.
- **Ending one.** `nfltr inbox revoke g1`. The sender is told that you ended it; a transfer under way stops within a second or two and leaves nothing. What arrived stays. `nfltr inbox off` stops all of them until you turn it on again.
- **A cut transfer.** Run the same command again: only what is missing is sent. If the files had arrived, it prints the same receipt.
- **What the relay sees.** That an address is used, from where, and how many bytes. No file, no name, and not how many devices you paired.
- **Private is not anonymous.** Nobody between the sender and you can read the files. The sender is not hidden: when the two machines connect directly, each sees the other's network address, and the relay sees both. Somebody who must stay unknown to you or to the relay needs a tool made for that, such as Tor Browser with a SecureDrop site.
- **On a relay you run yourself**, a pairing needs `ANON_SHARE_ENABLED=true` there. A link does not.

## 2. Send a message

On `work-laptop`, serve one session on the terminal (stdin and stdout), like `nc -l`:

```bash
$ nfltr serve chat --e2ee
```

On your laptop, open it:

```bash
$ nfltr pipe work-laptop/chat
```

What you type on one end appears on the other, both ways. Ctrl+D ends what one end sends; the session closes once both ends have, or when either end stops with Ctrl+C. Data piped in works the same way: `echo '{"cmd":"status"}' | nfltr pipe work-laptop/chat`. Without `--e2ee` a service is not end-to-end encrypted, the relay can read the session, and `pipe` reaches it only with `--plain`.

## 3. Run a command on the other machine

`--exec` runs one fixed command for each session: the session is its stdin and stdout, its stderr goes to the server's log. The command is the argv after `--`, run without a shell; the client adds no arguments. It is off unless you give it, needs `--e2ee`, runs one session at a time (`--max-sessions 1`) and stops a session after 60 seconds (`--session-timeout 60s`). The command's environment carries no relay key or other nfltr credential.

On `work-laptop` (a Mac), put whatever arrives on its clipboard:

```bash
$ nfltr serve clip --exec --e2ee -- pbcopy
```

On your laptop:

```bash
$ pbpaste | nfltr pipe work-laptop/clip
```

`pipe` exits 0 when the command exits 0. A command that exits non-zero, or that `--session-timeout` stops, ends `pipe` with exit 11 (`remote_failed`); its error event on stderr carries the command's `exit_status`. To read from the other machine instead, serve a command that prints (`-- cat /var/log/app.log`) and `pipe` it.

## Clean up

`serve --recv --once` has already exited; so has `serve chat`, after its one session. Stop the others with Ctrl+C.

## Without an organisation: a capability address

`--address` serves a service under a capability address, a long `nf1…` string that names the relay, pins the service's key and carries a secret. Whoever holds it opens the service with no account and no machine certificate, end to end encrypted: the relay sees neither the secret nor the bytes. It works with stdio, `--forward`, `--exec` and `--recv`, in place of `--e2ee`.

On `work-laptop`:

```bash
$ nfltr serve inbox --recv ~/Downloads --address
Address of work-laptop/inbox (anyone who has it can open the service; keep it secret):
nf1aeh...
```

Anyone you give the address to, on any machine with the `nfltr` CLI, keeps it in a file only they can read and names that file (`-` reads it from stdin, except for `pipe`, whose stdin is the session):

```bash
$ (umask 077 && cat > ~/inbox.addr)     # paste the address, then Ctrl+D
$ nfltr cp report.txt --address-file ~/inbox.addr
$ nfltr pipe --address-file ~/inbox.addr < request.bin > answer.bin
$ nfltr forward --address-file ~/db.addr --listen 127.0.0.1:5432
```

An address on the command line is refused: every user of the machine can read a command line (`ps`, `/proc/<pid>/cmdline`), and whoever holds the address can open the service.

The address is printed once, when it is made, and kept in a file only you can read beside nfltr's config, so a restart serves the same address; `--show-address` prints it again. Treat it like a password: send it over a channel you trust. To revoke it, serve the service with `--new-address`: the old address stops working at once, and you hand out the new one. Only the holder of the service's key can make the relay serve an address, so a client holding the address cannot take it over or block it. An address made by an older nfltr, before addresses were bound to the service's key, is no longer served: `serve --address` refuses it and names `--new-address`; serve with it once and hand out the new address. Sessions to the address run under the serving machine's account, and the relay limits how many each address and each client source may open.

### Serving with no account

On a relay that takes it (off on nfltr.xyz for now), `serve --address` and an `nfltr up` service with `address:` run with no key and no login. Such an address carries its bytes only on a direct path between the two machines: the relay carries the signalling (a few kilobytes) and nothing else. Clients take a direct path by default (`--direct=off`, `direct: off` on a `connect:` mapping, keeps a session relayed):

```bash
$ nfltr cp report.txt --address-file ~/inbox.addr
```

Where no direct path forms (a symmetric NAT on both sides, UDP blocked), or with `--direct=off`, the client exits 12 with `"code":"direct_required"` and nothing is written. The serving machine then serves the address with an account (`nfltr login`), and its sessions may go through the relay. `--direct off` with no account is refused at start.

## If it goes wrong

<table>
  <tr><th>You see</th><th>Meaning and fix</th></tr>
  <tr><td>exit 3, <code>"code":"not_found"</code></td><td>Nothing served that address before <code>--open-timeout</code> ran out (10 s by default): the client waits for an offline agent until then. Start <code>nfltr serve</code> on the other machine and check the target: <code>&lt;where&gt;/&lt;service&gt;</code>, where is the serving machine's name or a group of the organisation.</td></tr>
  <tr><td><code>cp</code> exit 4, <code>"code":"refused"</code></td><td>The receiver refused the transfer: a name already exists in its directory, or a name would leave it. Nothing was written; its log names the entry. Exit 4 also means the target is not a <code>serve --recv</code> service.</td></tr>
  <tr><td><code>cp --link</code> exit 4, <code>links are off there</code>, <code>too old to make a link</code></td><td>Nothing was sent. On the receiving machine, run <code>nfltr inbox on --links</code>, or <code>nfltr update</code>; or send without <code>--link</code>. The same goes for <code>--code</code>.</td></tr>
  <tr><td><code>nfltr receive</code>: <code>the machine that serves this link is off or offline now</code>; in a browser, that the machine does not answer</td><td>Try again later: the link stays good until its end. On that machine, <code>nfltr status</code> says whether it is connected, and <code>nfltr inbox</code> shows the link's state.</td></tr>
  <tr><td><code>this link has expired</code>, <code>was used up</code>, <code>was ended by the owner</code>, <code>was already used</code></td><td>The link is over. Ask for a new one: <code>nfltr inbox send ITEM</code> on the machine that has the files.</td></tr>
  <tr><td><code>cp</code> exit 6, <code>"code":"reset"</code></td><td>The transfer ended before the receiver answered that it landed: <code>cp</code> was stopped (Ctrl-C, SIGTERM) or the session was cut. Nothing was written to the receiver's directory; send again.</td></tr>
  <tr><td>exit 4, <code>takes end-to-end encrypted sessions only: open them from a machine of the agent's organisation</code></td><td>This machine is not enrolled: <code>nfltr join</code> with a code from <code>nfltr machines add</code>.</td></tr>
  <tr><td>exit 10, <code>e2ee_client_refused</code></td><td>The service refused this machine's certificate: no access rule of the organisation lets it use the service, or it is revoked or expired. The service's log names which.</td></tr>
  <tr><td><code>nf1…</code>: exit 1</td><td>The address has a typo (its checksum fails), or <code>--server</code> or your saved relay names another relay than the address's: drop <code>--server</code>.</td></tr>
  <tr><td><code>nf1…</code>: exit 3, <code>"code":"not_found"</code></td><td>Nothing served that address within the 60 s the client waits for it: its <code>serve --address</code> is stopped, or it was replaced with <code>--new-address</code>, or it was made by an older nfltr and not yet replaced.</td></tr>
  <tr><td><code>nf1…</code>: exit 4, <code>"code":"refused"</code></td><td>The relay's limit on sessions of this address, or from your network, was reached. Try again later.</td></tr>
  <tr><td><code>nf1…</code>: exit 12, <code>"code":"direct_required"</code></td><td>The address is served with no account, so its bytes go only on a direct path, and none formed (or <code>--direct=off</code> was given). Drop <code>--direct=off</code>, or have the serving machine serve it with an account (<code>nfltr login</code>).</td></tr>
  <tr><td><code>nf1…</code>: exit 7 or 10</td><td>The server is not the address's (7), or it refused the address's secret (10): the address was altered. Ask for it again.</td></tr>
  <tr><td>exit 11, <code>"code":"remote_failed"</code></td><td>The <code>--exec</code> command exited non-zero (<code>exit_status</code>) or ran past <code>--session-timeout</code>. Its stderr is in the server's log.</td></tr>
  <tr><td><code>serve</code>, <code>http</code> or <code>up</code>: exit 14, <code>is already served on this machine by</code></td><td>Another process on this machine serves that agent. Add the <code>--agent</code> the error names (the service&#39;s own name: it is still <code>&lt;machine&gt;/&lt;service&gt;</code>), serve both from one <code>nfltr up -c FILE</code> (not a <code>--recv</code> service), or pass <code>--replace</code> to take the agent over.</td></tr>
  <tr><td><code>serve</code> or <code>up</code>: exit 13, <code>another process took the agent over</code></td><td>A <code>serve --replace</code> or <code>up --replace</code> took the agent over: the error names it. Or the same machine certificate connected it from another machine (a copied config directory): on the copy, stop <code>nfltr</code>, move the config directory away and run <code>nfltr login</code>.</td></tr>
  <tr><td><code>this session was replaced by a newer one with the same agent ID and key</code></td><td>Both machines run under the same name with the same machine certificate (a copied config). Give each machine its own enrolment.</td></tr>
</table>

## Next

- [Organisations](/docs/guides/organisations)
- [SSH to a machine behind NAT](/docs/guides/ssh-behind-nat)

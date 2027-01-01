---
title: Send a File Without an Account
head_title: Send a File Between Two Machines Without an Account | NFLTR
description: "Send a file from one machine to another with nfltr send and nfltr receive: no account, no sign-in, one single-use code, end to end encrypted."
section: Tutorials
lead: "Two machines, two commands, no account on either. The sending machine prints a code; the receiving machine takes the file with it, end to end encrypted."
---

***

## 1. Install nfltr on both machines

On each of the two (macOS and Linux):

```bash {demo="install machine"}
$ curl -fsSL https://nfltr.xyz/install.sh | sh
$ export PATH="$HOME/.local/bin:$PATH"     # the installer's directory, when it is not on PATH yet
```

## 2. Send

On the machine that has the file:

```bash {demo="send laptop"}
$ nfltr send report.pdf
```

It prints a code and waits. The code works once and expires after 10 minutes. Give it to the other side over a channel you trust: whoever uses it first gets the file.

## 3. Receive

On the other machine, with the code in place of `<code>`:

```bash {demo="send other"}
$ nfltr receive <code>
```

It shows what is offered; answer `y`, and the file lands in the current directory, never over a file that exists.

## Without internet

Two machines on one Wi-Fi or network need no internet for this. When no relay answers, `nfltr send` says so and prints a code that begins with `L`, after up to 7 seconds. It works only on that network: the other machine joins the same one, then runs `nfltr receive` with the code as above. The files go straight from one machine to the other, end to end encrypted, and each sees the other's address. With `--relay-only` there is no such code.

If the receiver finds nobody, the network may keep its devices apart, as a guest Wi-Fi often does. Use another network, or one device's hotspot.

## Next steps

- [Get started](/docs/guides/00-getting-started): sign in, and reach your own machines by name.
- [Send files and messages](/docs/guides/send-files-and-messages) between machines of your account.

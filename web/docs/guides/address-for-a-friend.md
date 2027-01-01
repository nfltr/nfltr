---
title: Give a Friend an Address
head_title: Give a Friend an Address — NFLTR Tutorial
description: "Tutorial: serve a service of your machine under an nf1 address and hand it to a friend who has no nfltr account. Whoever holds the address reaches that one service, end to end encrypted; serving a new address revokes the old one."
section: Tutorials
lead: "An `nf1…` address opens one service of your machine to whoever holds it, with no account on their side. The session is end to end encrypted: the relay sees neither the address's secret nor the bytes."
---

***

## Goal

A friend opens a web app on your machine's port 8080 from their own laptop, without an nfltr account.

## Prerequisites

- **Your machine** with the `nfltr` CLI, enrolled in your account with `nfltr login`.
- **Your friend's machine** with the `nfltr` CLI. No account, no login.

## 1. A service on your machine

Use your own service. This tutorial serves one page on port 8080:

```bash {run}
$ echo 'hello, friend' > index.html
```

```bash {run bg="Serving HTTP"}
$ python3 -u -m http.server 8080
Serving HTTP on :: port 8080 (http://[::]:8080/) ...
```

## 2. Serve it under an address

In a second terminal, serve port 8080 as the service `web` under an address, written to a file only you can read:

```bash {run bg="written to"}
$ nfltr serve web --forward localhost:8080 --address --address-file friend.addr
Address of you/web written to friend.addr (mode 0600; anyone who has it can open the service; keep it secret)
```

The address is never printed, so it stays out of terminal scrollback and logs. It is a password for this one service: send the file over a channel you trust (a password manager's share, an encrypted message). The same address comes back each time you serve `web` again.

One agent name (by default this machine's) serves one `nfltr serve` process at a time: a second service served from the same machine in another terminal takes its own name, `--agent <name>`, or both run from one process with `nfltr up -c FILE`.

## 3. Your friend connects

Your friend saves the address in a file only they can read (`chmod 600 friend.addr`) and opens a local port to the service:

```bash {run bg="listening" env="NFLTR_CONFIG=$PWD/friend/config.yaml"}
$ nfltr forward --address-file friend.addr --listen 127.0.0.1:18080
connect forward: listening -> nf1:14efa3ee@example.com on 127.0.0.1:18080
```

```bash {run expect="hello, friend"}
$ curl -s http://127.0.0.1:18080/
hello, friend
```

The two machines take a direct path between them when their networks allow it; otherwise the relay carries the session, still end to end encrypted, and sessions count against your account. An address on the command line is refused: other users of a machine can read a command line.

Each connection to the local port is one session, and the relay caps sessions: on nfltr.xyz one friend's network opens at most 64 at once (10 more a second) and holds at most 64, and one address holds at most 128 across all its friends (20 new ones a second). A browser's 6 connections at once fit. A connection beyond a cap is closed at once (`nfltr pipe` exits 4, `refused`); a later one gets in once the rate has refilled and fewer than the cap are open.

The relayed sessions of an address count against your account, whoever opens them, so each address has a daily cap on what the relay carries for them: 4 GiB a UTC day unless you set another with `--relay-cap` (for example `--relay-cap 500MB`). Bytes on a direct path do not count. At the cap a new session is refused and an open relayed one is cut (`nfltr pipe` exits 4, `refused`) until 00:00 UTC; a new address (`--new-address`) starts at zero. A leaked address uses at most its cap a day.

## 4. Revoke it

Stop `nfltr serve` (Ctrl+C) and the address reaches nothing. To revoke it for good, serve the service with `--new-address`: the old address stops working at once, and the file holds the new one, for whoever you give it to next.

```bash {run interrupt}
# Ctrl+C in the nfltr forward terminal
```

```bash {run interrupt}
# Ctrl+C in the nfltr serve terminal
```

```bash {run bg="written to"}
$ nfltr serve web --forward localhost:8080 --address --new-address --address-file friend.addr
Address of you/web written to friend.addr (mode 0600; anyone who has it can open the service; keep it secret)
```

## UDP services

An address can serve a UDP port, such as a DNS resolver or a game server. `--udp` goes on both sides, and the friend's end is a datagram listener:

```bash
$ nfltr serve dns --udp --forward 127.0.0.1:53 --address --address-file dns.addr
$ nfltr forward --udp --address-file dns.addr --listen udp:127.0.0.1:5353 --status 127.0.0.1:7801
```

- **Flows.** One `nfltr forward --udp` opens one session to the service and carries every local sender inside it. A flow is one source `ip:port` at the listener. On your machine each flow has its own UDP socket, connected to the `--forward` address. The service sees your machine's address with one port per flow, not your friend's address. Replies go back to the flow's source.
- **A new source port is a new flow.** A sender that changes its source port gets a new flow, and the service sees a new port. The old flow stays open until it is idle. A protocol that identifies a peer by its address and port sees the new flow as a new peer.
- **What ends a flow.** A flow ends after 60 s with no datagram in either direction at the forward (`--udp-idle`). On the serving side it ends after 120 s with no datagram from the friend. The session ends after 5 min with no flows. Stopping either side ends every flow, and so does serving the address with `--new-address` (`flow_close` with `reason` `reset` or `revoked`). The next datagram from the same source opens a new flow on a new socket.
- **Loss and order.** Over the relay, datagrams travel inside the session's reliable stream. None is lost on the way and they arrive in order. A lost packet on any TCP hop holds up every datagram behind it until it is resent, as with UDP carried over TCP, so latency rises under loss. On a direct path, datagrams travel as QUIC DATAGRAM frames (RFC 9221). They can be lost or reordered, as UDP can, but they never wait behind a lost packet. No datagram is delivered twice on either path.
- **Size.** A datagram can be up to 65535 bytes. `--max-datagram` sets a lower limit, and a larger datagram is dropped and counted as `too_large`. The sender gets no error, as with any UDP loss. IPv4 carries at most 65507 bytes, so the sender's own kernel refuses anything larger (macOS sends at most 9216 bytes by default). On a direct path, a datagram larger than fits in one QUIC packet goes on the reliable stream instead. It is never fragmented. That limit starts at about 1200 bytes and grows once path MTU discovery has run.
- **Bounds.** Each side holds at most 256 flows per session (`--udp-max-flows` on the forward). The serving side also holds at most 1024 flows across all sessions of the service, so it never has more than 1024 sockets open for it. A new source past either limit is dropped and counted as `flows_full`; its next datagram tries again. Each flow queues at most 64 datagrams or 256 KiB in each direction (`--udp-queue`), the serving side's queue toward the service included. A full queue drops the datagram and counts it, and neither side blocks.
- **Counters.** `--status` serves `GET /status` and `GET /metrics` on loopback. The mapping's `datagrams` row lists open flows, flows opened, datagrams and bytes in each direction, and drops by reason: `source_refused`, `flows_full`, `queue_full`, `too_large`, `budget`, `target_full` and `closed`. The row also counts `direct` (datagrams sent on the direct path) and `spills` (datagrams too large for one direct packet, sent on the session's stream instead). `--log-format json` adds `flow_open` and `flow_close` events. The serving side has its own counters: `nfltr serve --status <endpoint>` (or `status:` in an `nfltr up` file) shows each udp service's open flows across all sessions, the datagrams to and from the service, `direct`, `spills` and its drops by reason. `target_full` means the service's queue was full, and `too_large` means the service's socket refused the size.
- **One port per service.** Each flow's socket is connected to the service's single `host:port`, so a datagram from any other port of that host is discarded. Addresses inside the payload are not rewritten. A protocol that negotiates extra ports (SIP with RTP, FTP-style data ports) works only for ports you serve and forward as separate services. Port ranges chosen at run time do not work. Multicast and broadcast (LAN discovery) are not carried.

## Next

- [nfltr-send](/docs/send) and [nfltr-pipe](/docs/pipe): addresses for one transfer.
- [Send files and messages](/docs/guides/send-files-and-messages): `cp`, `pipe` and `--recv` over an address.
- [SSH to a machine behind NAT](/docs/guides/ssh-behind-nat): ssh and rsync over an address.

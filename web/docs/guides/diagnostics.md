---
title: Diagnose Connection Problems
head_title: Diagnose Connection Problems — NFLTR Tutorial
description: "Tutorial: which check to run first when nfltr does not work. nfltr status (can this machine reach nfltr.xyz, and is the service up), nfltr services (which of your machines and services are online), and what each output means."
section: Tutorials
lead: "Two checks, from the network up. Run them in this order and stop at the first one that fails: it names the layer to fix."
---

***

<table>
  <tr><th>Order</th><th>Command</th><th>Answers</th></tr>
  <tr><td>1</td><td><code>nfltr status</code></td><td>Can this machine reach nfltr.xyz (DNS, TCP, TLS, the gRPC channel), how fast does it answer, and which machine is this?</td></tr>
  <tr><td>2</td><td><code>nfltr services</code></td><td>Which of your machines and services are online?</td></tr>
</table>

## Prerequisites

- The `nfltr` CLI, with this machine enrolled in your account (`nfltr login`).

## 1. `nfltr status`: the network path

When the relay is not reachable, `nfltr status` checks the path layer by layer (DNS, TCP, TLS, gRPC) and names the failing one. The output has this shape (the failing row varies):

```bash
$ nfltr status
Server:  https://nfltr.xyz
Status:  not reachable
  ✓  DNS resolution (nfltr.xyz)               <address>
  ✓  TCP connect (nfltr.xyz:443)              12ms
  ✗  TLS handshake (nfltr.xyz:443)            certificate signed by unknown authority
```

It exits 0 when the relay is online and 2 when it is not reachable. The first ✗ tells you where to look: DNS (resolver, VPN split DNS), TCP (a firewall that blocks outbound port 443), TLS (a proxy that intercepts HTTPS, a wrong system clock), gRPC (a middlebox that breaks HTTP/2). It also shows this machine's identity: its certificate (machine id, name, relay, expiry), or none, and each problem with the command that fixes it, for example `problem    the certificate is for relay nfltr.xyz, not relay.lan (the relay this config uses)` followed by `fix        nfltr login --relay …`. `--json` prints the same for scripts (`server`, `machine`, `problems`).

## 2. `nfltr status` and `nfltr services`: the service and your machines

```bash {run env="NFLTR_SERVER=$NFLTR_PROXY_URL" expect="Status: +online"}
$ nfltr status
Server:  https://nfltr.xyz
Status:  online
Latency: 41ms
What is online: nfltr services

machine    m-<id>
name       laptop
relay      nfltr.xyz
not_after  <24 hours from enrolment> (valid)
```

`nfltr status` says whether the service is up and how fast it answers, and who this machine is there. What this machine may reach is `nfltr services`, which uses this machine's certificate:

```bash
$ nfltr services
NAME          LOCAL                           KIND  E2EE  DIRECT  INSTANCES  UP
db/pg         pg.db.acme.nfltr.internal       tcp   e2ee  -       2          2
home-lan/dns  dns.home-lan.acme.nfltr.internal tcp  e2ee  -       1          1
you-build-box -                               -     -     -       1          1
```

One row per name you can dial, `<where>/<service>`: `<group>/<service>` for a service published under an organisation group, `<machine>/<service>` for one that is not, and an agent that declares no service, or names no machine, by its id. LOCAL is the same service's name on this machine, `<service>.<where>.<org>.nfltr.internal` (here the organisation is `acme`), which `nfltr up` with `local_names: on` answers. If a machine you expect is missing, the problem is on that machine: run `nfltr status` there. No certificate, or one the relay refuses, exits 2 and says so; nothing online that this machine may reach exits 3.

## Next

- [SSH to a machine behind NAT](/docs/guides/ssh-behind-nat)
- [Run your own relay (beta)](/docs/guides/own-relay)

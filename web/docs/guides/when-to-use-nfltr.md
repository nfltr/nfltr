---
title: When to use NFLTR
head_title: When to Use NFLTR | NFLTR
description: "Decide whether NFLTR fits: reaching private services with no inbound ports, sharing and hosting from your machine, operator access without a VPN, and running the relay on your own network. When each fits, when something else is simpler, and where it is not ready."
section: Guides
lead: "Every machine connects out to a relay (nfltr.xyz, or your own in beta), and the relay connects them inside one account, so nothing needs an inbound port. This page says, for each of nfltr's four uses, when it fits, when something else is simpler, and where it is not ready."
---

***

## Use it to reach private services with no inbound ports {#services}

**Fits when** a client must reach a service on another network (a database at home, an API in staging, agents at customer sites or edge devices behind NAT) and you would otherwise open a port, run a certificate authority or add a VPN route. The connect sidecar gives each remote service a local endpoint: `nfltr up` publishes services as `<where>/<service>` (a machine's name or a group's), a `connect:` mapping on the client maps them to a loopback port or socket, and `nfltr pipe` opens one session from a script. Any TCP protocol works, gRPC included. With `e2ee: true` on machines enrolled in an [organisation](/docs/guides/organisations), the relay carries only ciphertext.

**Something else is simpler when** both ends are already on one network, or the path cannot take the trip to the relay.

**People and access**: an organisation has people with roles (owner, admin, member) who can sign in through your identity provider (`nfltr people`, `nfltr org sso`), and its access rules (`nfltr access allow`, signed by the root) decide which machines and people use which services ([Organisations](/docs/guides/organisations#people)).

Start with the [nfltr up](/docs/cli#nfltr-up) and [nfltr pipe](/docs/cli#nfltr-pipe) reference. Measured in [Every service reachable from every remote client](/blog/services-and-remote-clients) and [Remote gRPC with no open ports](/blog/connect-sidecar-migration).

## Use it to share and host from your machine {#share}

**Fits when** someone should see a dev server or a folder of files on your machine for a while, or you serve a static site from a machine you control. `nfltr http` gives a link that works while the command runs. On nfltr.xyz the relay ends a share link's TLS and can read its traffic, unless your machine holds a certificate of its own for the link's host name (`--e2ee-cert`). `nfltr cp` and `nfltr pipe` move things between your own machines with no public link.

**Something else is simpler when** the site must be up when your machine is off: a static host or CDN serves it without your machine.

**Not ready for** HTTP redirects or per-path caching rules. A site can answer on a domain of yours: [Custom domains](/docs/guides/custom-domains).

Guides: [Share a local app](/docs/guides/share-local-app), [Send files and messages](/docs/guides/send-files-and-messages). nfltr.xyz's own sites are served this way: [nfltr.xyz now runs on nfltr](/blog/nfltr-xyz-runs-on-nfltr).

## Use it for operator access without a VPN or bastion {#access}

**Fits when** you need a shell on a machine with no public IP or a closed firewall, a NAS or admin page on a private LAN, or a server's metrics on your laptop. `nfltr serve ssh --ssh` and `nfltr ssh` put your laptop's `ssh` through the relay with sshd-style keys; `nfltr forward` reaches one port, and `nfltr up` on one LAN machine can publish services that forward to other hosts of that LAN. SSH stays encrypted end to end.

**Something else is simpler when** a VPN you already run reaches the machine, or the machine has a public SSH port you are content to defend.

**Not ready for** access that must survive the relay being down: keep your provider's console or SSH for emergencies.

Guides: [SSH to a machine behind NAT](/docs/guides/ssh-behind-nat), [Reach a private LAN](/docs/guides/private-lan). How nfltr.xyz is operated this way: [Relay metrics on a laptop](/blog/relay-metrics-locally-through-nfltr).

## Use it with a relay on your own network (beta) {#own-relay}

**Fits when** traffic between your machines must stay on your network and you can run a small Linux VM, its firewall and its certificate. `nfltr relay serve` runs the relay; one `nfltr login --relay` step points each machine at it. Messages, files, SSH and TCP tunnels work against it.

**Not ready for** the dashboard, failover, automatic certificate renewal or a Windows host. Share links work only on a domain of yours with a wildcard certificate. It is a beta.

Guide: [Run your own relay (beta)](/docs/guides/own-relay).

## What the relay sees {#relay-sees}

Always: your account, machine names, labels, which machine talks to which, when, and the size and timing of traffic. Content depends on the path: SSH, sessions in organisation mode and sessions to an `nf1` address are end to end; share links (unless your machine holds a certificate for the link's host name), raw `nfltr serve` bytes without `--e2ee` and plain sessions are readable at the relay unless the protocol inside is encrypted. Details: [Architecture and guarantees](/docs/guides/architecture-and-guarantees#readers).

## Don't use NFLTR when {#dont}

- Your machines cannot open an outbound TLS connection to `nfltr.xyz` or to a relay you run.
- You need the hosted relay to be highly available: it runs as one process on one VM, so a deploy or restart interrupts traffic through it until it is back.
- You need to read or change the client or relay server: they are closed source. link, the data-plane library, is [open source](/blog/open-source).

## Decision shortcut {#shortcut}

Install nfltr and sign in, then try the smallest step of the use you need:

```bash
$ curl -fsSL https://nfltr.xyz/install.sh | sh
$ nfltr login
$ nfltr http 8080
```

The [walkthrough](/docs/guides/00-getting-started) goes further; [Share a local app](/docs/guides/share-local-app) covers `nfltr http`.

## Next steps {#next}

- [Getting Started](/docs/guides/00-getting-started): hosted path from account to first share
- [Architecture and guarantees](/docs/guides/architecture-and-guarantees): what is guaranteed, and what is not

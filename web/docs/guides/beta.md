---
title: nfltr.xyz is in beta
head_title: Beta | NFLTR
description: "nfltr.xyz is a beta service, free until further notice. What that means, and the limits of the service today: one server in one region, daily backups, no continuous replication yet."
section: Guides
lead: "The hosted service at nfltr.xyz is in beta and free until further notice. This page says what that means and what the service does not do yet, so you can decide what to run on it."
---

***

## What beta means {#beta}

The relay, the dashboard and the command line tools are in use. Beta means the service is young: features can still change, a change can need a newer `nfltr`, and the limits below apply. We announce changes that affect you before they apply whenever we can, in the [release notes](/docs/guides/release-notes) and in the dashboard.

## Free until further notice {#free}

Using nfltr.xyz costs nothing until further notice. Before any charge applies we will announce it and describe how it works; [Pricing](/docs/guides/pricing) describes the plan, without prices yet. Nothing used before that announcement is charged.

## Limits today {#limits}

- **One server in one region.** The relay runs on one server in one data center. While it restarts for a release, or if that server or its data center has a problem, every connection through nfltr.xyz drops; your machines connect again by themselves when it is back. There is no second region to fail over to yet.
- **Daily backups.** The databases that hold accounts, machines and mailboxes are backed up once a day to storage away from the server, and each copy is kept for 30 days. A restore from a backup can lose up to a day of changes: machines or settings added since the last backup, and mailbox messages not yet picked up.
- **No server snapshots, no continuous replication yet.** Only those databases are backed up, not the whole server. Writes are not yet copied off the server as they happen, so the last day of changes is the part a loss of the server could take.
- **Messages and share links are short-lived.** Mailbox messages and share links expire (see each feature's guide). Keep your own copies of anything that matters.
- **No availability guarantee.** There is no service level agreement during the beta. The [status page](https://status.nfltr.xyz/) shows how the service is doing.

If a limit here rules nfltr.xyz out for you, you can [run the relay on your own network](/docs/guides/own-relay) instead.

## Terms {#terms}

Using the service means agreeing to the [terms of service](/terms) and the [acceptable use rules](/acceptable-use). Questions and feedback go to [the contact page](/contact).

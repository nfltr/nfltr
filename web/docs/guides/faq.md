---
title: Frequently asked questions
head_title: Frequently Asked Questions | NFLTR
description: "Short answers about nfltr: what it is, who it is for, how it differs from SSH and VPNs, running your own relay, what the relay sees, platforms, cost and where to start."
section: Guides
lead: Short answers about nfltr on nfltr.xyz, each with a link to the page that explains it in full.
json_ld: |
  {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    "mainEntity": [
      {
        "@type": "Question",
        "name": "What is nfltr?",
        "acceptedAnswer": {
          "@type": "Answer",
          "text": "nfltr connects services on machines that have no public address or open port. Every machine connects out to a relay (nfltr.xyz, or your own in beta), and the relay connects them inside one account. nfltr http gives a link to a local app or a folder of files; nfltr cp, pipe, forward and ssh move messages and files between your machines and carries TCP and SSH; nfltr up publishes services that clients reach on a local port; mailboxes take messages and webhooks over plain HTTP."
        }
      },
      {
        "@type": "Question",
        "name": "Who is it for, and when don't I need it?",
        "acceptedAnswer": {
          "@type": "Answer",
          "text": "It is for reaching a service on another network without opening a port, running a certificate authority or adding a VPN route: a database at home, an API in staging, a shell on a machine behind NAT, a dev server a reviewer should see. If both ends are already on one network, or a VPN you already run reaches the machine, you do not need it. A site that must stay up while your machine is off belongs on a static host or CDN."
        }
      },
      {
        "@type": "Question",
        "name": "How is it different from SSH or a VPN?",
        "acceptedAnswer": {
          "@type": "Answer",
          "text": "A VPN joins machines into one network; nfltr connects named machines and services through a relay, so no machine needs an inbound port or a route to the others, and the organisation's access rules decide which machines reach which services. For one developer with a few machines a VPN already reaches, that VPN is simpler. SSH works with nfltr: nfltr ssh, or nfltr pipe as ssh's ProxyCommand, reaches a machine behind NAT, encrypted end to end. If your machines already share a private network, you can run the nfltr relay on it."
        }
      },
      {
        "@type": "Question",
        "name": "Can I run the relay on my own network?",
        "acceptedAnswer": {
          "@type": "Answer",
          "text": "Yes, in beta: nfltr relay serve runs the relay on a Linux VM or machine of yours, with a public TLS certificate it gets and renews itself, yours, or a self-signed one your machines pin, and each machine enrols there with nfltr join and a relay code. nfltr pipe, cp, forward and ssh (messages, files, TCP and SSH tunnels) and nfltr up work on it, with each machine enrolled by a single-use code, and so do share links on a domain of yours (--share-domain) with a wildcard certificate on the machine that shares. Not in the beta: the dashboard and failover (it is one process on one machine). With your own relay, nfltr contacts nothing but that relay on its own; any STUN or TURN server you name is contacted because you set it up."
        }
      },
      {
        "@type": "Question",
        "name": "Does my data go through nfltr.xyz? What can the relay see?",
        "acceptedAnswer": {
          "@type": "Answer",
          "text": "Organisation sessions (nfltr pipe, cp, forward, ssh) between machines of your organisation are end-to-end encrypted. Share links from nfltr http are not encrypted end to end on nfltr.xyz: the relay ends their TLS, unless your machine holds a certificate of its own for the link's host name (--e2ee-cert). Webhook bodies are sealed to your key before the relay stores them. The relay can read the signed-in tunnel address (/browse/...), tunnels started with --allow-path or --e2ee=false, and raw TCP tunnels unless the protocol inside is encrypted (SSH is). It always sees metadata: which machines connect to which, when, and how much data flows."
        }
      },
      {
        "@type": "Question",
        "name": "What happens if the relay goes down?",
        "acceptedAnswer": {
          "@type": "Answer",
          "text": "Traffic that goes through it stops until it is back, and then your machines reconnect by themselves (within 12 seconds in the own-relay restart check). Keep your provider's console or SSH for emergency access. A deploy or restart of nfltr.xyz interrupts traffic through it until it is back."
        }
      },
      {
        "@type": "Question",
        "name": "Which platforms are supported?",
        "acceptedAnswer": {
          "@type": "Answer",
          "text": "nfltr runs on macOS and Linux, amd64 and arm64, and in containers. The install page also has Windows builds of the CLI."
        }
      },
      {
        "@type": "Question",
        "name": "Is nfltr open source?",
        "acceptedAnswer": {
          "@type": "Answer",
          "text": "The nfltr client and the relay server (nfltr-relay, which nfltr relay runs) are closed source. The data-plane library (github.com/nfltr/link) is open source under Apache-2.0."
        }
      },
      {
        "@type": "Question",
        "name": "What does it cost?",
        "acceptedAnswer": {
          "@type": "Answer",
          "text": "nfltr is free until further notice; prices are not set yet, and we will announce any change before it applies."
        }
      },
      {
        "@type": "Question",
        "name": "How is the download verified?",
        "acceptedAnswer": {
          "@type": "Answer",
          "text": "Releases are signed. The install script and nfltr update --apply check the release's signed manifest.json, which names the component, the version and each binary's platform and SHA-256: they refuse a missing or bad signature, a binary listed for another platform, a checksum mismatch, and a release older than the installed one (or, for nfltr update, any release over a development build) unless NFLTR_ALLOW_OLDER=1 (install script) or --allow-older (nfltr update) is given. nfltr update also refuses a manifest signed more than 30 days ago (a mirror hiding newer releases; the latest is re-signed weekly) unless --allow-stale is given. The release public key is in the install script, https://nfltr.xyz/install.sh. On Windows, compare the binary with certutil -hashfile against the signed SHA256SUMS in its release folder."
        }
      },
      {
        "@type": "Question",
        "name": "How do I give feedback or report a problem?",
        "acceptedAnswer": {
          "@type": "Answer",
          "text": "Write to us on the contact page: feedback, a bug, a question, or what you ran nfltr on. A person reads every message; leave your email if you want a reply."
        }
      },
      {
        "@type": "Question",
        "name": "Where do I start?",
        "acceptedAnswer": {
          "@type": "Answer",
          "text": "Start with Getting Started: install the CLI, enrol the machine with nfltr login, then share a local service with nfltr http 8080, which prints a share URL."
        }
      }
    ]
  }
---

1. [What is nfltr?](#what-is-nfltr)
2. [Who is it for, and when don't I need it?](#who-is-it-for)
3. [How is it different from SSH or a VPN?](#vs-ssh-vpn)
4. [Can I run the relay on my own network?](#own-relay)
5. [Does my data go through nfltr.xyz? What can the relay see?](#what-the-relay-sees)
6. [What happens if the relay goes down?](#failures)
7. [Which platforms are supported?](#platforms)
8. [Is nfltr open source?](#open-source)
9. [What does it cost?](#cost)
10. [How is the download verified?](#verify-download)
11. [How do I give feedback or report a problem?](#feedback)
12. [Where do I start?](#start)

***

<section class="faq" id="what-is-nfltr">

## What is nfltr?

nfltr connects services on machines that have no public address or open port. Every machine connects out to a relay (nfltr.xyz, or your own in beta), and the relay connects them inside one account. `nfltr http` gives a link to a local app or a folder of files; `nfltr cp`, `pipe`, `forward` and `ssh` move messages and files between your machines and carries TCP and SSH; `nfltr up` publishes services that clients reach on a local port; mailboxes take messages and webhooks over plain HTTP.

More: [When to use NFLTR](/docs/guides/when-to-use-nfltr)

</section>

<section class="faq" id="who-is-it-for">

## Who is it for, and when don't I need it?

It is for reaching a service on another network without opening a port, running a certificate authority or adding a VPN route: a database at home, an API in staging, a shell on a machine behind NAT, a dev server a reviewer should see. If both ends are already on one network, or a VPN you already run reaches the machine, you do not need it. A site that must stay up while your machine is off belongs on a static host or CDN.

More: [When to use NFLTR](/docs/guides/when-to-use-nfltr)

</section>

<section class="faq" id="vs-ssh-vpn">

## How is it different from SSH or a VPN?

A VPN joins machines into one network; nfltr connects named machines and services through a relay, so no machine needs an inbound port or a route to the others, and the organisation's access rules decide which machines reach which services. For one developer with a few machines a VPN already reaches, that VPN is simpler. SSH works with nfltr: `nfltr ssh`, or `nfltr pipe` as ssh's ProxyCommand, reaches a machine behind NAT, encrypted end to end. If your machines already share a private network, you can run the nfltr relay on it.

More: [SSH to a machine behind NAT](/docs/guides/ssh-behind-nat) · [Run your own relay (beta)](/docs/guides/own-relay)

</section>

<section class="faq" id="own-relay">

## Can I run the relay on my own network?

Yes, in beta: `nfltr relay serve` runs the relay on a Linux VM or machine of yours, with a public TLS certificate it gets and renews itself, yours, or a self-signed one your machines pin, and each machine enrols there with `nfltr join` and a relay code. `nfltr pipe`, `cp`, `forward` and `ssh` (messages, files, TCP and SSH tunnels) and `nfltr up` work on it, with each machine enrolled by a single-use code, and so do share links on a domain of yours (`--share-domain`) with a wildcard certificate on the machine that shares. Not in the beta: the dashboard and failover (it is one process on one machine). With your own relay, nfltr contacts nothing but that relay on its own; any STUN or TURN server you name is contacted because you set it up.

More: [Run your own relay (beta)](/docs/guides/own-relay) · [What leaves your network](/docs/guides/own-relay#egress)

</section>

<section class="faq" id="what-the-relay-sees">

## Does my data go through nfltr.xyz? What can the relay see?

Organisation sessions (`nfltr pipe`, `cp`, `forward`, `ssh`) between machines of your organisation are end-to-end encrypted. Share links from nfltr http are not encrypted end to end on nfltr.xyz: the relay ends their TLS, unless your machine holds a certificate of its own for the link's host name (--e2ee-cert). Webhook bodies are sealed to your key before the relay stores them. The relay can read the signed-in tunnel address (/browse/...), tunnels started with --allow-path or --e2ee=false, and raw TCP tunnels unless the protocol inside is encrypted (SSH is). It always sees metadata: which machines connect to which, when, and how much data flows.

More: [What the relay sees](/docs/guides/when-to-use-nfltr#relay-sees) · [End-to-end encryption](/docs/features/end-to-end-encryption)

</section>

<section class="faq" id="failures">

## What happens if the relay goes down?

Traffic that goes through it stops until it is back, and then your machines reconnect by themselves (within 12 seconds in the own-relay restart check). Keep your provider's console or SSH for emergency access. A deploy or restart of nfltr.xyz interrupts traffic through it until it is back.

More: [Architecture and guarantees](/docs/guides/architecture-and-guarantees)

</section>

<section class="faq" id="platforms">

## Which platforms are supported?

nfltr runs on macOS and Linux, amd64 and arm64, and in containers. The install page also has Windows builds of the CLI.

More: [Getting Started](/docs/guides/00-getting-started) · [Install](/install)

</section>

<section class="faq" id="open-source">

## Is nfltr open source?

The `nfltr` client and the relay server (`nfltr-relay`, which `nfltr relay` runs) are closed source. The data-plane library ([github.com/nfltr/link](https://github.com/nfltr/link)) is open source under Apache-2.0.

More: [nfltr.xyz or your own relay](/docs/guides/own-relay#when)

</section>

<section class="faq" id="cost">

## What does it cost?

nfltr is free until further notice; prices are not set yet, and we will announce any change before it applies.

More: [Pricing](/docs/guides/pricing)

</section>

<section class="faq" id="verify-download">

## How is the download verified?

Releases are signed. The install script and `nfltr update --apply` check the release's signed `manifest.json`, which names the component, the version and each binary's platform and SHA-256: they refuse a missing or bad signature, a binary listed for another platform, a checksum mismatch, and a release older than the installed one (or, for nfltr update, any release over a development build) unless `NFLTR_ALLOW_OLDER=1` (install script) or `--allow-older` (`nfltr update`) is given. `nfltr update` also refuses a manifest signed more than 30 days ago (a mirror hiding newer releases; the latest is re-signed weekly) unless `--allow-stale` is given. The release public key is in the install script, https://nfltr.xyz/install.sh. On Windows, compare the binary with `certutil -hashfile` against the signed `SHA256SUMS` in its release folder.

More: [Install](/install)

</section>

<section class="faq" id="feedback">

## How do I give feedback or report a problem?

Write to us on the contact page: feedback, a bug, a question, or what you ran nfltr on. A person reads every message; leave your email if you want a reply.

More: [Contact](/contact)

</section>

<section class="faq" id="start">

## Where do I start?

Start with Getting Started: install the CLI, enrol the machine with `nfltr login`, then share a local service with `nfltr http 8080`, which prints a share URL.

More: [Getting Started](/docs/guides/00-getting-started) · [CLI reference](/docs/cli)

</section>

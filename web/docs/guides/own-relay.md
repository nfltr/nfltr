---
title: Run Your Own Relay (Beta)
head_title: Run Your Own Relay (Beta) — NFLTR Tutorial
description: "Beta, step by step: run the nfltr relay on your own Linux VM with nfltr relay serve, a public TLS certificate it renews itself, your own, or a pinned self-signed one, enrol each machine with nfltr join and its relay code, then run tunnels, pipes and share links through it."
section: Tutorials
lead: "**Beta.** By default your machines meet on nfltr.xyz. You can instead run the relay on a VM or machine of your own and join your machines to it, so the path between them stays on your network. It is the same `nfltr` binary: `nfltr relay serve`. The relay gets and renews a public TLS certificate for its name, or takes yours, or makes a self-signed one; each machine enrols with a single-use code and holds a certificate of the relay's own machine CA. This tutorial goes from an empty Linux VM to your machines connected through it. Everything else on this site describes nfltr.xyz."
---

***

## nfltr.xyz or your own relay {#when}

The relay carries traffic between your machines' agents and clients. Machines connect out to the relay, so only the relay needs an open port.

<table>
  <tr><th></th><th>nfltr.xyz</th><th>Your own relay (beta)</th></tr>
  <tr><td>Who runs it</td><td>We do: updates, certificates, uptime.</td><td>You do: a VM, its firewall, its certificate, upgrades and backups.</td></tr>
  <tr><td>Where traffic goes</td><td>Through nfltr.xyz.</td><td>Through your relay. Your machines need to reach it; nothing else does.</td></tr>
  <tr><td>Accounts and machines</td><td>Your account; each machine enrols with its own certificate.</td><td>The first start makes machine <code>admin</code>'s enrolment code; each machine you add enrols with a code of its own, in admin's account or as an account of its own (<a href="#key">section 4</a>).</td></tr>
  <tr><td>Dashboard</td><td>Yes, with Google sign-in.</td><td>No. Everything below works from the CLI.</td></tr>
  <tr><td>SSH and TCP tunnels</td><td>Yes.</td><td>Yes.</td></tr>
  <tr><td>Share links</td><td>Yes, on nfltr.xyz.</td><td>Yes, on a domain of yours, with a wildcard certificate (<a href="#shares">section 7</a>).</td></tr>
  <tr><td>Availability</td><td>Our service.</td><td>One process on one machine: no failover. Agents reconnect by themselves after a restart.</td></tr>
  <tr><td>Software</td><td colspan="2">The same closed-source <code>nfltr</code> binary.</td></tr>
</table>

Use your own relay when the requirement is that traffic between your machines does not leave your network, and the features in the next table are the ones you need. If you need the dashboard, use nfltr.xyz.

## What works on your own relay {#matrix}

Checked on 2026-10-03 with four Linux containers on one Docker network, each standing in for a machine: a relay with a self-signed certificate (pinned by the others), two machines, and a second relay with a certificate from a private CA (no pin). Every command below ran with no relay flags, only the relay saved at enrolment.

<table>
  <tr><th>Use</th><th>Result</th><th>What was checked</th></tr>
  <tr><td><code>nfltr status</code></td><td>Works</td><td>Answers from your relay.</td></tr>
  <tr><td>A certificate from your CA</td><td>Works</td><td>Enrolled without a pin; messages across it.</td></tr>
  <tr><td>A share link from <code>nfltr up</code>, with a password</td><td>Works, with <code>--share-domain</code></td><td>Checked on 2026-11-01 with a test CA's wildcard certificate: the link on the relay's share domain answered 401 without the password and the page with it, and its TLS ended on the sharing machine, with the wildcard certificate given to it. Without <code>--share-domain</code> the relay refuses share links with a reason.</td></tr>
  <tr><td><code>nfltr serve</code> / <code>forward</code>, <code>nfltr serve ssh --ssh</code> with <code>nfltr ssh</code></td><td>Works</td><td>Checked on 2026-10-26 with a relay, agents and clients on one machine, each with only the relay saved at enrolment: bytes through a forwarded service, and <code>ssh</code> through the embedded SSH server ran a command.</td></tr>
  <tr><td>A second account (a machine enrolled without <code>--account</code>)</td><td>Works</td><td>A client of that account reached its agent; neither account reached the other's agents. A machine added or revoked while the relay runs takes effect without a restart.</td></tr>
  <tr><td><code>nfltr up</code> with tcp services and <code>connect:</code>, <code>nfltr pipe</code></td><td>Works</td><td>Checked on 2026-11-01: bytes through a <code>connect:</code> mapping to a tcp service, and <code>nfltr pipe</code> to an end-to-end encrypted one.</td></tr>
  <tr><td>Backup and restore, upgrade</td><td>Works</td><td>Checked on 2026-11-01: the data directory copied with the relay stopped, deleted, restored: the same machines and share link. The previous release's data directory read by the new relay: its share link.</td></tr>
  <tr><td>Health check and metrics</td><td>Works</td><td>Checked on 2026-11-01: <code>GET /healthz</code> on the relay's port; Prometheus metrics on the loopback port named with <code>--metrics-port</code> (section 1).</td></tr>
  <tr><td>Certificate files replaced</td><td>Works</td><td>Checked on 2026-11-01: new files written over <code>--tls-cert</code> and <code>--tls-key</code> were served within seconds, with no restart; clients kept working unchanged.</td></tr>
</table>

## 1. Prepare a Linux VM {#vm}

Any small Linux VM or machine that your other machines can reach, amd64 or arm64. Install the CLI with the relay (`--with relay` adds `nfltr-relay`, which `nfltr relay serve` runs), copy both where every user can run them, and give the relay its own user and data directory:

```bash
$ curl -fsSL https://nfltr.xyz/install.sh | sh -s -- --with relay
$ sudo install -m 755 ~/.local/bin/nfltr ~/.local/bin/nfltr-relay /usr/local/bin/
$ sudo useradd --system --create-home --home-dir /var/lib/nfltr-relay nfltr-relay
$ sudo chmod 00700 /var/lib/nfltr-relay
```

The relay listens on one TCP port, 8444, for everything: agents, clients and browsers (gRPC, the agent link and HTTPS share it). Open it to your machines only, for example with ufw:

```bash
$ sudo ufw allow from 10.0.0.0/8 to any port 8444 proto tcp
```

The relay also listens on UDP at the same port, 8444, for QUIC: where UDP reaches it, relayed connections ride QUIC and keep their speed on a lossy network; where it does not, they use TCP as before. Open it the same way (`proto udp`), or start the relay with `AGENT_LINK_QUIC_LISTEN=` (empty) to serve TCP only.

Nothing else needs to be reachable: the internal API and the Prometheus metrics (`/metrics`) listen on 127.0.0.1, on ports the relay picks at each start and writes to `<data-dir>/ports.json`. To scrape the metrics at a fixed port, name it: `--metrics-port 9464` (still on 127.0.0.1). For a health check, `GET /healthz` on that port answers 200 while the relay serves. `--http-port` changes the public port; `--listen` binds one address instead of all.

## 2. Choose the TLS certificate {#tls}

The relay does not listen on the network without TLS. Pick one:

- **A public certificate the relay gets and renews itself**, for a public name such as `relay.example.com`: `--tls-auto --tls-name relay.example.com --http-port 443`. Point the name's A record (and AAAA, if it has one) at this machine and open TCP port 443 to the internet, where Let's Encrypt checks the name; using it accepts their terms of service. If your router or firewall sends port 443 to another port of the relay, give that port as `--http-port` and add `--public-port 443`. Your machines need no pin. The certificate is kept in `<data-dir>/tls` and renewed 30 days before it ends, with no restart. Until the first one is there the relay serves a self-signed one, its log says what is missing, and it tries again by itself. It is for that one name: share links keep their own certificate ([section 7](#shares)).
- **A certificate your machines already trust** (your company CA, or a public one such as Let's Encrypt via certbot) for the name your machines use, for example `relay.example.com`. Your machines need no pin. Put the PEM files where the relay user can read them, e.g. `/etc/nfltr-relay/fullchain.pem` and `privkey.pem` (mode 0640, group `nfltr-relay`).
- **A self-signed certificate** that the relay creates once and keeps in `<data-dir>/tls` (ten years). Your machines pin its SHA-256 fingerprint: they trust exactly that certificate, and any other host is verified as before. List every name and IP your machines use with `--tls-name`.

What an organisation signs for this relay (its owner's root at `nfltr org init`, a machine at `nfltr join`) names the relay by the name your machines dial, or by the certificate's fingerprint where they pin it or dial a private name or address, so that no other relay can use it here. The relay knows its names from its certificate: there is nothing to set. Only when something in front of the relay ends TLS, or the certificate is a wildcard, tell the relay the name your machines dial: start it with `NF1_HOSTS=relay.example.com:8444` in its environment (several with spaces between).

**From self-signed to automatic:** stop the relay and start it on the same data directory with `--tls-auto --tls-name relay.example.com` in place of `--tls-self-signed`. Keep the port your machines use: leave `--http-port` as it was, send port 443 to it, and add `--public-port 443`. Nothing changes on your machines. One that reaches the relay by its address, or by any name but that one, still gets the self-signed certificate it pinned; one that reaches it by that name accepts the public one, as long as it has the usual public CAs in its trust store.

## 3. Start the relay {#start}

Start it once in the foreground as the relay user to create the first machine's enrolment code and see the banner. With an automatic certificate, start it as the service below instead: port 443 needs the permission its unit gives, and the banner is in its log. With your certificate:

```bash
$ sudo -u nfltr-relay nfltr relay serve --data-dir /var/lib/nfltr-relay \
    --tls-cert /etc/nfltr-relay/fullchain.pem --tls-key /etc/nfltr-relay/privkey.pem
```

Or self-signed:

```bash
$ sudo -u nfltr-relay nfltr relay serve --data-dir /var/lib/nfltr-relay --tls-self-signed --tls-name relay.lan,192.168.1.10
nfltr-relay (beta): HTTPS 0.0.0.0:8444 (agents, clients and browsers), data /var/lib/nfltr-relay
Enrolment code of the first machine (admin): /var/lib/nfltr-relay/admin-enrol-code (created now, single use, valid 24 h; it is not printed); nfltr-relay machines code --data-dir /var/lib/nfltr-relay --code-file /var/lib/nfltr-relay/admin-enrol-code prints it as the relay code that machine's nfltr join takes
Another machine: nfltr-relay machines code --data-dir /var/lib/nfltr-relay --name <machine> --account <the first machine's name> (one code per machine, one account; admitted without a restart), or nfltr machines add on the admin machine
TLS certificate SHA-256: 3f1c…9a07
On each machine: nfltr join, and paste its code (it carries this relay's address, URL and certificate pin)
```

Who can use the relay: only machines you enrol can register with it or serve through it. Someone without a certificate reaches only what an enrolled machine shares with them: a service by its full `nf1` address, which holds a secret, or a share link ([section 7](#shares), off without `--share-domain`). To refuse `nf1` addresses too, start the relay with `NF1_ENABLED=false` in its environment.

Secure defaults, with no flags to turn them off: every machine presents a certificate of the relay's machine CA; the relay always serves TLS (on loopback with neither flag it makes a self-signed certificate); a data directory other users can read is refused. Stop it with Ctrl+C and run it as a service:

```ini
# /etc/systemd/system/nfltr-relay.service
[Unit]
Description=nfltr relay (beta)
After=network-online.target

[Service]
User=nfltr-relay
ExecStart=/usr/local/bin/nfltr relay serve --data-dir /var/lib/nfltr-relay --tls-cert /etc/nfltr-relay/fullchain.pem --tls-key /etc/nfltr-relay/privkey.pem
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
$ sudo systemctl enable --now nfltr-relay
$ sudo journalctl -u nfltr-relay | grep 'TLS certificate SHA-256'
```

For the self-signed form, use the `--tls-self-signed --tls-name …` flags in `ExecStart` instead of the certificate files. For the automatic one, use `--tls-auto --tls-name relay.example.com --http-port 443`, and add `AmbientCapabilities=CAP_NET_BIND_SERVICE` under `[Service]`: a port below 1024 needs it. Then `sudo journalctl -u nfltr-relay | grep 'tls:'` shows the certificate issued, or what is missing and when the relay tries again. The metrics `nfltr_relay_proxy_tls_certificate_expiry_timestamp_seconds` and `nfltr_relay_proxy_tls_certificate_last_failure_timestamp_seconds` give its end and the last failed try; `GET /healthz/certs` answers 503 while a renewal fails.

The relay limits each agent to 1000 requests per second, with bursts up to twice that. The start-up log prints the limit, and a request over it is answered 429 with a body naming `--agent-rate-limit`. Change it with `--agent-rate-limit N`, or turn it off with `--agent-rate-limit 0` (which also turns off the per-visitor limit on share links) when every machine on the relay is yours. The number of connected agents is not limited unless you set `--max-agents N`; an agent above it stops with an error naming the limit.

## 4. Machines and accounts {#key}

The relay authenticates every machine by a certificate of its own machine CA (`<data-dir>/machine-ca/`, its key 0600). A machine enrols once with a single-use code: it makes its key itself (never sent), the relay signs its certificate, and the certificate lasts 24 hours and renews itself. The first start wrote machine `admin`'s code to `/var/lib/nfltr-relay/admin-enrol-code` (mode 0600, single use, valid 24 hours); it is never printed, logged or put on a command line. This prints it as the relay code that the first machine's `nfltr join` takes (section 5):

```bash {demo="own-relay relay"}
$ sudo -u nfltr-relay nfltr relay machines code --data-dir /var/lib/nfltr-relay --code-file /var/lib/nfltr-relay/admin-enrol-code
```

A relay code is the single-use code with the relay's address, HTTPS URL and, for a self-signed certificate, its pin (from `--tls-name`, or a `--listen` address, and the bound port; `--relay host:port --proxy-url https://host:port` set the address a machine reaches when it is another, such as behind a port forward). Each other machine gets a code of its own, printed once (one hour; `--ttl` changes it; `--json` prints the bare code for scripts). `home` here is the name that the first machine took:

```bash {demo="own-relay relay"}
$ sudo -u nfltr-relay nfltr relay machines code --data-dir /var/lib/nfltr-relay --name laptop --account home
```

The code says that name, and `nfltr join` takes it without asking (`nfltr join --machine NAME` chooses another). The first machine's code says none: `nfltr join` asks, and Enter takes the host name.

With `--account`, naming a machine of an account (its id, or a name only one machine holds), the new machine joins that account: machines of one account reach each other by `<machine>/<service>` (`nfltr pipe laptop/chat` to `nfltr serve chat` on `laptop`). Files and commands (`--recv`, `--exec`) need an organisation's end-to-end encrypted sessions ([section 6](#other)). Without `--account` the machine is an account of its own (a person or a group of machines whose agents the others must not reach); a machine of another account never reaches it. A running relay admits the new machine without a restart. `nfltr relay machines list --data-dir …` lists the machines; `nfltr relay machines revoke --data-dir … <machine id>` removes one, and the relay refuses it from then on: its connections end at once, and so do the sessions open on them. A client's open session ends with reason `ERROR_REASON_UNAUTHENTICATED`, and `nfltr pipe` exits 2 (`auth`). A revoked machine's name is free again at once.

## 5. Point each machine at the relay {#point}

On every machine, `nfltr join` reads its relay code at a prompt (or `--code-file FILE|-`), saves the relay and the pin it carries, and enrols the machine. At a prompt, a machine whose account holds no organisation also makes your organisation of one there, as `nfltr login` does (this machine its root; `nfltr login --relay … --code-file` the same); from a file or a pipe it makes none and names the `nfltr org init` that makes it:

```bash
$ nfltr join --code-file - < admin.relaycode
Relay relay.lan:8444 saved (/home/you/.config/nfltr/nfltr.json)
This machine is enrolled at relay relay.lan:8444.
This machine is in no organisation. Make one later with nfltr org init (its root stays on that machine), or join your account's with a code from nfltr machines add on its issuer's machine (nfltr join here).
$ rm admin.relaycode
$ nfltr status
```

**The admin machine by signing in, with no code.** Start the relay with your IdP: `--sign-in <issuer URL> --client-id <id> --admin-email <address>` (all three; register `<id>` at the IdP as a public client with a loopback redirect). `nfltr relay machines link --data-dir /var/lib/nfltr-relay` then prints the relay's sign-in link: its address, URL, pin, IdP and client id, all public. On the admin machine, `nfltr join <link>` makes the machine's key, opens the IdP's sign-in in the browser and sends the ID token with a request for that key; the relay takes it only from `<address>` (verified), for `<id>`, unexpired, and with its nonce naming that key, and then spends the first start's code for it. It works once: a second sign-in, or the same token again, is refused (403); an IdP the relay cannot reach answers 503 and spends nothing. After the first start's 24 hours, mint the admin a code instead (`machines code --name admin`). The sign-in admits a relay machine only: the organisation's root still decides who is a member.

The machine enrolled with the first start's code is the relay's admin machine: there, `nfltr machines add` and `nfltr people invite` mint the next machines' codes over the relay's API (one hour, single use, in the admin's account; any other machine is refused with 403). Provisioning scripts can keep `nfltr login --relay <host:port> --proxy-url <url> [--cert-sha256 <fp>] --code-file -`, which takes a bare code, or a relay code: that carries the URL and the pin, so leave both flags out.

Copy each code to its machine the way you copy any secret (scp, your secrets manager) and keep it out of shell history and chat; a code works once. Leave out `--cert-sha256` for a certificate your machines trust. From now on every `nfltr` command on that machine uses your relay, unless `NFLTR_SERVER` or `NFLTR_PROXY_URL` in the environment names another one. `NFLTR_RELAY_CERT_SHA256` overrides the saved pin. `nfltr login --relay hosted` goes back to nfltr.xyz. A config directory (`NFLTR_CONFIG`) is one machine: a second identity on the same host is a second directory with its own code. A machine that already holds a certificate that has not expired (for nfltr.xyz or another relay) is not enrolled over: `nfltr join` says so and changes nothing. To enrol it here anyway, `nfltr login --relay <host:port> --proxy-url <url> [--cert-sha256 <fp>] --code-file - --replace`, then revoke the old machine where it was enrolled.

## 6. Messages and files between your machines {#other}

Files, messages and commands between your machines go through `nfltr cp` and `nfltr pipe` across your relay as in [Send files and messages](/docs/guides/send-files-and-messages): `cp` to a `serve --recv` service, `pipe` to a `serve` service. They are end-to-end encrypted organisation sessions ([Organisations](/docs/guides/organisations)), so both machines are enrolled, and your relay carries only ciphertext.

## 7. Share links on your domain {#shares}

`nfltr up` gives an http service a link that a browser opens, with a password if you set one ([Share a local app](/docs/guides/share-local-app)). On your own relay the links are names under a domain of yours:

1. Choose the domain, for example `share.example.com`, and point a wildcard DNS record, `*.share.example.com`, at the relay.
2. Get a wildcard certificate for `*.share.example.com` that your visitors' browsers trust: from your company CA, or a public CA for a public domain. Let's Encrypt cannot issue one for a private domain.
3. Start the relay with `--share-domain share.example.com` (add it to `ExecStart`). That one flag is the relay's domain: share links `<code>.share.example.com`, each agent at `<agent>.share.example.com` for requests from its account's machines, and, with TLS, end-to-end encrypted links on its port. TCP tunnels need no flag.
4. Give the wildcard certificate and key to each machine that shares, in its `nfltr up` file (`e2ee_cert`, `e2ee_key`) or as `NFLTR_E2EE_CERT` and `NFLTR_E2EE_KEY` in its environment.

```yaml
services:
  web: { http: 8080, share_auth: "friend:${FRIEND_PASS}", e2ee_cert: /etc/nfltr/share.pem, e2ee_key: /etc/nfltr/share.key }
```

```bash
$ FRIEND_PASS=… nfltr up -c nfltr.yaml
```

The link is end to end encrypted: TLS ends on the sharing machine with that certificate, and the relay forwards the encrypted bytes on its port. The link therefore names that port unless it is 443, for example `https://k3x9….share.example.com:8444/`, and your visitors need to reach it. A machine that shares without the certificate gets a link whose TLS the relay ends with its own certificate, so the relay can read that link's traffic.

## What your relay stores {#sees}

On disk, under the data directory: the machine CA, the `machines` file and `shares.db` (share codes and the messages not yet received). Which agents are connected is kept in memory only.

## What leaves your network {#egress}

With your own relay, nfltr contacts nothing but your relay on its own: not nfltr.xyz, and no other service of ours or anyone else's. Checked on 2026-10-03 with the same containers as the table above, on a Docker network with no route out. Their only DNS server and gateway was a logger that recorded every name looked up and every connection attempt, while every row of that table ran:

- The relay and the machines (`nfltr` commands, agent-to-agent messages) looked up no name but the relay's own, and attempted no connection out of the network.

What still goes out, and only because you set it up:

- **Let's Encrypt**, from the relay with `--tls-auto` ([section 2](#tls)), and when a machine shares a link without the wildcard certificate ([section 7](#shares)).
- **`nfltr update`** downloads releases from `storage.googleapis.com/nfltr-downloads`, only when you run it, and says so first when your own relay is configured. Nothing in nfltr checks for updates by itself. To keep the relay's VM offline, copy the binary to it instead.
- **`nfltr login`** signs in to nfltr.xyz; you do not need it with your own relay.

## Restart, upgrade, back up {#operate}

- **Restart** (`sudo systemctl restart nfltr-relay`): the machines and the self-signed certificate stay the same, share codes and messages not yet received stay (in the data directory's `shares.db`), and agents reconnect by themselves (in the check above, within 12 seconds). Certificate files you replace in place (`--tls-cert`, `--tls-key`, for example after a renewal) need no restart: the relay checks them at most every 10 seconds and serves the new pair; a pair that does not load is ignored and the current one kept.
- **Upgrade**: `sudo nfltr update --apply` (or the two install commands again), then restart. Upgrade the machines' CLIs the same way.
- **Back up**: stop the relay and copy `/var/lib/nfltr-relay` (`machine-ca/`, `machines`, `shares.db` with its `-wal` and `-shm` files, and `tls/` unless you bring the certificate files). To restore, put the copy back with the relay stopped and start it: the same machines and share codes.
- **New machine CA**: stop the relay, delete `machine-ca/`, `machines` and `admin-enrol-code`, start it, and enrol each machine again with a new code. **New self-signed certificate**: delete `tls/cert.pem` and `tls/key.pem` the same way; machines need the new pin.

## Not supported in the beta {#not-supported}

- Share links without `--share-domain`: the relay refuses them with HTTP 400 and its reason, `shares need http.share_domain` (<a href="#shares">section 7</a>).
- The dashboard and Google sign-in; high availability, failover or several relays; an automatic wildcard certificate for share links; Windows as the relay host.

## Troubleshooting {#troubleshooting}

<table>
  <tr><th>The CLI prints</th><th>Cause and fix</th></tr>
  <tr><td><code>relaytrust: certificate 623f…c7c9 is not the pinned relay certificate and does not verify: x509: certificate signed by unknown authority</code></td><td>The saved pin (or <code>NFLTR_RELAY_CERT_SHA256</code>) is not the relay's certificate, e.g. after <code>tls/</code> was recreated. Save the new pin with the fingerprint from the relay's log: <code>nfltr login --relay &lt;host:port&gt; --proxy-url &lt;url&gt; --cert-sha256 &lt;fingerprint&gt;</code>.</td></tr>
  <tr><td><code>tls: failed to verify certificate: x509: certificate signed by unknown authority</code></td><td>A self-signed relay and no pin on this machine: enrol with a relay code (<code>nfltr join</code>), which carries the pin, or save it with <code>nfltr login --relay … --cert-sha256</code>. With your own CA, install the CA in the machine's trust store.</td></tr>
  <tr><td><code>--cert-sha256: certificate fingerprint "…": want the 64 hex digits of a SHA-256</code></td><td>The fingerprint was cut or mistyped. Copy the whole line from the relay's log.</td></tr>
  <tr><td><code>no machine certificate for relay relay.lan:8444</code></td><td>This machine has not enrolled: run <code>nfltr join</code> with its relay code.</td></tr>
  <tr><td><code>HTTP 401</code> from the relay</td><td>The certificate is not this relay's machine CA's, or the machine was revoked: enrol it again with a new code.</td></tr>
  <tr><td><code>dial tcp 192.168.1.10:8444: connect: connection refused</code></td><td>The relay is not running or the firewall blocks the port: check <code>systemctl status nfltr-relay</code> and the ufw rule.</td></tr>
  <tr><td><code>--listen 0.0.0.0: give --tls-cert and --tls-key, or --tls-auto --tls-name &lt;public name&gt; (a public certificate the relay gets and renews itself), or --tls-self-signed (whose fingerprint clients pin)</code></td><td>Started on a network address without a certificate. Add one of the TLS forms from step 2.</td></tr>
  <tr><td><code>data dir /var/lib/nfltr-relay is open to other users (mode 755): chmod 700 /var/lib/nfltr-relay</code></td><td>Run the <code>chmod</code> it names.</td></tr>
</table>

Related: [Send files and messages](/docs/guides/send-files-and-messages) · [Share a local app](/docs/guides/share-local-app) · [Organisations](/docs/guides/organisations).

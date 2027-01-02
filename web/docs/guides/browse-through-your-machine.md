---
title: Browse the Web Through One of Your Machines
head_title: Browse the Web Through One of Your Machines — NFLTR Tutorial
description: "Tutorial: browse the web from a phone or a laptop through a machine you own, with tinyproxy on that machine, nfltr up publishing it to your organisation end to end encrypted, nfltr access allow for each device, and a proxy setting pointing at a local port."
section: Tutorials
lead: "A web proxy on a machine you own, at home or in an office, becomes a local port on your phone and your laptop. Sites then see that machine's address, not the network you are on. The proxy listens on the machine's loopback only; only the devices an access rule names reach it, end to end encrypted."
---

***

## Goal

On `work-laptop`, `curl -x http://127.0.0.1:18889 http://example.com/` fetches the page through `home-server`, a machine you own; a phone browses the same way over Wi-Fi.

## Prerequisites

- **`home-server`**, the machine whose network you browse from, and **`work-laptop`**: each with the `nfltr` CLI, signed in with `nfltr login`. `home-server` keeps your [organisation](/docs/guides/organisation-two-machines)'s root (step 1), so it stays on.
- **A phone** (optional): the [nfltr Android app](/docs/guides/android-app).

## 1. An organisation with both machines

Skip this step when `home-server` keeps your organisation's root and `work-laptop` is in it already (`nfltr org status` on each).

On `home-server`, make the organisation. It asks for a new passphrase for the root, twice; move the recovery key it writes offline:

```bash {run tty="correct horse battery staple\ncorrect horse battery staple\n" expect="Your organisation is ready" timeout="120s" env="NFLTR_CONFIG=$NFLTR_CONFIG_3"}
$ nfltr org init
New passphrase of the organisation root (~/.config/nfltr/org/root-org.key, at least 12 characters):
The passphrase again:
Your organisation is ready; this machine (home-server) is in it, in group all.
```

On `home-server`, make one code for `work-laptop`:

```bash {run capture="CODE=(nfltr-join-v1\.[A-Za-z0-9_-]+)" env="NFLTR_CONFIG=$NFLTR_CONFIG_3"}
$ nfltr machines add work-laptop
nfltr-join-v1.Y29kZSBlbnJfMDEy...
On work-laptop, run nfltr join and paste this code. It works once, within 15 minutes.
```

On `work-laptop`, paste it:

```bash {run tty="$CODE\n" expect="enrolled as work-laptop" env="NFLTR_CONFIG=$NFLTR_CONFIG_2"}
$ nfltr join
Paste the code or invite you were sent:
enrolled as work-laptop (groups all) until 2026-12-20T17:16:33Z; this machine's nfltr service renews it, installed now (nfltr daemon status)
```

## 2. A proxy on the machine's loopback

On `home-server`, install tinyproxy (`brew install tinyproxy` on macOS, `sudo apt install tinyproxy` on Debian or Ubuntu). If your package manager started it as a service on port 8888, stop that one (`sudo systemctl disable --now tinyproxy`): it may listen on every address.

Write `tinyproxy.conf`. It listens on 127.0.0.1 only and answers only 127.0.0.1, so nothing on the network reaches it directly; `CONNECT` (HTTPS) goes only to ports 443 and 80:

```bash {run}
cat > tinyproxy.conf <<'EOF'
Port 18888
Listen 127.0.0.1
Allow 127.0.0.1
ConnectPort 443
ConnectPort 80
MaxClients 300
Timeout 120
EOF
```

Run it in a terminal of its own (`-d` keeps it in the foreground and logs there):

```bash {run needs="tinyproxy" bg="Accepting connections"}
$ tinyproxy -d -c tinyproxy.conf
NOTICE    Initializing tinyproxy ...
INFO      Starting main loop. Accepting connections.
```

If it prints `Could not create listening sockets`, another program has port 18888: put another port in `Port` and in step 4.

This tutorial also serves one page on `home-server`, to have something to browse:

```bash {run}
$ echo 'hello through home-server' > index.html
```

```bash {run bg="Serving HTTP"}
$ python3 -u -m http.server 8080 --bind 127.0.0.1
Serving HTTP on 127.0.0.1 port 8080 (http://127.0.0.1:8080/) ...
```

## 3. Who may use it

A service in organisation mode admits only the machines an access rule lets in. On `home-server`, list the rules:

```bash {run expect="group:all may use group:all/\*" env="NFLTR_CONFIG=$NFLTR_CONFIG_3"}
$ nfltr access list
rules number 1
group:all may use group:all/*
```

`nfltr org init` signs this one rule: every machine of your organisation may use every service of it, so the proxy too. Keep it if every machine you add is your own device. To let only the devices you name use the proxy, take it away. That rule is also what lets your machines use their other services: before you remove it, give each of those its own rule (`nfltr access allow <who> <machine>/<service>`). Then, on `home-server` (it says what the removal cuts and asks; then the root's passphrase once):

```bash {run tty="y\ncorrect horse battery staple\n" expect="Done" timeout="120s" env="NFLTR_CONFIG=$NFLTR_CONFIG_3"}
$ nfltr access remove all all/*
Removing all all/* cuts every machine's access to every service in the organisation: none of its machines (2 now) reaches a service on another except through the 0 other rules (nfltr access list).
Afterwards: nfltr access allow <machine or group> <machine>/<service> for each service a machine needs (for example nfltr access allow work-laptop home-server/proxy); nfltr access list shows the rules left.
Remove it? [y/N] y
Remove the rule that lets group all use * on every machine of group all? Passphrase:
Done. Machines learn it within 30 seconds, within 10 minutes if the relay withholds the push, and within 1 hour if a relay replays an older status (clients from v2.1.104; earlier clients up to 24 hours).
```

## 4. Publish it to your organisation

On `home-server`, in another terminal, write `proxy.yaml`: the service `proxy` is tinyproxy's port, in organisation mode (`e2ee: true`), so a session to it is end to end encrypted between the device and `home-server`:

```bash {run}
$ printf 'agent: home-server\nservices:\n  proxy: { tcp: 18888, e2ee: true }\n' > proxy.yaml
```

```bash {run bg="home-server/proxy" env="NFLTR_CONFIG=$NFLTR_CONFIG_3"}
$ nfltr up -c proxy.yaml
Connected — waiting for requests... (press Ctrl+C to stop)
SERVICE  TYPE  AGENT              ACCESS
proxy    tcp   home-server/proxy  nfltr forward home-server/proxy --listen 127.0.0.1:<local-port>
```

It opens no port: it holds one connection out to the relay and dials 127.0.0.1:18888 only for a session an access rule admits.

## 5. Connect the laptop

On `work-laptop`, turn the service into a local port:

```bash {run bg="listening" env="NFLTR_CONFIG=$NFLTR_CONFIG_2 NFLTR_SERVER=$NFLTR_RELAY_HTTP"}
$ nfltr forward home-server/proxy --listen 127.0.0.1:18889
connect forward: listening -> home-server/proxy on 127.0.0.1:18889
```

No rule lets `work-laptop` use the proxy yet, so `home-server` refuses it:

```bash {run expect="refused"}
$ curl -sS -x http://127.0.0.1:18889 http://127.0.0.1:8080/ || echo refused
curl: (56) Recv failure: Connection reset by peer
refused
```

and `nfltr forward` says why, and what to run:

```text
connect forward: error -> home-server/proxy [e2ee_client_refused] the service refused this machine's organisation certificate (the organisation's access rules do not let it use the service, or it is revoked or expired, ...); to ask for it: nfltr access request home-server/proxy --for 1h --reason WHY
```

For your own devices there is nothing to ask: you hold the root, on `home-server`.

On `home-server`, let `work-laptop` use the proxy:

```bash {run tty="correct horse battery staple\n" expect="Done. Machines learn it" timeout="120s" env="NFLTR_CONFIG=$NFLTR_CONFIG_3"}
$ nfltr access allow work-laptop home-server/proxy
Allow machine work-laptop to use home-server/proxy? Passphrase:
Done. Machines learn it within 30 seconds, within 10 minutes if the relay withholds the push, and within 1 hour if a relay replays an older status (clients from v2.1.104; earlier clients up to 24 hours).
```

On `work-laptop`, the same request goes through `home-server` once it learns the rule (here to the page `home-server` serves on its own loopback; a site on the web works the same way):

```bash {run needs="tinyproxy" expect="hello through home-server" timeout="90s"}
$ until curl -s -x http://127.0.0.1:18889 http://127.0.0.1:8080/; do sleep 2; done
hello through home-server
```

In the browser, set the HTTP and HTTPS proxy to `127.0.0.1`, port `18889`: Firefox's Settings, Network Settings, Manual proxy configuration (tick "Also use this proxy for HTTPS"); on macOS, System Settings, Network, your network, Details, Proxies, Web Proxy (HTTP) and Secure Web Proxy (HTTPS); on Windows, Settings, Network & internet, Proxy, Manual proxy setup. Keep `nfltr forward` running while you browse.

## 6. Connect the phone

On `home-server`, make a code for the phone and paste it into the nfltr app (Join), as the [Android guide](/docs/guides/android-app) shows:

```bash {run skip="needs a phone"}
$ nfltr machines add phone
```

Then let the phone use the proxy:

```bash {run skip="needs a phone"}
$ nfltr access allow phone home-server/proxy
```

On the phone, in the app's Forwards screen, turn on `home-server/proxy` and note its port (for example 8000). Then, in Android's Settings, Wi-Fi, your network, Edit (or the gear), Advanced, Proxy: Manual, host name `127.0.0.1`, port the forward's port. The browser on the phone now goes through `home-server` on that Wi-Fi network.

Only Wi-Fi networks have a proxy setting: on mobile data the phone's traffic does not use it. Set it on each Wi-Fi network you want to use it on, and set it back to None when the forward is off, or the browser reaches nothing on that network.

## What it does and does not do

- Sites see `home-server`'s public address and its provider's network, not yours. They still see everything else your browser tells them (cookies, logins), and the blocks and filters of `home-server`'s provider still apply.
- nfltr carries the bytes end to end encrypted between your device and `home-server`; the relay cannot read them. Between `home-server` and a site, plain HTTP is readable by `home-server`'s network as on any connection; HTTPS sites stay encrypted to the site.
- Anything an allowed device asks the proxy for, `home-server` fetches: also pages on its own network and its own loopback over HTTP (as the page in this tutorial). Allow only your own devices; `nfltr access remove` drops a rule, `nfltr machines revoke phone` cuts a lost phone off.
- Only the browser (and apps that use the system proxy) go through it, not every app on the device.

## When something fails

| What you see | What to do |
|---|---|
| `curl: (56)` or a browser connection error, and `nfltr forward` logs `[e2ee_client_refused]` | No rule lets this device use the proxy: on `home-server`, `nfltr access allow <device> home-server/proxy` (`nfltr access list` shows the rules). Someone else's device asks with the `nfltr access request` command the log names. |
| A connection is closed after 10 seconds with nothing loaded | `home-server` is offline or its `nfltr up -c proxy.yaml` is not running: start it there. |
| The browser says the proxy refuses connections | `nfltr forward` is not running on this device: start it again (on the phone, turn the forward on). |
| tinyproxy's terminal shows `Refused CONNECT method on port ...` | The site is on a port other than 443 or 80; `ConnectPort` keeps it out on purpose. |
| tinyproxy says `Could not create listening sockets` | Another program has its port: change `Port` in `tinyproxy.conf` and `tcp:` in `proxy.yaml` to a free port. |

## Keep it running

`nfltr up -c proxy.yaml` stops when its terminal closes. To keep the proxy published after a reboot, run it as the machine's service with `nfltr daemon install -c` and the file's full path (the same service keeps the organisation running, as `nfltr org init` set it up):

```bash {run skip="installs a service"}
$ nfltr daemon install -c "$PWD/proxy.yaml"
```

Run tinyproxy as a service too (`brew services start tinyproxy`, or the `tinyproxy` systemd unit), with the settings of step 2 in its own config file (`/opt/homebrew/etc/tinyproxy/tinyproxy.conf`, `/etc/tinyproxy/tinyproxy.conf`).

## Clean up

Press Ctrl+C in the `nfltr forward` terminal on `work-laptop`, then in the `nfltr up` terminal on `home-server`, then stop the web page and tinyproxy. Set the browser's proxy back to none.

```bash {run interrupt}
# Ctrl+C in the nfltr forward terminal
```

```bash {run interrupt}
# Ctrl+C in the nfltr up terminal
```

## Next

- [nfltr on Android](/docs/guides/android-app): joining the phone and its Forwards screen.
- [Organisations](/docs/guides/organisations): rules, groups, revocation and the access log.
- [Reach a home service from your laptop](/docs/guides/home-service): any other service of the machine as a local port.

---
title: Reach a Private LAN
head_title: Reach a Private LAN — NFLTR Tutorial
description: "Tutorial: reach hosts on a private network through one machine on it. nfltr up on the LAN machine publishes each LAN host:port you name as a service; nfltr forward on your laptop turns one into a local port."
section: Tutorials
lead: "Reach a NAS, a database or an admin page on a private network, from anywhere, through one machine on that network. The machine runs `nfltr up` with one service per LAN host and port you want to reach, and forwards nothing else. Your laptop reaches a service with `nfltr forward`, as a local port."
---

***

## Goal

From your laptop, `curl` a web server on the LAN at `http://192.168.1.20:8080/`, which has no public address.

## Prerequisites

- **A machine on the LAN** (the LAN machine, here `home-server`) with the `nfltr` CLI, enrolled in your account with `nfltr login`. A machine's name in your account is the name `nfltr machines list` shows.
- **Your laptop** with the `nfltr` CLI, enrolled in the same account the same way.

## 1. Find the target's LAN address

Use the host you want to reach. In this tutorial it is a small web server on the LAN machine itself, at the LAN machine's own address:

```bash {run os="darwin" capture="LAN_IP=(\d+\.\d+\.\d+\.\d+)"}
$ LAN_IP=$(ipconfig getifaddr en0); echo "$LAN_IP"
192.168.1.20
```

```bash {run os="linux" capture="LAN_IP=(\d+\.\d+\.\d+\.\d+)"}
$ LAN_IP=$(hostname -I | awk '{print $1}'); echo "$LAN_IP"
192.168.1.20
```

```bash {run}
$ echo 'hello from the LAN' > index.html
```

```bash {run bg="Serving HTTP"}
$ python3 -u -m http.server 8080
Serving HTTP on :: port 8080 (http://[::]:8080/) ...
```

## 2. Publish the LAN host and port

On the LAN machine, write a config with one service per destination. `agent:` is the LAN machine's name; `forward:` is the LAN host and port that service reaches; the agent dials only the targets in the file, so nothing else on the LAN is reachable:

`lan.yaml`, with the LAN host's address in place of `192.168.1.20`:

```yaml
agent: home-server
services:
  web: { tcp: 8080, forward: "192.168.1.20:8080" }
```

Or write it from the address found in step 1:

```bash {run}
$ printf 'agent: home-server\nservices:\n  web: { tcp: 8080, forward: "%s:8080" }\n' "$LAN_IP" > lan.yaml
```

```bash {run bg="home-server/web" env="NFLTR_CONFIG=$NFLTR_CONFIG_3"}
$ nfltr up -c lan.yaml
Connected — waiting for requests... (press Ctrl+C to stop)
SERVICE  TYPE  AGENT            ACCESS
web      tcp   home-server/web  nfltr forward home-server/web --listen 127.0.0.1:<local-port>

From another computer (on this machine's own network the target is reachable directly):
  web: nfltr forward home-server/web --listen 127.0.0.1:8080, then open http://127.0.0.1:8080/ in a browser
```

More destinations are more services: `nas: { tcp: 445, forward: "nas.lan:445" }`, `db: { tcp: 5432, forward: "10.0.0.5:5432" }`. A UDP destination (DNS, a game server) is a service with `udp: <port>` in place of `tcp:` (`dns: { udp: 53, forward: "10.0.0.1:53" }`), reached with `nfltr forward --udp`. Leave it running (tmux, screen or a service manager).

## 3. Connect from the laptop

`nfltr forward` opens a local port whose every connection is one session to the service:

```bash {run bg="listening" env="NFLTR_SERVER=$NFLTR_RELAY_HTTP"}
$ nfltr forward home-server/web --listen 127.0.0.1:18080
connect forward: listening -> home-server/web on 127.0.0.1:18080
```

```bash {run expect="hello from the LAN"}
$ curl -s http://127.0.0.1:18080/
hello from the LAN
```

Browsers, `git`, `psql` or any TCP client use the local port the same way. For a single connection from a script or an ssh `ProxyCommand`, `nfltr pipe home-server/web` is the session on stdin and stdout. `nfltr up` on the laptop can hold such mappings too (its `connect:` section), so a set of LAN services is one local port each, started together.

Whole-subnet routing and a SOCKS5 proxy are not offered: each destination is named on the LAN machine. Machines enrolled in an [organisation](/docs/guides/organisations) can make these sessions end to end encrypted (`e2ee: true` on the service, and an access rule, `nfltr access allow`, for the client).

## 4. Clean up

Press Ctrl+C in the `nfltr forward` terminal, then in the `nfltr up` terminal on the LAN machine (and stop the demo web server).

```bash {run interrupt}
# Ctrl+C in the nfltr forward terminal
```

```bash {run interrupt}
# Ctrl+C in the nfltr up terminal
```

## If it goes wrong

<table>
  <tr><th>You see</th><th>Meaning and fix</th></tr>
  <tr><td><code>"event":"error","code":"not_found"</code> from <code>nfltr forward</code></td><td>No machine <code>home-server</code> with a service <code>web</code> is online in your account: <code>nfltr up</code> is not running on the LAN machine, the target names another machine, or the LAN machine is enrolled in another account (<code>nfltr status</code> there names it).</td></tr>
  <tr><td>curl gets <code>Empty reply from server</code>, and <code>nfltr up</code> logs that <code>web</code> is down</td><td>The LAN machine cannot connect to the <code>forward:</code> target: check the address and port from the LAN machine (<code>nc -vz 192.168.1.20 8080</code>).</td></tr>
  <tr><td><code>Error: … cannot reach the relay</code></td><td>The machine cannot reach the relay. Unset <code>NFLTR_SERVER</code> to use the hosted relay, or fix the address.</td></tr>
</table>

## Next

- [SSH to one machine behind NAT](/docs/guides/ssh-behind-nat)
- [TCP and SSH tunneling](/docs/features/tcp-ssh-tunneling)

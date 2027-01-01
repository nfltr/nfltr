---
title: Reach a Home Service from Your Laptop
head_title: Reach a Home Service from Your Laptop — NFLTR Tutorial
description: "Tutorial: reach a web app, a NAS page or a dashboard that runs on a machine at home from your laptop anywhere, with nfltr serve at home and nfltr forward on the laptop. No open port, no public link."
section: Tutorials
lead: "A service on a machine at home becomes a local port on your laptop, wherever the laptop is. The home machine opens no port and gets no public link: only machines of your account reach it."
---

***

## Goal

On the laptop, `curl http://127.0.0.1:18080/` reaches a web app on port 8080 of `home-server`, a machine at home.

## Prerequisites

- **The home machine** (here `home-server`) and **the laptop**, each with the `nfltr` CLI ([install](/docs/guides/00-getting-started)), both in your organisation. If they are not yet, one command on `home-server` installs nfltr, signs in and makes your organisation (with nfltr there already, `nfltr login`); then make a code for the laptop:

```bash {run skip="browser sign-in and a passphrase typed at the terminal" demo="home-service home-server"}
$ curl -fsSL https://nfltr.xyz/install.sh | sh -s -- login
$ nfltr machines add laptop
```

On the laptop, one command installs nfltr and asks for the code (with nfltr there already, `nfltr join`):

```bash {run skip="two machines; organisation-two-machines runs these steps" demo="home-service laptop"}
$ curl -fsSL https://nfltr.xyz/install.sh | sh -s -- join
```

A machine's name is the one `nfltr machines list` shows.

## 1. A service at home

On `home-server`, use your own service on any port. With none at hand, one page on port 8080 stands in for it:

```bash {run}
$ echo 'hello from home' > index.html
```

```bash {run bg="Serving HTTP"}
$ python3 -u -m http.server 8080 --bind 127.0.0.1
Serving HTTP on 127.0.0.1 port 8080 (http://127.0.0.1:8080/) ...
```

## 2. Serve it

On `home-server`, in a second terminal, serve port 8080 as the service `web`:

```bash {run bg="home-server/web" env="NFLTR_CONFIG=$NFLTR_CONFIG_3" demo="home-service home-server"}
$ nfltr serve web --forward localhost:8080
Connected — waiting for requests... (press Ctrl+C to stop)
SERVICE  TYPE  AGENT            ACCESS                                                               NOTE
web      tcp   home-server/web  nfltr forward home-server/web --listen 127.0.0.1:<local-port>  end to end: the relay can't read this

From another computer (on this machine's own network the target is reachable directly):
  web: nfltr forward home-server/web --listen 127.0.0.1:8080, then open http://127.0.0.1:8080/ in a browser
```

It runs until you stop it. It opens no port: it holds one connection out to the relay, and dials `localhost:8080` only for a session that comes from a machine of your account.

## 3. Connect from the laptop

On the laptop, `nfltr forward` turns the service into a local port. Another machine names it `<machine>/<service>`:

```bash {run bg="listening" env="NFLTR_SERVER=$NFLTR_RELAY_HTTP" demo="home-service laptop"}
$ nfltr forward home-server/web --listen 127.0.0.1:18080
connect forward: listening -> home-server/web on 127.0.0.1:18080
```

Your own client then uses the port as if the service were local:

```bash {run expect="hello from home"}
$ curl -s http://127.0.0.1:18080/
hello from home
```

A browser, `ssh`, `psql` or any TCP client uses the local port the same way. The port stays open while `home-server` is offline; a connection made then waits for it up to `--open-timeout` (10 seconds by default) and is closed if it is still offline, and the next one after it is back goes through.

The session is end to end encrypted between the two machines; the relay carries it and cannot read it. Your organisation's first rule lets each of its machines use every service of the others ([access rules](/docs/guides/organisation-two-machines)). Between two machines signed in to one account but in no organisation, the service is plain and the relay can read it; the table's note says which it is.

## 4. See who used it, and end it

On `home-server`, the machine that made the organisation, list the sessions. A machine sends its record at most every 30 seconds:

```bash {run skip="a passphrase typed at the terminal; two machines" demo="home-service home-server"}
$ nfltr access log
2026-12-26T18:15:24Z  home-server/web  owner@o-….internal (laptop) groups all  by rule group:all group:all *  open
```

Take away the first rule, which lets every machine use every service: answer `y`, then type the organisation's passphrase. The page no longer opens on the laptop, and nothing was changed there:

```bash {run skip="a passphrase typed at the terminal; two machines" demo="home-service home-server"}
$ nfltr access remove all 'all/*'
```

Give this one page back to this one laptop:

```bash {run skip="a passphrase typed at the terminal; two machines" demo="home-service home-server"}
$ nfltr access allow laptop home-server/web
```

`nfltr access allow all 'all/*'` puts the first rule back.

## 5. Clean up

Press Ctrl+C in the `nfltr forward` terminal on the laptop, then in the `nfltr serve` terminal on `home-server`, then stop the web server.

```bash {run interrupt}
# Ctrl+C in the nfltr forward terminal
```

```bash {run interrupt}
# Ctrl+C in the nfltr serve terminal
```

## Next

- [Give a friend an address](/docs/guides/address-for-a-friend): someone without an account reaches the same service.
- [An organisation with two machines](/docs/guides/organisation-two-machines): sessions end to end encrypted between your machines.
- [Reach a private LAN](/docs/guides/private-lan): other hosts on the home network, through one machine on it.

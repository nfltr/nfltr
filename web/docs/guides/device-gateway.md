---
title: Reach a Small Device Through a Gateway
head_title: Reach a Small Device Through a Gateway — NFLTR Tutorial
description: "Tutorial: reach an ESP32, a sensor or a PLC on a home or factory LAN from anywhere, with no code on the device. A gateway on the device's network (a Raspberry Pi, a router, any Linux box) runs nfltr up with one forward: service per device port; clients reach it by name or over an nf1 address, end to end encrypted to the gateway."
section: Tutorials
lead: "Reach a microcontroller's web page, a sensor's TCP socket or a PLC's UDP port from anywhere, with nothing installed on the device. A small Linux machine on the same network runs `nfltr up` and publishes each device port you name; clients reach it by name or over a capability address, end to end encrypted to that machine."
---

***

## Goal

From a laptop anywhere, read the web page of a device at `192.168.1.50` on a home or factory LAN, talk to its raw TCP socket, and send it UDP datagrams, without changing the device's firmware and without opening a port on the router.

## Why the device does not run nfltr

An ESP32 has about 520 KB of RAM and a few MB of flash; many sensors and PLCs have less, or run firmware you cannot change. `nfltr` needs a full operating system: it speaks TLS 1.3 to the relay, holds a machine certificate it renews every day, and keeps the relay's session protocol with its flow control and reconnects. So the device stays as it is, and a machine next to it does that work:

- **The gateway** is any Linux machine on the device's network: a Raspberry Pi, a router that runs Linux (OpenWrt), a NAS, an industrial PC. It dials out to the relay and opens a connection to the device only when a client opens a session.
- **The device** keeps speaking its own protocol (HTTP, MQTT, Modbus TCP, CoAP, a raw socket) on the LAN. Nothing on it changes.

End-to-end encryption ends at the gateway. Between the gateway and the device the traffic is whatever the device speaks, on your LAN, as it is today.

## Prerequisites

- **A gateway** on the device's LAN with the `nfltr` CLI, enrolled in your account with `nfltr login`.
- **Your laptop** with the `nfltr` CLI, enrolled the same way.
- For services by name with end-to-end encryption: both machines in an [organisation](/docs/guides/organisations) (`nfltr machines add <name>` on the organisation's machine, then `nfltr join` on the new one), the gateway in a group such as `devices` and the laptop in a group such as `ops`. For the capability address (step 4) no organisation is needed.

## 1. Check the gateway can reach the device

On the gateway, check each port you want to publish:

```bash
$ nc -vz 192.168.1.50 80
Connection to 192.168.1.50 80 port [tcp/http] succeeded!
```

Give the device a fixed address (a DHCP reservation on the router), so the gateway's config keeps pointing at it after a reboot.

## 2. Publish the device's ports on the gateway

`gateway.yaml` on the gateway, one service per device port. `agent:` is the gateway's machine name (`gw` here); `forward:` is the device's LAN address and port; the gateway dials only the targets in this file:

```yaml
agent: gw
services:
  ui:      { tcp: 80,   forward: "192.168.1.50:80",   e2ee: true }
  sensor:  { tcp: 7,    forward: "192.168.1.50:7",    e2ee: true }
  coap:    { udp: 5683, forward: "192.168.1.50:5683", e2ee: true }
  ui-link: { tcp: 80,   forward: "192.168.1.50:80",   address: true }
```

- `ui` is the device's web page or REST API, `sensor` a raw TCP socket (MQTT on 1883 and Modbus TCP on 502 are the same shape), `coap` a UDP port.
- `e2ee: true` makes each session end to end encrypted between the client and the gateway, admitted only for the machines your organisation's access rules let use the service: here group `ops`, by one rule on the root's machine, `nfltr access allow ops 'gw/*'`. The relay carries the bytes and cannot read them.
- `ui-link` is the same web page under a capability address (step 4).

Start it, and keep it running with a service manager (a systemd unit, or the router's init system):

```bash
$ nfltr up -c gateway.yaml
```

Clients name these services `gw/ui`, `gw/sensor` and `gw/coap`: the gateway's machine name and the service.

## 3. Connect from the laptop

A single session on stdin and stdout, for a script or a quick check:

```bash
$ printf 'GET / HTTP/1.0\r\n\r\n' | nfltr pipe gw/ui
HTTP/1.0 200 OK
Content-Type: application/json
...
{"device":"esp32-demo","temp_c":21.5}
```

A local port whose every connection is one session, for a browser or any TCP client:

```bash
$ nfltr forward gw/ui --listen 127.0.0.1:8080
```

Then open `http://127.0.0.1:8080/`. The raw socket is the same with its own local port (`nfltr forward gw/sensor --listen 127.0.0.1:7000`). A UDP port takes `--udp` and a datagram listener:

```bash
$ nfltr forward --udp gw/coap --listen udp:127.0.0.1:5683
```

To start a set of these together, put them in the `connect:` section of an `nfltr up` config on the laptop:

```yaml
connect:
  ui:     { target: gw/ui,     listen: "127.0.0.1:8080" }
  sensor: { target: gw/sensor, listen: "127.0.0.1:7000" }
  coap:   { target: gw/coap,   listen: "udp:127.0.0.1:5683" }
```

## 4. Without an organisation: a capability address

`address: true` serves `ui-link` under an `nf1…` address: whoever holds the address opens the service, end to end encrypted, with no account on the client. `nfltr up` prints the address once, when it is made, and keeps it in an owner-only file beside the gateway's config of nfltr, so restarts keep it. Copy it to the laptop over a channel you trust, into a file only you can read (`chmod 600 ui.addr`), then:

```bash
$ nfltr forward --address-file ui.addr --listen 127.0.0.1:8080
```

The address is a password for that one service: anyone who has it reaches the device's web page. Use it for a single person or tool. To replace it, run `nfltr serve ui-link --agent gw --show-address --new-address` on the gateway, then restart `nfltr up`; holders of the old address are refused from then on.

## Who can reach the device

- **Only the ports you declare.** A port of the device that is not a service in `gateway.yaml` is not reachable through the gateway: `nfltr pipe` to an unpublished service exits 3. There is no subnet routing and no proxy; each target is named on the gateway.
- **Only the clients a rule names.** The organisation's access rules (`nfltr access allow`, signed by the root) admit machines by group, machine or person. A machine no rule admits is refused (exit 10), a machine with no certificate too (exit 2). Revoking a machine in the organisation reaches every gateway; see [organisations](/docs/guides/organisations).
- **Only the holders of an address.** An `nf1…` address is a capability: give one per person or tool, and replace it when it leaks.
- **The device's own LAN exposure.** The gateway does not protect the device from other machines on the same LAN. Where the device or the switch can filter, allow only the gateway's address to the device's ports, and put the device and its gateway on their own VLAN in a factory network. Many small devices have no authentication of their own: everything that reaches the gateway's services reaches them.

## Reboots, reconnects, power and latency

- **The device reboots.** The gateway opens a new connection to the device for each session, so nothing has to be restarted: while the device is down, a session opens and then closes at once (or `nfltr up` reports the service down), and the next session after it is back works.
- **The gateway reboots or loses its uplink.** `nfltr up` reconnects to the relay by itself; the services' names and the capability address stay the same. Run it under a service manager so it starts at boot. Clients' `nfltr forward` ports stay open meanwhile and serve again when the gateway is back.
- **Power.** The device stays as it is, so its power budget does not change; the gateway holds one connection to the relay, idle between sessions. A Raspberry Pi or a router that is on anyway is enough.
- **Latency.** A session adds the path to the relay and back to the round trip of each request. That suits web pages, REST, MQTT and polling (Modbus reads every second or slower). It is not for hard real-time control loops: keep those on the LAN.

## If it goes wrong

<table>
  <tr><th>You see</th><th>Meaning and fix</th></tr>
  <tr><td>A session opens and closes at once, and <code>nfltr up</code> on the gateway logs that the service is down</td><td>The gateway cannot connect to the device. From the gateway, <code>nc -vz 192.168.1.50 80</code>; check the device is on and its address did not change.</td></tr>
  <tr><td><code>nfltr pipe</code> exits 3</td><td>The gateway publishes no such service: check the service name, and that <code>nfltr up</code> runs on the gateway with this config.</td></tr>
  <tr><td><code>nfltr pipe</code> exits 10</td><td>No access rule lets your machine use the service (<code>nfltr access list</code>).</td></tr>
  <tr><td><code>nfltr pipe</code> exits 2</td><td>Your machine has no certificate for the relay: enrol it with <code>nfltr login</code>.</td></tr>
</table>

## Next

- [Reach hosts on a private LAN](/docs/guides/private-lan)
- [Organisations](/docs/guides/organisations)
- [Send files and messages](/docs/guides/send-files-and-messages)

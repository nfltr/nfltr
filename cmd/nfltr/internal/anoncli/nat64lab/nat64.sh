#!/bin/sh
# The NAT64 lab's router (compose.yaml nat64): TAYGA translates
# 2001:db8:64::/96 (a network-specific prefix, RFC 6052 2.2: TAYGA 0.9
# refuses private IPv4 behind the well-known 64:ff9b::/96) to its IPv4
# pool, iptables masquerades the pool out to the IPv4 network; unbound
# answers DNS64 on fd64:64::2 (AAAA synthesized from relay.nat64.test's A
# record, which a second unbound serves).
set -eu
mkdir -p /var/lib/tayga
cat >/etc/tayga.conf <<'C'
tun-device nat64
ipv4-addr 192.168.255.1
prefix 2001:db8:64::/96
dynamic-pool 192.168.255.0/24
data-dir /var/lib/tayga
C
tayga --mktun
ip link set nat64 up
ip route add 192.168.255.0/24 dev nat64
ip route add 2001:db8:64::/96 dev nat64
iptables -t nat -A POSTROUTING -s 192.168.255.0/24 -j MASQUERADE
cat >/etc/unbound/auth.conf <<'C'
server:
  interface: 127.0.0.1
  port: 5353
  use-syslog: no
  verbosity: 1
  do-daemonize: no
  username: ""
  chroot: ""
  access-control: 127.0.0.0/8 allow
  local-zone: "nat64.test." static
  local-data: "relay.nat64.test. 60 IN A 10.164.4.10"
C
cat >/etc/unbound/dns64.conf <<'C'
server:
  interface: ::0
  use-syslog: no
  verbosity: 2
  log-queries: yes
  log-replies: yes
  log-servfail: yes
  do-daemonize: no
  username: ""
  chroot: ""
  access-control: ::/0 allow
  do-not-query-localhost: no
  module-config: "dns64 iterator"
  dns64-prefix: 2001:db8:64::/96
  domain-insecure: "nat64.test."
  local-zone: "test." nodefault # RFC 6761's test. is a local NXDOMAIN zone by default
stub-zone:
  name: "nat64.test."
  stub-addr: 127.0.0.1@5353
C
unbound -c /etc/unbound/auth.conf &
unbound -c /etc/unbound/dns64.conf &
exec tayga -d

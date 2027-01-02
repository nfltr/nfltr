#!/bin/sh
# The NAT64 lab's client (compose.yaml client; lab_test.go runs it): no
# IPv4 at all, DNS64 its only resolver; nfltr send and nfltr receive
# share 16 MiB through the relay named by its hostname only; the bytes
# must arrive whole (sha256).
set -eux
ip -6 addr show dev eth0
ip -4 addr flush dev eth0
ip -4 route flush table main 2>/dev/null || true # 2: nothing left to flush
[ -z "$(ip -4 route show table main)" ] || { echo "nat64: the client still has an IPv4 route" >&2; exit 1; }
ip -6 route add 2001:db8:64::/96 via fd64:64::2
echo "nameserver fd64:64::2" >/etc/resolv.conf
if ip -4 addr show scope global | grep -q inet; then echo "nat64: the client still has IPv4" >&2; exit 1; fi
i=0
until [ -s /shared/pin ]; do i=$((i + 1)); [ $i -lt 60 ] || { echo "nat64: the relay never wrote its pin" >&2; exit 1; }; sleep 1; done
i=0
until addr=$(getent ahosts relay.nat64.test | awk '$1 ~ /^2001:db8:64:/ {print $1; exit}') && [ -n "$addr" ]; do
	i=$((i + 1)); [ $i -lt 20 ] || { getent ahosts relay.nat64.test >&2; echo "nat64: no DNS64 answer (2001:db8:64::/96) for relay.nat64.test" >&2; exit 1; }; sleep 1
done
echo "nat64: relay.nat64.test is $addr (DNS64)"
export NFLTR_RELAY_CERT_SHA256="$(cat /shared/pin)" NFLTR_TEST_FAKE_ENCLAVE=1
w=$(mktemp -d)
export HOME="$w/home" NFLTR_CONFIG="$w/home/config"
mkdir -p "$HOME" "$w/src" "$w/to"
head -c 16777216 /dev/urandom >"$w/src/big.bin"
/opt/nat64/nfltr send --relay relay.nat64.test:8443 --relay-only "$w/src/big.bin" >"$w/send.out" 2>&1 &
spid=$!
i=0
until code=$(sed -n 's/^Code: //p' "$w/send.out") && [ -n "$code" ]; do
	i=$((i + 1)); [ $i -lt 60 ] || { cat "$w/send.out" >&2; echo "nat64: no code from nfltr send" >&2; exit 1; }; sleep 1
done
echo "nat64: code $code"
/opt/nat64/nfltr receive --relay relay.nat64.test:8443 --relay-only --yes --to "$w/to" "$code"
wait $spid
want=$(sha256sum <"$w/src/big.bin")
got=$(sha256sum <"$w/to/big.bin")
[ "$want" = "$got" ] || { echo "nat64: sha256 differs: sent $want, received $got" >&2; exit 1; }
echo "nat64: 16 MiB over IPv6-only through NAT64/DNS64, sha256 ok"
touch /shared/done

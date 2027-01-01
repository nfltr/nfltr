# The NAT64 lab's image (lab_test.go, make test-nat64): the NAT64 router
# (TAYGA, RFC 7915 translation behind a network-specific prefix; iptables
# NAT44 behind it: stateful NAT64 as RFC 6146 describes) with a DNS64
# resolver (unbound's dns64 module, RFC 6147), the IPv4-only relay and the
# IPv6-only client. nfltr and the lab's test binary are host builds,
# mounted. Debian trixie's packages, not pinned by version (.hadolint.yaml
# DL3008).
FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates iproute2 iptables tayga unbound procps \
    && rm -rf /var/lib/apt/lists/*

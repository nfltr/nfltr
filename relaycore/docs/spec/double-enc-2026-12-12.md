# One end-to-end layer per leg (2026-12-12)

Status: option L is CODE since wire version 3 (2026-12-14; old x new
interop dropped by the owner, so no cap bits: one stripe record form, a
version 2 peer refused at the PAKE). Option C (ChaCha20-Poly1305) is not
built: the browser already opens session records with WebCrypto AES-GCM
(`gcm_js.go`), measured below. ProVerif model `spec/proverif/anon_lean.pv`
(checked, mutants caught); measurement tests
`core/anonshare/layercpu_test.go`.

## Problem

Every share byte today is sealed **twice end to end** (stripe AEAD, then
the session record AEAD or the direct QUIC keys, both rooted in the CPace
ISK), plus the hop TLS on relay legs. Only one end-to-end layer is needed
per leg. The goal is to drop the redundant one without weakening the
owner's rules: E2EE always, the relay can neither read nor tamper, it
learns no more than it does now, and users stay in control.

## 1. Inventory (relay-core main 7a51bfe, nfltr main)

| path | layers a data byte passes, outermost last | keys, holders |
|---|---|---|
| relay, TCP/TLS (HTTP/1.1 Upgrade `nfltr-share/1`) | (a) stripe AEAD: AES-256-GCM, nonce `0^4‖pn`, ad `sid‖j‖mh` (`core/anonshare/stripe.go:23-26,95-104,273,368`); (b) session record AEAD: AES-256-GCM, ad `sid` (`conn.go:19-22,199-203,433,588`), stripe records ride it as `RecStripe` (`relayed.go:12-21`); (c) TLS 1.3 to the relay (Go picks TLS_AES_128_GCM_SHA256 on this Mac) | (a),(b) HKDF of ISK (`session.go:235-250`, `stripe.go:95`), the two phones only; (c) each phone and the relay, per hop |
| relay chaining relay↔relay (`spec/AnonChain/README.md`) | (a), (b) as above, then QUIC (TLS 1.3) on the relay pool connection, relay-authenticated | (c') the two relays |
| direct QUIC peer-to-peer (`nfltr internal/paths/direct.go:35-49`) | (a) stripe AEAD; (d) QUIC/TLS 1.3 with throwaway self-signed certs, pinned via PATH-OFFER, bound to the session by PATH-CONFIRM over the TLS exporter (`conn.go:284-322`) | (a) the phones; (d) the phones only, once PATH-CONFIRM verified (anon_direct.pv Q3-Q5) |
| relay over QUIC | proposed: (a), (b), QUIC to the relay | as relay TLS |
| browser WebSocket | not on main (Go receiver compiled to WASM): (a), (b) in WASM, WSS (browser-native TLS) | as relay TLS |
| browser WebRTC data channel | not on main: the E2EE session unchanged inside DTLS/SCTP | DTLS keys: the two ends, bound by fingerprints in SDP sealed under the share key |

### Measured CPU (Apple M5, 10 cores, Go 1.27.5; CPU-s per GB, seal + open, both ends)

`ANON_LAYER_CPU_MB=1024 go test ./core/anonshare -run TestLayer -v`
(`-tags purego`: Go's portable code, as on a CPU without AES/PMULL
instructions); full stack `ANON_TLS_CPU_MB=512 ... -run TestCarrierTLSCPU`.
Run under the ci-mac lock, `taskpolicy -b`. WASM: the same seal+open loop
(64 MiB, 64 KiB records) built with `GOOS=js GOARCH=wasm` and run by
`node $(go env GOROOT)/lib/wasm/wasm_exec_node.js`.

| layer | 64 KiB records | 1350 B |
|---|---|---|
| AES-256-GCM (today's (a) and (b)) | **1.08** | 1.54 |
| AES-128-GCM | 0.75 | 1.22 |
| ChaCha20-Poly1305 (x/crypto) | 6.76 | 7.88 |
| AES-GCM, no AES hardware (purego) | **78.6** (256) / 73.0 (128) | 78.9 / 75.1 |
| ChaCha20-Poly1305, no AES hardware (purego) | **11.2** | 13.6 |
| GMAC only (authenticate, no encrypt) | 0.60 | 0.92 |
| WASM (Go in node 20, one thread, wall-clock under background QoS: an upper bound) | AES-256-GCM **267**, ChaCha20-Poly1305 **84** | |

| transport, loopback, one process both ends | CPU-s/GB |
|---|---|
| TCP | 0.73-0.77 |
| TLS 1.3 (TLS_AES_128_GCM_SHA256) | 2.88-2.97 (≈2.2 over TCP) |
| QUIC, one stream (quic-go) | 38-41 (packet handling; its AEAD at 1350 B is ≈1.2) |
| full relay stack: client → in-process relay → reader, 2 TLS hops, no E2E AEAD | 5.3-8.3 |

Reading: on hardware-AES devices each E2E layer costs ≈1.1 CPU-s/GB
(≈12-20% of a relay share's endpoint+relay CPU; ≈3% of a direct share's,
which QUIC dominates). Without AES hardware (WASM in browsers, 32-bit ARM
Android builds, arm64 SoCs without the crypto extension) each AES-GCM layer
costs ≈78 CPU-s/GB natively (≈267 s/GB measured as WASM): two layers cap a
single core near 6-7 MB/s natively, ≈2 MB/s in a browser. The relay
itself never touches the E2E layers; dropping one saves relay CPU nothing.

## 2. Options per path

| path | option | saves (measured) | risk | verdict |
|---|---|---|---|---|
| all | **L: drop the stripe AEAD**; a stripe record is `j‖pn‖type‖body`, protected by its leg's one E2E layer | 1.08 CPU-s/GB (hw AES), ≈78 (no hw); stripe overhead 33 → 17 B (as built, with the epoch) | the direct leg's secrecy rests on PATH-CONFIRM being checked before the first record (already required); see ProVerif | **recommended** |
| relay (TLS, QUIC, WS, chained) | drop the session AEAD for `RecStripe`, keep the stripe AEAD | 1.08 | the relay sees ack/dseq/epoch/type and j in clear and can rewrite the reliability fields: it learns more | rejected |
| relay | drop the hop TLS | ≈2.2 per hop (the relay's own main cost) | exposes the carrier bearer, the claim and the code's channel to the network (claim race, hijack), loses relay authentication | rejected |
| relay | session AEAD → GMAC over a sealed stripe | 0.48 | still two layers' bookkeeping | rejected (L saves more) |
| all | AES-128-GCM instead of AES-256 | 0.33 | none known; policy change | not proposed (owner's call) |
| no-AES devices, WASM | **C: ChaCha20-Poly1305 for the session records** when both sides can and either lacks AES hardware | 78.6 → 11.2 per layer (7×) | none (both are standard AEADs); choice bound in the transcript | **recommended** |
| direct QUIC | drop QUIC encryption | — | not possible (RFC 9001 has no null cipher); QUIC is the E2E layer under L | n/a |
| WebRTC | drop the session AEAD inside DTLS | ≈1.1 (more in WASM) | the browser cannot read the DTLS exporter, so no PATH-CONFIRM; rests on sealed SDP fingerprints alone | not now: keep the session inside the data channel (finding F3) |

With L and C a relay share pays one E2E AEAD plus the hop TLS; a direct
share pays QUIC alone; a browser receiver pays one ChaCha20 layer (WASM 534 → 84 s/GB).

## 3. ProVerif (`spec/proverif/anon_lean.pv`, `make spec-proverif`)

The model takes ISK as secret (anon_share.pv Q1) and lets the relay pick
every record's leg, answer either punch, and replay records of other
shares of the same file. Results (expect.txt; T holds, F attack):

| run | Q1-3 secrecy | Q4 integrity/order/no cross-share | Q5 direct | W1, W2 reachable |
|---|---|---|---|---|
| design | TTT | T | T | FF (reachable) |
| relay-bare (inner MAC dropped on the relay path) | FFF | F | T | FF |
| send-unconfirmed (write before the peer's PATH-CONFIRM) | FFF | T | T | FF |
| recv-unconfirmed | TTT | F | F | FF |
| no-exporter | FFF | F | F | FF |
| mode-from-frame (downgrade: frame picks the bare form) | TTT | F | T | FF |
| key-not-session (replay across shares) | TTT | F | T | FF |
| no-pn (reorder) | TTT | F | F | FF |

Downgrade: the mode bits (below) are in the CPace transcript (`helloAD`,
`session.go:185-197`: a changed byte fails confirmation), and in either mode
every leg keeps exactly one E2E layer, so no relay choice can put a record
on a leg without one; the only unsafe cheaper mode is a receiver taking the
bare form from the wire (`mode-from-frame`), which the code must not have.

## 4. TLA+ note

Record ordering and resume do not change: stripe pn (per stripe and
direction, never reset), ACK, keep-and-resend on a move and the typed acked
END stay as in send `spec/XferAnon.tla` and `spec/AnonAck.tla`. What
changes is why: a resend after a move is the plaintext record re-protected
by the new leg (session records reseal under a new session pn; QUIC under
its own packet numbers), so "same bytes, same nonce" is no longer a nonce
rule. XferAnon's `switch-resets-pn` and `reuse-index` mutants keep guarding
dedupe and order. No spec change is needed; the finding "reusing a
stripe index reuses a nonce" (medium) loses its confidentiality impact.

## 5. Wire changes (must land before the wire freeze) and compat

As built (wire version 3): none of the cap bits below. Old x new interop
was dropped, so there is one stripe record form,
`j (4) | pn (8) | type (1) | epoch (4) | body`, epoch 0's OPEN body the
manifest SHA-256 (the stripe key's mh binding, now checked by value);
`Leg` is sealed to the session's relayed legs; the version byte and
label go to 3, so a version 2 peer fails closed at the PAKE. The
paragraphs below were the compatible plan.

1. Caps bits in the PAKE AD (transcript-bound, still 7 bytes, within 8):
   `CapLean = 4` (lean stripes) and `CapChaCha = 8` (can) plus `CapNoAES = 16`
   (prefers ChaCha: GOARCH wasm, or x/sys/cpu reports no AES+PMULL/PCLMUL).
   Lean iff both offer CapLean (the existing intersection `sd.caps&capsOf`).
   ChaCha iff both offer CapChaCha and either offers CapNoAES (read from the raw
   AD, not the intersection); its keys under labels with " chacha" so no key
   serves two algorithms.
2. Lean stripe record: `j (4) | pn (8) | type (1) | body`; on the relay leg it
   is a `RecStripe` session record's body, on a direct stream it follows the
   stream header (j, PATH-CONFIRM) and its j must equal the header's.
   Sealed (today's) form unchanged for a peer without CapLean.
3. Nothing changes for relays: frames stay opaque REC frames (16 B smaller).
   `RecordVersion` stays 1; no relay deploy.

Released clients (nfltr v2.1.119, the Android app, the current web
page) send no new bits, so every session with them stays on today's sealed
stripes and AES-256-GCM: compatible, no gain. The sealed path is deleted
once those versions are retired; until then the added surface is two
code paths behind three cap bits. Deleted by the design: the stripe AEAD
and its key derivation (`stripe.go` gcm/key), the nonce-reuse hazard on
stripe-index reuse.

## Findings

- F1 (medium, open): a browser receiver in WASM pays ≈267 s/GB per
  AES-GCM layer measured in node (two layers today: ≈2 MB/s on one core);
  L plus C brings it to one ChaCha20 layer, ≈84 s/GB (≈6×).
- F2 (low, open): released clients get no benefit until retired.
- F3 (low, open): the browser cannot bind the DTLS exporter; keep
  the session AEAD inside WebRTC until a binding exists.

## Prior art

TLS 1.3 / QUIC record protection (RFC 8446, 9001); one AEAD per hop with
E2E channel binding via exporters (RFC 5705, 9266); ChaCha20-Poly1305 for
CPUs without AES (RFC 8439; TLS 1.3's suite preference in Go's crypto/tls);
WireGuard/Noise one-layer transport. Nothing new is invented.

## Dogfood

First internal user: our own transfers of test evidence between two of our
machines with `nfltr share` (relay and direct legs), then the web receiver page.

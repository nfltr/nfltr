# xfer over an injected session (2026-12-10)

**Question.** Ferryit runs send's xfer (manifest, BLAKE3/Bao per chunk,
striping with slow-session drop and refetch, resume, durable commit) inside
its CPace session (relay-core `core/anonshare`), not over nfltr-send's TLS.
What must that session give xfer?

**Finding: the cut already exists.** `xfer` imports no transport (only
`nfltr/blake3`, `x/sys`). nfltr-send's nfnet dialing (`cmd/nfltr-send`:
`receiveOnce`'s `open`, `session`, `serve`) is already one implementation of
the interface below. This change adds no transport code. It adds the second
implementation, `xfer/xfertest` (in memory), and parity tests. No behaviour
change: nothing under `xfer/` or `cmd/` outside tests changed.

**The interface (exists).**
- Receiver: `xfer.ReceiveFrom(ctx, first, xfer.Receiving{Dir, K, Open, End, ...})`.
  `first` and each `Open(ctx)` result are an `xfer.Session`: an
  `io.ReadWriter` plus `Close` (clean end) and `Reset` (cut).
  `End` waits for the peer's clean end after an OK answer (cmd's `senderEnd`).
- Sender: `(*xfer.Source).ServeWith(rw, xfer.Serving{})` once per accepted
  session, then a clean close.

**What TLS 1.3 + the pinned key give today, and the session must give instead.**
Today each of the K sessions is its own TLS 1.3 handshake. The receiver
pins the sender's key from the address, and the sender refuses a receiver
that cannot prove the address's secret (exit 10).

| Invariant | Session must provide | Test that fails if it breaks |
|---|---|---|
| I1 peer: every session is with the one authenticated peer | mutual authentication (PAKE key confirmed) **before** xfer reads a byte; each stripe bound to the first session's key, not a new PAKE run per stripe (prior art: TLS 1.3 resumption PSK, RFC 8446 §2.2; HKDF-Expand per stripe, RFC 5869) | transport's own; xfer's backstop below |
| I1' one offer: a stripe of another offer puts no byte in place | (xfer) each session's manifest SHA-256 must equal the first's; every chunk is checked against the first manifest's roots | `xfertest.TestStripeOfAnotherOfferIsRefused` (fails with the recheck removed) |
| I2 confidentiality and integrity of frames | AEAD on every record; manifest names and sizes are plaintext to xfer | transport's own. File bytes are also covered by I4 |
| I3 ordered, reliable, framed-by-xfer stream | a byte stream; gaps, reordering or duplication never reach xfer unflagged | `FuzzReceive`, `TestUnverifiedChunkIsRefused` (a corrupt stream never commits) |
| I4 the offer is bound to the session key | the manifest (with each file's BLAKE3 root) arrives only inside the I1 session; xfer adds no MAC of its own: roots are trusted because the peer is | `TestWrongRootCommitsNothing`, spec `mutant-root-unbound` |
| I5 a cut is not an end | `Close` reaches the peer as io.EOF only after an **authenticated close** (TLS close_notify's analogue); a cut or reset is an error | `xfertest.TestResetAfterTheAnswerIsUnconfirmed`; spec End `mutant close-confirms` |
| I6 resume is the offer's, not the session's | nothing: the stage is named by the manifest's SHA-256 (`StagePrefix`+16 hex), never by an address secret or session key, and a resumed chunk is used only if it verifies against the root | `xfertest.TestCutTransferResumesOverNewSessions`, `TestCutTransferResumes`, spec `Stripe-mutant-trust-resumed` |
| I8 both directions at once | a session's Read and Write run at the same time, one of each at each end, neither waiting for the other (a net.Conn's contract): the receiver echoes what it holds while it reads, and the sender reads that while it writes (spec `Delivered.tla`) | `TestAnEchoNobodyReadsDoesNotHoldTheReceive`, `TestDeliveredIsWhatTheReceiverWrote`; under `-race` a wrapper whose Read and Write share state unguarded fails `xfertest` |
| I7 one core per stripe | each `Open` its own connection (relay chaining: each stripe its own) | `TestStripedReceiveSendsEachChunkOnce` (throughput only, not safety) |

**Parity (nfnet vs xfertest).** `cmd/nfltr-send/parity_test.go`:
`TestParityStriped` gives the same bytes and commit with 4 sessions over the
direct path and in memory. `TestParityResume` cuts at the same stream byte;
the next session's want then holds the same verified bytes, and the trees
land identical.

**Module.** `xfer/` is its own module, `github.com/nfltr/nfltr/send/xfer` (deps:
blake3, x/sys), so an importer of xfer inherits no relay pins and
relay-core can import it without a cycle. `xfer.TestNoRelayImport` fails
when xfer, `xfertest` or `verified` (tests included, for linux, darwin,
windows and freebsd) imports a `github.com/nfltr/nfltr/relay*` or `link` module,
or when its go.mod requires one. The send module requires xfer by version,
with no replace (a replace would break `go install ...@latest`): an xfer
change reaches nfltr-send by a tag `xfer/vX.Y.Z` and a go.mod bump. make
check, check-gosec, spec-traces and the Windows job run in both modules.

**Dogfood.** First user: Ferryit builds on `xfertest` for its
in-process tests. This change ships no binary.

**Surface.** Adds `xfer/xfertest` (test support, no flags or config).
Deletes nothing: xfer's internal tests keep their own `striped` helper,
because package xfer cannot import xfertest (import cycle).

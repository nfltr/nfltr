# Symbolic model of the E2EE share gate

ProVerif 2.05 (Dolev-Yao). `make spec-proverif` (in `make ci`, seconds):
`spec/proverif/run.sh` runs each line of `expect.txt`, "<model> <flags>
<results>": the model with the lines its flags select (`(* ONLY:f *)`,
`(* NOT:f *)`), its results in query order (T holds, F attack, ? not
proved). A flag is a planted mutant; its target query reads F.
ProVerif comes from `scripts/fetch-proverif.sh` (pinned source,
built once into `~/.cache/relay-proverif`, offline after). The same two
scripts are in github.com/nfltr/nfltr/relay, the relay server and nfltr, which model
the other E2EE paths (nfltr's `docs/e2ee.md` "Formal proofs").

## e2ee_share.pv

Part 1, the gate (the relay honest; the attacker is every visitor and the
network). A share whose policy carries a credential reaches only an agent
stream that names it in `x-nfltr-share-policy`, checked on the replica that
holds the stream, also for a visitor who came in on another replica: the
replica link carries the share and is mutually authenticated (private in
the model). The agent checks the credential on every E2EE session. A
passthrough or older agent stream (names nothing, checks nothing) never
gets such a connection.

Part 2, the relay hostile: it owns the share domain, its DNS and the route
of every ACME challenge, so a WebPKI certificate (ACME at the agent) does
not keep it out; it also returned the policy, so it knows the credential.
Only the agent's own fingerprint, checked by the visitor, does (relay's
`spec/proverif/e2ee_tcp.pv`).

| # | query | result |
|---|---|---|
| 1 | the backend behind a credentialed share, against visitors without the credential, on either replica | holds |
| 2 | a browser on the share's ACME certificate, against the relay | attack (documented: the relay can be issued a certificate for its own domain) |

Mutants: the gate skipped on the local path, the gate skipped on a session
the link brought, the share not carried on the link, the agent skipping the
credential.

Two relays: Part 1 is about an honest relay, so it models two replicas
(visitor on X, agent on Y) and the link; against hostile relays the gate
is no defence at all (Part 2).

## Bindings

The model lists, as `BIND:<id>` lines in a comment, where query 1 relies on
a check that a visitor's connection could slip past, and a Go test has one
row per id that sends a protected share's connection there through the real
code and requires a refusal; the test fails when the model's ids and its
rows differ, so a binding added to the model needs its row (`make
spec-bindings`, in `make ci`.

| id | row | where |
|---|---|---|
| `gate.here` | a share to an agent whose primary names no share, on its gRPC and data-connection streams, and handed on after attach (`TestProtectedShareOnAuxStreams`, `TestShareHandedOnToUnenforcingStreamRefused`) | `core/session/e2ee_share_bindings_test.go` `TestE2EEShareModelBindings` |
| `gate.link` | a share the replica link brought, to a passthrough stream, on the frame streams and on an agent that uses the agent link: refused `SHARE_POLICY_UNENFORCED` before the agent is asked anything | same |
| `relayserver.link.share` | the open on the replica link carries the share, and a cross-replica share to an agent that does not enforce it is refused | The relay server's `core/replicas/e2ee_share_bindings_test.go` |
| `relay.agent.cred` | the agent's Basic, Bearer and header checks | github.com/nfltr/nfltr/relay `client/agent/e2ee_share_bindings_test.go` |

The relay-core test lists the other repositories' ids
(`shareForeignRows`). Planted Go mutants caught: every
local gate skipped, an auxiliary stream trusted for its own metadata, the
gate skipped on the link (`peer_link_tcp.go`), the share left out of the
link's open (the relay server), the agent skipping the credential (relay).
Query 2 is an attack by design and has no row.

## anon_share.pv

Anonymous phone-to-phone share (design
`spec/README.md`; .md`; the relay's claim, burn and
expiry are `spec/AnonShare.tla`'s). No account on either phone: the sender
shows one code (an optional relay number, a channel number and three
words), typed, or as a link or QR that carries the same code in an https
URI's fragment (one session, one password, whichever way it
travels); both phones run one CPace (draft-irtf-cfrg-cpace) with the
code's words as the password, then
explicit key confirmation, the receiver's first, so the sender sees a wrong
guess before it offers anything. At wire v4 the confirmation is
draft-21 10.4's tags under `mac_key = H(ISK)` (the initiator refuses its
own share reflected back), the keyed session id is `sid_output` (never
the relay's id, which only keys the password binding through CI), and HKDF
of the ISK gives one transfer key per direction; the offer (name,
size), the Accept and the data are typed AEAD records under them.

The attacker is the relay and the network: it names the session, sees
every message and may play either phone, so it may make an online guess
of a code with each phone: one by playing the receiver to the sender, one
by playing the sender to the receiver. Counting guesses is
not ProVerif's: the sender runs its PAKE once and the receiver never
retries a code (`AnonShare.tla` `OneGuessPerParty`), so a code gets one
guess per party, each one in about 8.6 billion (2^33, three words of 2048),
then the code is dead. ProVerif shows what those guesses and every
eavesdropped run leave: nothing to test the code against offline (query 7).

CPace's password binding is abstracted as in EKE (Bellovin-Merritt 1992;
the ProVerif manual's weak-secret example): each DH share travels under a
password- and session-keyed permutation whose inverse succeeds on any
value, as a share made from a wrong password's generator is a uniform
point in CPace. ProVerif 2.05 does not terminate on the DH equation over a
password-derived generator (CPace's own form).

Variants: `-` any number of sessions, each with its own password; `code`
one code, one sender run and one receiver run (it is burned after).

The end: the sender's records are numbered inside the AEAD (the
code's counter nonce), two DATA then an END naming the count; the receiver
completes only on an END whose count matches what it opened, and answers
an ACK under its own direction's key; the sender succeeds only on that
ACK. A CLOSE frame is plaintext the relay can write, so a CLOSE of any
reason before END (receiver) or before ACK (sender) reads "incomplete".

| # | query | result |
|---|---|---|
| 1 | the transfer key is secret from the relay | holds |
| 2 | the data is secret from the relay | holds |
| 3 | a sender that confirmed ran with exactly one receiver that knew the password (injective) | holds |
| 4 | a receiver that confirmed ran with exactly one sender that knew the password (injective) | holds |
| 5 | the name and size the receiver accepts are the sender's | holds |
| 6 | the data the receiver gets is the sender's | holds |
| 7 | a receiver that completes got every record the sender ended with (no truncation) | holds |
| 8 | a sender that reports success was acknowledged by that receiver, for those records | holds |
| 9 | the nf1 address secret the sender seals under `k_addr = HKDF(ISK, sid_output, "address S->R")` (the ADDRESS frame) is secret from the relay | holds |
| 10 | (code) weak secret: no offline guess of the code, after a failed or eavesdropped run | holds |

Mutants (expect.txt), each found: `no-pake` (plain DH, the password not
bound: the relay in the middle, 1-9), `no-confirm` (the sender offers
without the receiver's confirmation: 3), `offer-clear` (name and size
outside the PAKE key: 5), `secret-to-server` (the password reaches a
server, as in an https path or query instead of the fragment: 1-9),
`untyped` (records carry no type: the relay replays the offer as the data:
6), `code,confirm-by-pw` (the confirmation keyed by the code rather than
the ISK: offline guessing, 10, and 3), `code,no-pake` (1-9),
`close-is-end` (the receiver takes the relay's plaintext CLOSE(done) after
the first DATA as the end: 7), `ack-unauth` (the sender takes a plaintext
CLOSE(done) for the ACK: 8), `seal-routing-id` (`k_addr` derived from the
relay's routing id, which the relay allocates: 9). `untyped` also breaks 7 and 8. Found while
modelling (fixed in the design, kept as the `untyped` mutant): with one
untyped record stream the relay reflects records back as data. One key both
ways is not attackable once records are typed; the design still keys each
direction (TLS 1.3's practice), no mutant claims it is needed.

Code map: `core/anonshare/session.go` (`Sender.Handshake`, `Receive`,
`Sender.Exchange`, `ReceiveSession`, `schedule`, `Conn.End`, `Conn.Ack`,
`Conn.Recv`), `core/anonshare/control.go` (`Session.SendAddress`,
`Session.RecvAddress`). Bindings (Go tests in
`core/anonshare`): 7 `TestEndForgedCloseIsIncomplete`,
`TestEndDropLastRecord`; 8 `TestEndSenderNeedsAck`; 9
`TestControlAddressOnce`, `TestControlTampered`; the Go mutants
`close-is-end` and `ack-unauth` (`testdata/anonshare-mutants.txt`).

## pair_qr.pv

Pair a computer to a person by scanning a QR (`spec/README.md`; the member log's single use,
expiry and revocation are `spec/PairQr.tla`'s). The computer shows a QR:
the relay session id, a fresh 128-bit secret and the fingerprint of its
own machine key. The person's phone scans it and both run anon_share's one
CPace with the secret as the password (the phone confirms first; the same
EKE abstraction and key schedule). The computer offers its public key in
an AEAD record; the phone checks it against the QR's fingerprint and, on
the person's tap, its approver key signs the pair act (organisation,
person, machine key, session id), which the member log takes from a key
it binds, its entry signed by the organisation's root; then the phone
hands the computer the join bundle in an AEAD record, and shows its person
four confirm words of the organisation's root and the session (the
private channel `eye`). Commit before reveal: before the
tap the phone sends the organisation's root key; only then the computer
draws a fresh nonce and reveals it signed by its machine key (the key
whose fingerprint is in the QR; the phone checks it against the offered
key); the words are of (root, sid, secret, nonce), and the computer takes
a bundle only of the committed root. Before it joins, the computer asks its local
person "Join <org> (<words>) as <person>? Press Enter only if your phone
shows these same words", org, person and root read from the root-signed
entry, the words of that root and its own session (sid, secret, nonce);
the person answers yes only for themselves and only on the words their
phone shows (words bound to the session). The attacker's hash rate is unbounded (2026-12-08:
about 30 GPUs fit 2^44 root key generations in a QR's 10 minutes): at any
time it may compute a root whose words under a binding it names equal any
target (`grindk`), or a nonce that gives a root any target words
(`grindn`); both are public functions. The words hold only because the
attacker must fix its root before the nonce exists, and cannot choose the
nonce the phone takes: one 2^-44 guess per single-use QR.
The attacker is the relay and the network, holds its own signing key and
runs its own organisation; the camera is a private channel (variant `leaked`: the
attacker photographed the QR too).

| # | query | `-` | `leaked` |
|---|---|---|---|
| 1 | the join bundle's private part is secret from the relay | holds | not proved: the attacker plays the computer, forwarding a real computer's signed reveal |
| 2 | a computer joins only as the person whose own phone approved its key for that QR, in the organisation (root) that phone committed | holds | holds against unbounded grinding: the attacker who claimed first, or a relay in the middle, commits a root before the nonce exists, so its words differ from the phone's and the local person refuses (without the prompt, `leaked,no-confirm`, not proved: the derived attack) |
| 3 | the log enrols for alice only the key of a computer that showed that QR: an attacker who saw the QR does not get its own key in | holds | holds (the fingerprint in the QR) |
| 4 | no enrolment without the phone's approve | holds | holds |
| 5 | a phone that confirmed ran with the computer that ran with it (injective) | holds | attack |
| 6 | a computer that confirmed ran with the phone (injective) | holds | not proved (the attacker plays the phone) |

Mutants (expect.txt), each found: `leaked,no-confirm` (the computer joins
without the local confirmation: the attacker's organisation, 2),
`leaked,fp-words` (the words of the root fingerprint alone, the first
draft: the attacker grinds a root with the honest one's words before any
QR, and the person's phone showed those words in an earlier pairing: the
attacker's organisation, 2; `fp-words` without
`leaked` holds, the attacker cannot reach the computer's PAKE),
`leaked,reveal-first` (the computer reveals the nonce before the root
commit: the attacker grinds a root with the phone's words after it, 2),
`leaked,unsigned-reveal` (the phone takes the nonce unauthenticated: the
attacker, holding the QR secret, plays the computer to the phone and
grinds the nonce that gives the honest root its own root's words, 2),
`leaked,no-fp` (the phone approves the
offered key unchecked: the attacker's key enrolled, 3), `any-key` (the log
takes an act of a key it does not bind: 3, 4), `no-pake` (the shares not
bound to the secret: the relay in the middle, 1, 5, 6; 2, 3 and 4 still
hold by the fingerprint and the prompt). Single use, expiry and revocation are state, not
cryptography: `spec/PairQr.tla`.

Bindings (`core/pair/pair_bindings_test.go` `TestPairQrModelBindings`,
`make spec-bindings`): each `NOT:<mutant>` of the model has a row; the
test fails when they differ.

| mutant | the refusal in the code |
|---|---|
| `no-fp` | `Phone.ReadOffer` refuses a key that is not the QR's fingerprint (`TestShownComputerOnlyFingerprintMismatchRefused`) |
| `unsigned-reveal` | `Phone.Commit` refuses a REVEAL the offered key did not sign over this sid (`TestUnsignedRevealRefused`) |
| `reveal-first` | `Computer.Run` reveals nothing before a COMMIT (`TestRevealFirstNoRevealBeforeCommit`) |
| `fp-words` | `Words` changes with the root, sid, secret and nonce (`TestWordsBindRootAndSession`) |
| `no-pake`, `any-key`, `no-confirm` | not in core/pair: the anon-share mailbox's CPace, relay `client/orglog` `OpPair`, the join prompt of `nfltr up` (parts 1 and 3) |

## plus_pass.pv

The Plus pass's unlinkability (`core/pluspass`,
`../PlusPass.tla`): the issuer and every relay together are the attacker,
holding the signing key; they see each buyer's purchase and blinded request,
answer as they like, and see every pass spent. Two buyers each get a pass
(phase 0) and spend it later (phase 1). The query is the diff-equivalence of
A's pass spent first and B's spent first: true, so a spent pass does not
link to its purchase. Blind signatures are the RFC 9474 equation
`unblind(bsign(blind(m, r, pk(k)), k), r) = sign(m, k)`. Mutants, each
breaking it (ProVerif: "cannot be proved", an attack trace): `no-blind`
(the request is the pass's message) and `any-key` (the buyer takes the key
the issuer offers: one key a buyer links its passes; the client takes only
the signed relay list's `plus_keys`, and `Pending.Finalize` verifies under
the key asked for). Not modelled: timing (the app fetches passes ahead of
use) and the anonymity set (every buyer of a tier in an epoch shares one
key).

## anon_cpace.pv

The anonymous share's handshake at wire v4
(`core/anonshare` `cpace.go`, `session.go`), with no EKE abstraction. It
models:

- CPace's DH over the password-derived generator
  `generator(PRS, CI, sid = "")`, written `dh(x, exp(b, y)) = dh(y, exp(b, x))`.
  The single-symbol equation over a variable base did not terminate.
- CI = `lv_cat(label, kind, form, v, rangeA, rangeB, rid)`: the version,
  both sides' ranges and the relay's routing id (draft-21 4.1, 10.5).
- ISK over K and `transcript_ir(Ya, ADa, Yb, ADb)`.
- The keyed session id `sid_output = H("CPaceSidOutput" || transcript_ir)`
  (draft 10.6), which names the HKDF schedule; not the relay's id.
- The key confirmation of draft 10.4: `mac_key = H("CPaceMac" || "" ||
  ISK)`, `Ta = MAC(mac_key, lv_cat(Ya, ADa))`, `Tb = MAC(mac_key,
  lv_cat(Yb, ADb))`, receiver first; the receiver refuses `Yb = Ya`.
- The sender refuses a version that is not `pick(claimer range, own range)`.

The attacker is the relay and the network. It chooses the routing id,
the opener range in the claim answer, each side's range and settings,
rewrites every frame, and may run sessions whose password it knows.
Online guessing is counted in `spec/AnonGuess.tla`. Offline guessing and
the records stay in `anon_share.pv`.

Queries:

1. not attacker(secR) (receiver-to-sender data)
2. not attacker(secS)
3. the receiver completes ==> the sender ran with the same (sid_output,
   v, both ranges, Ya, Yb, ADa, ADb), injective
4. the sender completes ==> the receiver committed to the same values,
   injective
5. no downgrade, receiver side: two lo..hi builds never complete one run
   on lo
6. no downgrade, sender side
7. witness: the receiver completes (must read F)
8. witness: a hi run between lo..hi builds (must read F)
9. the relay cannot choose the keyed sid: two sender runs never key with
   the same sid_output

| flags | meaning | result |
|---|---|---|
| `-` | wire v4 | TTTTTTFFT |
| `version-not-in-ci` | mutant: CI is the routing id alone | TTFFFFFFT: the relay rewrites the ranges and the version |
| `relay-sid-keyed` | mutant: the keys use the relay's id | TTTTTTFFF |
| `no-reflect-check` | mutant: the receiver takes its own Ya back as Yb | TTFTTTFFT: its own tag comes back as Tb |
| `ad-not-in-isk` | mutant: ISK without the ADs | TTTFTTFFT: Ta covers only (Ya, ADa); the sender completes while the receiver got another ADb |
| `tag-no-ad` | the tags over Y alone | TTTTTTFFT: ISK still binds the ADs (evidence, not a mutant) |
| `ad-not-in-isk,tag-no-ad` | mutant: the ADs bound by nothing | TTFFTTFFT |
| `no-confirm-s` | mutant: the receiver skips Tb | TTFTTTFFT |
| `no-pw` | mutant: the generator without the password | FFFFTTFFT |

v3 (a constant label, the relay's sid keyed, HMAC-SHA256 over (role, sid,
Ya, Yb)) and its variants are gone with the v3 wire (git history of this
file and of `anon_cpace.pv`).

## share_park.pv

A share whose app its phone pauses, and who may say so
(the bounds and the bytes are
`spec/SharePark.tla`'s). After the handshake of `anon_share.pv` an end says
PARK and BACK as control words: sealed under its direction's control key
(HKDF of the ISK salted with `sid_output`) with the next sequence number as
the nonce. The attacker is the relay and the network: it holds each end's
token and every sealed word. Once the share is paired (phase 1) it has the
code too, like somebody who read it over a shoulder. Each end pauses twice.

Queries: (1), (2) an end takes the other as paused, or as back, only on that
end's own word at that number in this session, each once (injective); (3) the
secret in the sealed address, which opens the data session after a pause,
stays secret with the code leaked; (4), (5) witnesses (F: both ends come back).

Before the pairing there is no key, so nothing can be sealed: the sender's
PARK and BACK and the relay's word of them to the claimer are the attacker's
to say, and an end takes nothing from them but how long it waits
(`spec/SharePark.tla`, `Open`). Whether an end can pause is a mark beside its
share of the handshake, in the ISK as CPace's associated data; the attacker
picks whether the receiver is a build that marks nothing. (6) an end takes the
other as one that can pause only when that end said so in this session; (7)
the receiver is paired only with a sender that answered it itself, whatever
was said of a pause meanwhile (injective); (8) a witness (F).

| flags | meaning | result |
|---|---|---|
| `-` | the design | TTTFFTTF |
| `park-clear` | mutant: the relay's own notice starts a pause | FTTFFTTF |
| `back-clear` | mutant: the relay's own notice ends one | TFTFFTTF |
| `code-key` | mutant: the control keys come from the code | FFTFFTTF: whoever has the code pauses and resumes |
| `no-number` | mutant: a word opens at any number | FFTFFTTF: the relay repeats an old one |
| `one-key` | mutant: one key for both directions | FFTFFTTF: an end's own word comes back to it |
| `cap-clear` | mutant: the mark is not in the ISK | TTTFFFTF: the relay says that an older end can pause |
| `notice-pairs` | mutant: the receiver takes the relay's "back" as the sender's answer | TTTFF??F: it pairs with nobody (derived, no trace rebuilt) |

## Environment assumptions

| assumption | source |
|---|---|
| the replica link authenticates both replicas | The relay server's `core/replicas` (mTLS, `S2S_TOKEN`) |
| SHA-256 and the constant-time digest compare are ideal | the agent compares SHA-256 digests (`e2ee_share_policy.go`) |
| a CA issues to whoever answers the challenge for a name | RFC 8555 |
| anon_share: CPace is a secure balanced PAKE (one online guess per run, no offline test), abstracted as EKE | draft-irtf-cfrg-cpace; Abdalla, Haase, Hesse, "CPace" (CRYPTO 2022 analysis) |
| anon_share: HMAC, HKDF and the AEAD are ideal; AEAD records carry their type | RFC 2104, RFC 5869, RFC 5116 |
| anon_share: a browser or OS sends no URI fragment to a server | RFC 3986 section 3.5; WHATWG Fetch (fragment stripped from requests) |
| pair_qr: the QR the phone scans is the one the computer in front of the person shows (the camera is private unless `leaked`) | design "Threats" (a QR swap needs the computer's screen) |
| pair_qr: the local person presses Enter only when the computer's four words equal the ones their phone shows (a name alone the attacker can copy); the words are a random oracle of (root, sid, secret, nonce), 44 bits; the attacker inverts them at will (unbounded hash rate, symbolic), so equal words mean equal roots unless the attacker named the whole binding before committing its root, which the fresh post-commit nonce prevents (one 2^-44 guess per QR) | design "The confirm words"; Bluetooth Core Spec SSP numeric comparison; ZRTP SAS with its hash commitment (RFC 6189) |
| plus_pass: blind RSA is blind (a blinded message under a fresh r says nothing of the message) and a signature verifies only under the key that made it | RFC 9474 sections 7.1, 7.2 |
| pair_qr: ECDSA P-256 (the Keystore approver key) and Ed25519 (the machine key that signs the REVEAL) are EUF-CMA; the fingerprint (SHA-256) is collision resistant | FIPS 186-5; RFC 8032; FIPS 180-4 |
| share_park: as anon_share; a sealed word opens only at the sequence number it was sealed with | RFC 5116 (the number is the nonce) |

## Code map

| model | code |
|---|---|
| e2ee_share.pv | core/session/e2ee_share_gate.go |
| e2ee_share.pv | core/session/dispatcher_tcp.go |
| e2ee_share.pv | core/session/peer_link_tcp.go |
| plus_pass.pv | core/pluspass/pluspass.go |

# Approving grants from a phone

The design (2026-12-02, written before code). The grant
models it extends are github.com/nfltr/nfltr/relay `spec/grant/Grant.tla`
(member path, `checkApproval`) and `spec/crossgrant/CrossGrant.tla`
(vendor path, `CheckCrossGrant`): the issuer signs nothing that admits; the
serving agent checks the approval against its member log and CRL. This
model adds the approver's **key**: a phone's passkey the root enrols in
the member log. The attacker owns the relay, may own the issuer (re-carry
an approval under a new serial, omit serials from the CRL, set any
NotAfter), and the phone's key signs whatever body the page composes; the
agent must still admit only what the requester asked for, from a named
approver whose key the root's log binds now. Two things the agent cannot
check rest on where the enrol and approve page is served: which key the
root enrols, and which open request a tap signs. The model's honest case
is the page on the customer's own origin (decided, design Q1);
mutant `page-at-nfltr` serves it from the relay operator's.

## `PhoneApprove.tla`: state and actions

| Variable | means |
|---|---|
| `now` | the clock |
| `reqs[i]` | request i as its requester signed it: principal, Who (itself, or its vendor group), service, duration, when asked, cross-org, the QR nonce it carries (0: none); and when the phone took that nonce |
| `live`, `gone[k]` | the keys the root's log binds; when the root removed key k |
| `logs` | the root's signed checkpoints of the log, in order |
| `alive`, `alogAt` | the agent's copy of the log: its keys and its checkpoint's time |
| `appr` | approvals signed: request, key, Who, service, end, and the request the signer tapped |
| `carr` | the issuer's carriers (grant certificates): serial, approval, NotAfter |
| `hostile` | the issuer turned hostile |
| `rev[i]`, `listed` | when request i was denied or revoked; the serials the issuer lists |
| `pubs`, `acrl` | the issuer's revocation lists; the one the agent holds |
| `sess` | open sessions: the carrier each stands on and the client's principal |
| `qr[n]` | when the phone showed QR n (its nonce), or -1 |

| Action | what happens (in the design) |
|---|---|
| `Enrol` | the root enrols the key the enrol page handed it (`nfltr access approvers --enrol`): from the customer's origin, MACed with the enrol link's one-time secret, the phone's own; from nfltr's origin (`page-at-nfltr`) or without the MAC (`enrol-unauthenticated`) possibly the attacker's |
| `Remove` | the root removes the phone's key (lost phone, person gone): a root-signed log entry |
| `Checkpoint` | the root (or a delegated admin) signs a checkpoint of the log's head |
| `DeliverLog` | the relay hands the agent a newer checkpoint (or never); sessions on keys it no longer binds end (mutant `unsigned-log`: the agent takes a copy the relay added its key to) |
| `Request` | a member, or a vendor's engineer (VOrg set), asks for a service for a duration, for itself or its vendor group (`nfltr access request [--group]`), carrying a QR's nonce it saw or none (`--qr`); anyone who saw the QR may carry it; the issuer takes only a member's key (mutant `qr-as-identity`: a stranger's carrying a nonce) |
| `ShowQr` | the phone shows a QR (connect by QR, option A): a fresh nonce with its key's fingerprint, the organisation id and the relay; public material only |
| `Intro` | the phone takes request i's nonce: one it showed, within QrLife (15 min), that no other request carries already; the phone signs a QR request only once taken (mutants `qr-expired`, `qr-reused`) |
| `Approve` | a key signs an approval on a tap: the phone's key whatever Who and end the page composed (and, from nfltr's origin, another open request than the tapped one), a removed key (stolen phone), the attacker's own key |
| `Carry` | the relay hands the issuer an approval, once or again (a replay); the honest issuer carries it (new serial, NotAfter capped at the request's end) only while the request is open: once (single-use), never after a deny or revoke (mutant `replayed-approval`: a replay is carried again) |
| `Recarry` | a hostile issuer carries an approval again under a new serial, any NotAfter, also after a revoke |
| `Corrupt` | the issuer's host falls to the attacker |
| `Revoke` | an approver denies or revokes the request at the issuer (phone or CLI); the honest issuer lists every serial carrying it, a hostile one none |
| `Publish` | the issuer signs its revocation list (a hostile one may drop it all) |
| `DeliverCrl` | the relay hands the agent a newer list (or never); sessions on listed serials end |
| `OpenSess` | a client presents a carrier (replays included); the agent admits it by `Admits` |
| `Tick` | time passes; the agent's timers end expired sessions and those on a stale log or list |

| Invariant | means | mutants that break it |
|---|---|---|
| EnrolOwnKey | the root's log binds only keys people made | `page-at-nfltr`, `enrol-unauthenticated` |
| RootChained | every session stands on a key the root enrolled | `unchained-key`, `unsigned-log` |
| ApproverOnly | ... of a person the root named approver of the service, not the requester | `any-approver`, `self-approve` |
| RequestedOnly | ... for the service the requester signed, used by the requester or, when the request names its vendor group, by a member of it | `page-sets-who`, `group-widens` |
| TapIntended | the phone's key signs only the request its person tapped | `page-at-nfltr` |
| RequestBound | no session outlives its request's own end (asked at + Open + duration), however many approvals, carriers or replays, whatever the issuer does | `page-sets-until` (caught only with a hostile issuer: the honest issuer's NotAfter cap hides it) |
| ScopedOnly | every session's approval is of a service in the scope the root delegated to its signing key (`nfltr org approver add PHONE --scope`) | `out-of-scope` |
| SingleUse | an honest issuer carries a request once, however often the relay replays its approvals | `replayed-approval` |
| RemovedBound | a removed approver's approvals admit nothing LogLife after the removal | `removal-refuses-only`, `stale-log-admits` |
| RevokeBound | with an honest issuer, a denied or revoked request's sessions end within CrlLife, whichever of approve and revoke came first | none: the lapse is Grant.tla's (`stale-list-admits`); a hostile issuer breaks it (`WitnessHostileOutlives`) and RequestBound is what remains |
| IntroOnce | the phone signs a QR request only for the first request that carried the nonce (single use) | `qr-reused` |
| IntroFresh | ... that carried it within QrLife of the QR's showing | `qr-expired` |
| IntroNotIdentity | a QR is no identity: every session is a member's request | `qr-as-identity` |
| RevokeTakes | an honest issuer lists every serial carrying a revoked request and carries it no more (the race); the agent keeps no session its held list names | `revoke-loses-race`, `carry-after-revoke`, `revoke-refuses-only`, `no-rev-check`, `replayed-approval` |

Witnesses (each must be violated, in the config `witnesses.txt` names): a
session opens; one request approved twice (signed; SingleUse carries one);
the phone signs a service outside its scope; a removed key's
approval admitted before the agent learns; a revoked request's session
before the list arrives; the phone signs an upgrade; the attacker signs; a
vendor's session opens; a vendor group member other than the requester
opens one; two requests open at once (the tap-swap's precondition); a
hostile issuer keeps a revoked session past CrlLife; an approval carried
twice; a QR request opens a session; two requests carry one nonce; a
request carries a nonce after QrLife.

## Configs

One model, five bounded configs, each small enough that `make ci` runs all
of them, every mutant and every witness in under a minute. Coverage
(`-coverage 1`) must show every action taken in at least one config.

| config | what it explores | bounds |
|---|---|---|
| `PhoneApprove.cfg` | member path: removal, the approve/revoke race, page-set Who | bob asks, alice's phone `ka` approves, attacker `kx`; one request, one approval, two checkpoints, two lists, clock 0..3 |
| `Issuer.cfg` | a hostile issuer: re-carry, omit, any NotAfter; the page-set end (upgrade) | as above, one approval, two carriers, durations 1 or 2 ticks |
| `Vendor.cfg` | `CheckCrossGrant`: vendor engineer vic (group g with val), Who a group, bob's key `kb` approving nothing, alice asking (self-approval), approve twice | one request, two approvals, two carriers |
| `Qr.cfg` | connect by QR: the phone shows one QR, bob (a member) and eve (a stranger who saw it) ask, two requests carrying one nonce, one carried after QrLife | two requests, two approvals, one carrier, clock 0..2, QrLife 1 |
| `Swap.cfg` | enrolment by the page, two open requests (alice's, vic's), the tap-swap | phone not enrolled at the start, one approval, clock 0..2 |

The code admits less than `Vendor.cfg`: a serving machine takes a vendor's
approval from the root or a machine key only (`crossSigner`), so the issuer
refuses a passkey's or app key's (`TestCrossApprovalByPhoneRefused`) and the
page offers no Approve on one. The phone still denies and revokes.

## Environment assumptions

| assumption | relied on by | source |
|---|---|---|
| a WebAuthn assertion verifies only for the credential's private key, over authenticatorData and the hash of clientDataJSON (which carries the challenge) | `Approve` (no key signs for another) | W3C WebAuthn Level 2 §6.3.3, §7.2; ECDSA P-256 (FIPS 186-4) |
| user verification (UV) needs the person at the phone; it shows no body | `Approve` lets the phone's key sign any body | WebAuthn Level 2 §6.1 flags |
| the relay may drop, delay or replay any act, log copy or list; it forges no signature | `DeliverLog`, `DeliverCrl` (never forced), `OpenSess` on any approval | `docs/spec/failure-model.md` |
| the agent admits nothing once the log's newest checkpoint or the CRL lapsed | `LogFresh`, `CrlFresh` | relay `client/orglog/checkpoint.go`; RFC 5280 nextUpdate |
| the agent's clock is within the bounds' slack of the root's | `Tick` (one clock) | the design |
| a page served from the customer's own origin runs the customer's code; the relay operator cannot change it | `Enrol` hands the phone's key, `Approve` signs the tapped request (mutant `page-at-nfltr` drops this) | design Q1 (decided); same-origin policy (RFC 6454) |
| the browser writes the page's true origin into clientDataJSON and scopes the credential to its RP id | the agent's origin and rpIdHash checks (design) | WebAuthn Level 2 §5.8.1, §6.1, §7.2 steps 9 and 13 |
| the phone keeps the nonces it showed, when, and the request that took each, across restarts; its clock does not run back over 15 min | `Intro` (single use, QrLife) | android `Intro.kt` (app-private SharedPreferences, `commit`) |
| the vendor's member log, CRL and checkpoint admit the engineer's key and its groups as CrossGrant.tla models | `VGroup` is a constant | relay `spec/crossgrant/CrossGrant.tla` |

## Code map

| model | code |
|---|---|
| Admits, OpenSess (member path: `checkApproval` and the request binding `requestOf`: WhoBound, `a.until <= Bound`) | `relay/client/orgid/grant.go` |
| Admits, OpenSess (vendor path, Who a group only when the request asked for it: RequestedOnly) | `relay/client/orgid/crossgrant.go` |
| Enrol, Remove (the log's approver keys; a removed person's go too) | `relay/client/orglog/state.go`, `relay/client/orglog/log.go`, `cmd/nfltr/internal/orgcli/grants.go` (`approvers --enrol`, `--remove-key`: the link's secret, the MAC check, the fingerprint), `relay/org/orgpki/wire.go` (`KeyOffer`, `KeyOfferMAC`) |
| Approve's carrier (the request carried), Revoke (by request: every serial, carried no more: RevokeTakes), Publish | `relay/org/orgpki/grant.go` |
| Approve, Revoke (the phone's: the page builds the act of the tapped request and the passkey signs it; the member machine hands it on) | `cmd/nfltr/internal/uiassets/src/approve.ts`, `cmd/nfltr/internal/orgcli/approvals.go` |
| ShowQr, Intro (the phone mints, shows and takes a QR's nonce) | the nfltr Android app, `Intro.kt` (another repository) |
| Request (`--qr`: the QR's nonce in the signed request; refused once expired or of another organisation) | `cmd/nfltr/internal/orgcli/intro.go` |
| Approve, Revoke, Request (the CLI acts the phone adds to) | `cmd/nfltr/internal/orgcli/grants.go`, `cmd/nfltr/internal/orgcli/access.go`, `cmd/nfltr/internal/orgcli/crossorg.go` (`request --group`) |

The phone's signature check is relay `client/orgid/passkey.go`
(`VerifyPasskeyAct`, WebAuthn Level 2 section 7.2): the issuer calls it for
an approval, a deny or a revoke (relay `org/orgpki/grant.go`
`passkeySigner`), and the serving machine for the approval a grant carries
(`client/orgid/grant.go` `approver`). End to end:
`cmd/nfltr/internal/orgcli/passkey_test.go`, `approvals_test.go` and, in a
browser with a virtual authenticator, `approvals_browser_test.go` (`make
test-approve-page`): EnrolOwnKey (the fingerprint, the MAC), TapIntended
(the act posted is the tapped request's), RevokeTakes, and the logged
origin. No trace recorder yet: the admissions still log Grant.tla's trace
(relay `TraceGrant.tla`); a PhoneApprove trace is still to do.

## Reviewed upstream

Upstream changes to code the map names, reviewed here before the round's
generated bump vendors them (the check of the code map accepts the
vendored files of exactly this module and version).

| upstream | why the spec still holds |
|---|---|
| `github.com/nfltr/nfltr/relay/org@v0.9.2` | relay 41e5acf: the issuer refuses an admin's approval of another organisation's request unless the root named the person an approver of the service. Only fewer carriers: the model's honest issuer carries every approval and the agent's `Admits` (CrossGrant.tla CustomerOnly) already refuses such a one, so every invariant holds and no witness depended on it |

## Running

`scripts/spec-phoneapprove.sh ci` (`make spec-phoneapprove-ci`, in make
ci, about 50 s cold, seconds from the cache): coverage over the four configs, every mutant
(`mutants.txt`: mutant, invariant, config), every witness
(`witnesses.txt`).

# Time-limited, approved access to a service, in TLA+ (2026-11-25)

A principal (a person's device or a machine) asks
for one service for a duration; an approver signs the request; the
organisation's issuer checks the approver's authority (the root-signed
policy) and that the approver is not the requester, and signs one grant
per request. The client presents the grant inside the session's
end-to-end TLS; the serving agent admits only the grant's principal and
service, before its `until`, while the grant is not on the issuer's
revocation list and that list is fresh (younger than `CrlLife`). The
agent's timer ends a session at `until`; a newer list naming the grant
ends it on arrival; a list grown stale ends every grant session. An
approver may instead deny a request: its final answer, after which no
approval the relay replays grants it (`Deny`, `DenyFinal`).

The attacker owns the relay: it replays every approval, withholds or
delays every list and offers the agent any grant. Who can forge or widen
a grant or an app's identity is `spec/proverif/svc_access.pv`; the
principals' certificates (revoke, offboard) are `spec/enrol/` and the
the people layer's; a session needs those valid too, which only narrows it.

`make spec-grant-ci` (`scripts/spec-grant.sh ci`): check, the liveness
config, every mutant, every witness, `-coverage 1` and the rejected trace
fixtures. `scripts/spec-grant.sh traces` (in `make spec-traces`): the
tests' traces.

## The issuer as the member log's sequencer

The issuer signs nothing that admits. `Grant.tla` now models the approval as
the grant: the approver's machine signs the request (who, service,
`until`), the serving agent checks it against the service's approvers in
its own copy of the member log (the root's `approvers` entry), and the
issuer only lists a revoked or denied request on its CRL (deny only).
`IssuerSigns` is a hosted issuer taken over, signing grants of its own:
the agent must take nothing of them (`ApprovedOnly`, mutant
`issuer-grants`). The issuer's replay set (`ApprovalOnce`,
`issuer-no-replay-set`), its authority check (`GrantMatchesApproval`,
`issuer-any-approver`, `dur-from-request`) and `DenyFinal`
(`issuer-signs-denied`: a denial is now a listing, `RevokeBound`) are
gone with the issuer's grant signature: the approval names its own
`until`, so a replay neither doubles nor extends access. The Go issuer
path (`orgpki` `grantAnswer`) and its trace (`TraceGrant.tla`, which
still checks the issuer-signed grant) are deleted in a later step.

## Invariants and properties

| property | means | mutants that break it |
|---|---|---|
| GrantedOnly | every open session is its approval's principal and service | `agent-any-principal`, `agent-any-service` |
| ApprovedOnly | every session stands on an approval by the approval key of one of the service's approvers in the log or by one who approves any (`AnyApprovers`: an admin key the root delegated, the owner's own machine among them), not the requester: the issuer admits no one, and neither does a key the log only files under an approver (`Filed`: a server enrolled under the owner, a key an admin filed under a named person) | `issuer-grants`, `agent-any-approver`, `self-approve`, `filed-key-approves` |
| ValidKeyOnly | every session stands on an approval whose key the agent holds valid now (its certificate chains to the root, is not on the issuer's list, has not ended; the log admits it): a key that stops being valid admits no one and its sessions end (`Invalidate`) | `invalid-key-approves`, `invalid-key-keeps` |
| ExpiryBound | no session is open at or past its approval's `until` | `agent-no-expiry-check`, `expiry-refuses-only` (the timer refuses new sessions, keeps open ones) |
| LifeBound (`GrantLife.cfg`) | no session is open MaxFor (`orgid.MaxGrantFor`, 7 days) or more after its approval's start, however long its requester and its approver signed: a grant sent past the issuer is held to the issuer's cap by the serving machine | `agent-no-life-cap` (the code before: the cap was the issuer's alone) |
| RevokeBound | a revoked or denied request's sessions end within `CrlLife` of the revoke, whatever the relay withholds | `agent-no-rev-check`, `revoke-refuses-only`, `stale-list-admits`, `stale-list-keeps`; after a restore from a backup (`GrantRestore.cfg`): `drop-revoked-after-machinelife` (the restored issuer lists what it took for one machine certificate's life, shorter than a grant's: the code before) |
| SessionsEnd (liveness, `GrantLive.cfg`, fair clock) | every grant session ends by the agent's timer, not the client | `expiry-refuses-only` |

Witnesses (each must be violated): `WitnessOpened`,
`WitnessExpiredClosed`, `WitnessRevokedClosed`, `WitnessStaleClosed`,
`WitnessIssuerSigned` (the issuer's own grant exists, and is refused),
`WitnessAnyApproverOpened` (a session on an approval by one who approves any),
`WitnessFiledSigned` (a filed key signs an approval for its person's service, and is refused),
`WitnessInvalidClosed` (a session was opened on a key that then stopped being valid),
`WitnessTooLongSigned` (an approval longer than MaxFor exists, and is refused).
`Grant.cfg` (three principals, one an admin; a server filed under an approver; one
approval key that may lapse; two services; one request): 210,472 distinct
states, 12 seconds; all 17 of its mutant lines caught; every witness reached;
`-coverage 1` every action. `GrantRestore.cfg` (the issuer restored from a
backup once, MachineLife shorter than a grant: 670,500 states, 15
seconds): every invariant, its mutant and the witness
`WitnessRevokedOutlivesMachineLife` (a grant revoked before the restore
still refused past MachineLife). `Restore` is `orgpki.Issuer.Restore`: a
grant the copy knows is marked revoked and listed until it ends; one given
and revoked after the backup, whose end the copy does not know, is listed
for good. (Two requests, 3,845,674 states, added 250 s
to `make ci` and no mutant: the extension-is-a-new-request witness it
reached is the request id's, which `RevokeBound` and the approval's own
`until` already cover.)

## `IssuerBounds.tla`

What one sender can make the issuer hold. The issuer's status carries the
members' access rules, which end RulesLife after it was signed, and the
relay takes a status of a bounded size; the issuer's log is kept for good.
A member who asks and asks could end every member's rules, or grow the log
without end. So the open requests, the requests of a day and the logged
refusals of one sender are bounded, those of all unknown senders together
too, and the status is cut to what the relay takes. A sender is the key
that signed, never a name the request carries.

| property | means | mutants that break it |
|---|---|---|
| RulesArrive | each round's status is one the relay takes, so the machines' rules do not end while the issuer runs, whatever is asked or revoked | `status-uncut` (the code before) |
| OpenBound, DayBound | one sender has at most MaxOpen requests open and makes at most MaxDay in Day, those answered or given back counted | `open-unbounded` (the code before), `given-back-free` (an answered request no longer counts) |
| LogBound | at most MaxRef refusals of one known sender, and MaxStr of all unknown ones together, are logged in Day | `refusal-unbounded` (the code before: only the unknown ones' were bounded), `refusal-by-name` (counted under the name in the request, which a spent code's holder picks) |
| RevokedWhole | a revoked name is left out of the status only when the revoked names alone do not fit, and then the status says its list is not whole | `cut-revoked-first`, `cut-says-whole` |
| OthersShown | whoever has a request open is shown while there is room for one of each | `cut-by-sender` (the first sender's are shown whole) |

`IssuerBounds.cfg` (two members, requests and revokes: 102,020 distinct
states, 20 seconds) and `IssuerLog.cfg` (the refusals, with a stranger and
two names: 7,219); eight mutant lines. Witnesses: `WitnessCut`,
`WitnessNotWhole`, `WitnessDayFull`, `WitnessCounted` (a refusal counted,
not logged). Not modelled: the tokens, invites, grants and members, which
the code cuts between the requests and the revoked names, and the bytes of
a request (at most 16 KiB; here each is one unit).

## Environment assumptions

| assumption | source |
|---|---|
| the agent's clock is the issuer's within the skew the organisation certificates already assume; the model has one clock, so a real bound is `until + skew` | RFC 5280 4.1.2.5 (validity), `spec/enrol/Enrol.tla` |
| the issuer's journal of granted request ids survives its restart (it is the issuer's log, `org audit`) | `org/orgissuer` journal;  |
| the revocation list is the issuer's signed CRL, numbered; the agent takes only a newer one | RFC 5280 5.2.3 (CRL number), `spec/enrol/CrlCarriers.tla` |
| the relay may withhold, delay or replay any message; it cannot forge a signature | `spec/proverif/svc_access.pv` |
| an approval key's validity is the validity of the certificate its approval carries, as the agent checks any machine's (chain, the issuer's CRL, NotAfter, the member log); a passkey has no certificate and is valid while the log admits it | RFC 5280 6.1 (path validation), `spec/enrol/Enrol.tla` `Valid`, `spec/rootheld/MemberLog.tla` |
| which key is a person's approval key is read from the member log: a passkey the root enrolled, an admin key the root delegated to the person, or a machine whose log entry names the power to approve: one the root itself added or invited, or one whose join code named `approve` (`spec/codescope` `ActsWithinCode`; the owner's servers hold no such entry) | `client/orglog/state.go` (`Machine.May`, `Admins`, `ApproverKeys`) |

## Traces

The issuer (`org/orgpki/grant.go`, `issuer.go`: `grantLine`) and the
serving agent's check (`client/orgid/grant.go`: `grantTrace`) write one
JSON line per step with `-tags enroltrace` and `GRANTTRACE=<dir>`, into
one file per test process: `req`, `sign`, `deny`, `revoke` (an approver's
or the holder's, and every grant a removal of its person or machine
revoked), `crl` (the grant serials it lists) and `admit` (the agent's
check: the grant, the client's principal and services, the CRL it holds,
the admission's end, which is the session's timer). Each writer writes
under its lock, one write a line, so the file is in the order the steps
happened in the test. `TraceGrant.tla` reads them in order, keyed by
organisation, and checks each against Grant.tla's rules given the lines
before it; a step a model mutant names is reported by that mutant's
property (`GrantedOnly`, `ExpiryBound`, `RevokeBound`, `ApprovalOnce`,
`GrantMatchesApproval`, `DenyFinal`), any other by `Conforms`.
`scripts/spec-grant.sh traces` runs every test of `org/orgpki` and
`org/orgenrol` so (77 traces, 2026-11-26: events 24 admit, 143 crl, 2
deny, 12 req, 2 revoke, 10 sign; every kind taken) and then the fixtures:
`traces/<Invariant>-*.ndjson`, one wrong step each, rejected by that
invariant (13 fixtures, every invariant and `Conforms`).

## Code map

| spec | code |
|---|---|
| Request, Revoke (and a denial), Publish; IssuerSigns: the issuer's grant certificate, now only the approval's carrier | org/orgpki/grant.go, org/orgpki/giveback.go (the revoke of a request another organisation's machine made, by the key that made it), org/orgpki/issuer.go (`CRL`, the removal's `revokeOf`), org/orgpki/status.go |
| Restore | org/orgpki/restore.go (`applyRestored`), org/orgpki/grant.go (`revokeSerial`, `revoke`) |
| Open, Invalidate, Tick, Deliver (the agent: the approval against the log's approvers, its signer an approval key, `ApproverOf`, whose certificate is checked as a machine's, `approver`, through its own issuer or, renewed by the hosted signer, the delegation, whatever form the session's has: `issuerFor`; the carrier under the root so the CRL denies it: `checkApproval`; no log, no grant) | client/orgid/grant.go (`CheckGrant`, `checkApproval`, `AdmitClient`, `ClientCertificate`), client/orgid/verify.go (`issuerFor`, `sessionCRL`), client/orgid/identity.go (`Hold`), client/agent/org.go (`holdAdmission`), org/orgmachine/orgmachine.go (`CheckClient`) |
| Grant.tla `MaxFor` | client/orgid/direct.go (`checkDirect`), client/orgid/grant.go (`MaxGrantFor`, `checkApproval`), org/orgpki/grant.go (the issuer's own) |
| a session's end by the wall clock (Tick) | client/orggossip/hold.go (`Hold`): `spec/enrol/SessionEnd.tla` |
| IssuerBounds.tla Ask, Answer | org/orgpki/grant.go (`asked`, `MaxOpenRequests` 32, `MaxRequestsADay` 256) |
| IssuerBounds.tla Bad | org/orgpki/issuer.go (`refuse`, `refuseFrom`, `logSender`), org/orgpki/strangers.go (`logRefusal`, `maxSenderRefusals` 64, `maxStrangerRefusals` 16) |
| IssuerBounds.tla Status, Tick | org/orgpki/status.go (`fit`, `maxStatusBody` 767 KiB) |
| the acts over the relay | org/orgenrol/order.go (`SendGrant`), org/orgenrol/issuer.go (`decide`) |
| TraceGrant.tla | org/orgpki/trace_on.go, client/orgid/trace_on.go |

Go mutants (`org/orgpki/testdata/mutants.txt`, the Grant.tla mutant each
is named after where it has one): `issuer-no-replay-set`,
`issuer-any-approver`, `self-approve`, `dur-from-request`,
`approval-any-body`, `revoke-not-listed`, `removal-keeps-grants`,
`revoke-by-anyone`, `grant-any-signer`, `grant-any-holder`,
`grant-any-service`, `grant-no-expiry-check`, `grant-no-rev-check`,
`grant-stale-list-admits`, `grant-until-uncapped`, `grant-as-machine`,
`restore-forgets-grants`, `drop-revoked-after-machinelife`;
`client/orgid/testdata/mutants.txt`: `client-no-grant`.

# One set of groups: the issuer's half

nfltr. With an organisation, the
issuer's signed member map is the only source of a machine's groups; the
relay mirrors it (the relay server's GroupMirror spec, which models this
layer only by the guarantees below) and the peers check the member
certificate's OU. This module checks the issuer itself (`org/orgpki`):

- a member's groups change only by the root's signature: a `machine-move`
  entry of the member log (below), or, in an organisation that has no
  member log, the root's move order (`orgpki.MoveOrder`, `Order.Act`
  `move`; `spec/proverif/orggroup.pv` query 5, `BIND:group.movesig`),
  applied once (a replay moves nothing back). Under a member log the order
  is refused (`BIND:group.log`). Either way into groups within the issuer's
  bound;
- the move revokes every certificate of the member issued so far: the next
  CRL lists them until they expire, and the status is signed only after
  that CRL (`ErrCRLDue`), so no status shows a move whose old certificates
  its CRL does not list (GroupMirror.tla `Move`, `Sign`: "the status and
  the CRL signed together");
- every certificate issued after the move (the keeper's renewal, which a
  moved certificate may still ask and asks at once, `orgmachine`
  `RenewDue`; a rebind token's enrolment) carries the new groups.

The put to the relay (`orgenrol` `putStatus`: on change, every
`statusEvery`, a minute: a machine's access rules end `orgid.RulesLife`
after the signing of the status it holds, and at once after a failed read of the requests, GroupMirror.tla
`Reput`) and the relay's copy are GroupMirror.tla's. Abstracted: time and
lifetimes (an expired certificate leaves the CRL and serves no session:
`spec/enrol/Enrol.tla`); one organisation; the signatures (an order is in
`orders` only when the root signed it).

## The issuer as the member log's sequencer

nfltr. A
key's membership and groups are entries of the member log
(`client/orglog`, `spec/rootheld/MemberLog.tla`) signed by the root, an
admin or a one-shot key on the head they hold; the issuer appends an
entry only on its head (compare-and-set) and signs none. The root's move
order (`orgpki.MoveOrder`) is replaced by a root-signed `machine-move`
entry. `GroupIssuer.tla` checks what the issuer still does: it orders,
never authors or reorders (`LogOnlySigned`), issues a leaf only for a key
its log admits, in the log's groups (`LeafLogged`), and signs each status
with a CRL listing every leaf the log no longer backs.

The issuer keeps records of its own (its audit log: each name's groups, the
serials its CRL lists), which its status shows. They follow the log by a
second line, and the issuer can stop between the two. `Follow` finishes at
the next run, before anything else is appended and before the next CRL and
status. An order that changed the records and wrote no entry was outside
this module, and was the fault it did not show: the status named the new
groups and the machine held the old (`StatusSaysTheLog`, mutant
`order-past-log`). Records that already differ from the log are not
followed by guess: the issuer refuses the machine a certificate, and the
owner says which groups are right (`Issuer.LogGaps`, `nfltr org status`,
`nfltr machines move`). `spec/rootheld/RoleChange.tla` has the same two
steps for a person's role.

## Actions and the Go they model (`GroupIssuer.tla`)

| Action | Go |
|---|---|
| `SignEntry(e)` | a signer with the authority signs an entry on the head it holds (`orglog.Sign`; a join's or redeem's one-shot key: `orgpki.SignJoin`, `SignRedeem`) |
| `AppendEntry(e)` | `Issuer.AppendLog` (`orglog.Log.Append`): appended only on the head it was signed on; a stale entry refused with the newer entries; first what the records have not followed |
| `Follow` | `Issuer.applyLogged` after an append, `Issuer.FollowLog` after a stop (the issuer's service, each round) |
| `Order(k, gs)` | none: `Issuer.ApplyOrder` refuses a move order under a member log (taken by the mutant `order-past-log` only) |
| `Issue(k)` | `Issuer.Enrol`, `Issuer.Renew`: a leaf only for a key the log admits (`logGate`), in the log's groups, and only while the records name the same (`issueEntry`) |
| `CRL` | `Issuer.CRL`: the serials a move or a removal revoked |
| `Sign` | `Issuer.SignedStatus`, refused while a move waits for its CRL (`moveDue`) |

## Invariants and mutants

| property | means | mutant (TLA+; Go where built: `org/orgpki/testdata/mutants.txt`) |
|---|---|---|
| `LogOnlySigned` | every entry of the log is one a signer signed on exactly the head it follows | `issuer-signs-entry`, `append-stale` (the issuer reorders an entry) |
| `LeafLogged` | a leaf only for a key the log admitted then, in the log's groups then | `leaf-unlogged-key`, `leaf-removed-key`, `renew-old-groups` |
| `InBound` | every leaf's groups are within the issuer's bound | `leaf-outside-bound` |
| `StatusWithItsCRL` | each status's CRL lists every leaf the log at the status no longer backs | `move-keeps-old-cert`, `removal-not-listed`, `status-before-crl`, `append-over-stop` |
| `StatusSaysTheLog` | a status shows each key in the log's groups, and every leaf it does not list as revoked is in the groups it shows | `order-past-log`, `issue-while-apart` |

Witnesses (each violated): `W_Moved` (a leaf in other groups than the
first), `W_Removed` (a status whose CRL lists a removed key's leaf),
`W_StaleRefused` (an entry signed on a head the log moved past),
`W_Stopped` (a status signed after a move the records had not followed).
`GroupIssuer.cfg` (one key, two groups and one outside the bound, three
entries, three leaves, two CRLs, two statuses): 641,022 states, 4 s,
every invariant, every mutant caught, every witness reached, `-coverage 1`
every action but `Order` (`scripts/spec-onegroup.sh ci`, `make spec-onegroup-ci`, in
`make ci`). Previously the model's moves were the root's orders the
issuer applied (`MovedOnlyAsked`, `AppliedOnce`); the order path's Go and
its trace (`TraceGroupIssuer.tla`, below) stay for an organisation that has
no member log.

## Environment assumptions

| assumption | relied on by | source |
|---|---|---|
| a log entry's signature is unforgeable and binds its `prev` (the head it was signed on) | `SignEntry`, `LogOnlySigned` | `spec/proverif/rootheld.pv`; `client/orglog` `Sign`, `Parse` |
| the issuer applies acts one at a time, each logged before it takes effect | every action | `Issuer.commit` (one lock), `spec/orgmove/OrgMove.tla` |
| a peer refuses a serial its CRL lists and a lapsed CRL | `StatusWithItsCRL` means a session refused | `client/orgid` `Verifier.Check`, `spec/enrol/Enrol.tla` |

## Code map

| spec | code |
|---|---|
| SignEntry, AppendEntry | org/orgpki/memberlog.go (`AppendLog`, `EnrolByLog`, `SignLogEntry`), org/orgenrol/memberlog.go (`Append`, `SendLog`, `JoinByCode`), org/orgenrol/issuer.go (`decide`: a log request, the member log's mailbox) |
| Issue, CRL (the log's moves and removals) | org/orgpki/memberlog.go (`logGate`, `applyLogged`), org/orgpki/issuer.go (`issueEntry`) |
| Follow | org/orgpki/memberlog.go (`FollowLog`, `applyLogged`, `LogGaps`), org/orgenrol/issuer.go (`maintain`) |
| the order path (an organisation with no member log) | org/orgpki/order.go (`MoveOrder`, `ApplyOrder`, `applyMove`), org/orgenrol/order.go (`SendOrder`) |
| Renew, CRL, Sign | org/orgpki/issuer.go (`apply` regrouped, `rebind`, `CRL`), org/orgpki/status.go (`SignedStatus`), org/orgmachine/orgmachine.go (`RenewDue`) |
| TraceGroupIssuer.tla | org/orgpki/trace_on.go (`groupLine`, `groupStatusLine`) |

The writer of a move, and of a removal the owner approves, is the command
line (`nfltr machines move`, `nfltr access approve`), in one place.

## Traces

With `-tags enroltrace` and `GROUPTRACE=<dir>` the issuer writes one JSON
line per step under its lock (`issue`, `move`, `crl`, `sign`);
`TraceGroupIssuer.tla` reads each test's lines in order and checks
`IssueInMap`, `AppliedOnce`, `CRLListsMoved` and `StatusWithItsCRL` as far
as they show them (a step that maps to no action fails `Conforms`).
`scripts/spec-onegroup.sh traces` runs every test of `org/orgpki` and
`org/orgenrol` (nightly, `make spec-traces`); `mtraces` the move tests
alone (seconds, in `ci`). Each `traces/<Invariant>-*.ndjson` is a mutant's
trace its invariant rejects (`fixtures`).

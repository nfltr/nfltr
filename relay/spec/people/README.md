# The people layer in TLA+ (2026-11-25; the code: org/orgpki people.go)

A person (someone who signs in with the organisation's OIDC provider)
joins through an invite, owns machines, has a role (owner, admin,
member) and is offboarded in one act that ends every credential of every
machine they own; one machine's revoke (a lost laptop) ends every
credential of that machine the same way. Authority stays with the organisation: the owner is the
root holder, an admin is someone the owner's invite or role change made
one, the issuer's log is the roster and the audit. The IdP only
authenticates a sign-in and the relay only carries; who can forge or
replay what is `spec/proverif/people.pv`. `People.tla` is the design, checked before any code (`make spec-people-ci`).

It extends, by their guarantees: `spec/appenrol/AppEnrol.tla` (a person's
sign-in enrolment, `RevokeUser`: here `Join` and the certificate half of
`Offboard`), `spec/enrol/Enrol.tla` (`RevocationBound`: a verifier ends a
revoked machine's sessions by the CRL's NextUpdate, fail closed: here
`Reach` and `Tick`), `spec/enrol/RevokePush.tla` (the push that usually
delivers it in seconds), the relay server's `MachineAuth.tla` (the relay
credential's revoke) and the relay server's `PersonEnrol.tla` (the relay
applying the issuer's signed status: here `Applies` and `RelayCut`). Groups are the certificate's
(the relay mirrors the signed map): a revoked machine
leaves every group, so groups add no state here.

## Invariants

| property | means | mutant that breaks it |
|---|---|---|
| AuthorizedActs | every act in the log was one its actor's role allowed: the owner anything, an admin invites, offboards and cancels the invites of members only | `admin-invites-admin`, `admin-changes-role`, `admin-offboards-admin`, `admin-cancels-admin` |
| AdminsByOwner | every admin was made one by an owner's invite or role change | `role-from-request` (the join takes the role from the request), `role-unlogged` |
| JoinNeedsInvite | no person without an open invite: a sign-in alone enrols no one | `idp-alone-enrols` |
| NoOrphan | a machine of a removed person holds no live credential (certificate, relay credential, address) | `offboard-misses-machine`, `code-outlives-offboard` (a machine code made before the offboard redeemed after it), `append-stale` (the issuer appends a redeem signed before the person's removal after it, reordering the removal before the join) |
| ReachBound | Bound after an offboard or a machine's revoke: no session of the machine, its relay credential revoked, its addresses ended | `relay-not-filed`, `no-fail-closed` (a verifier keeps admitting on a lapsed CRL), `relay-persons-only` (the relay applies only removed persons' person rows: a code's machine, or one machine revoked, keeps its relay credential; the earlier relay), `relay-ids-only` (a joined device revoked alone is missed), `revoke-no-cut` (the credential deleted, the open link left: its sessions and addresses stay) |
| RevokedNoLive | a revoked machine's certificate and relay credential are both ended in the one act | `revoke-relay-only` (`nfltr machines revoke` previously: the account machine deleted, the organisation certificate live) |
| NoGrantOfRemoved | no grant in force is held or was approved by a removed person | `removal-keeps-grants`, `removal-keeps-approvals` |
| CancelledNeverRedeemed | a cancelled invite is never redeemed: its person joins only by a new invite | `cancel-ignored` (the join takes a cancelled invite) |
| AuditComplete | the log names every join, machine, offboard and role | `offboard-unlogged` |
| OwnerStays | the owner is never offboarded (the owner leaves by moving the root: `spec/orgmove`) | none: no action removes the owner |
| LoggedCertified | a machine the member log names was certified: a refused enrolment leaves no member without a certificate (a code in groups outside the issuer's certificate is refused before its redeem is appended) | `append-before-policy` (the redeem appended, the code spent and the name taken, then the leaf refused: relay org v0.14.1 and before, found 2026-12-13 on a Windows laptop) |
| RemovedStaysOut (action property) | a removed person stays removed: another address is another person | `rejoin-old-invite` |
| RejoinKeepsRole (action property) | a person in the organisation who joins by a second invite (their only machine was lost) keeps the role they have: no invite and no request changes it | `rejoin-takes-invite-role` |
| ReinviteNeedsNoMachine (action property) | a person is invited again only while no machine of theirs can sign: one who holds a machine adds the next one with it | `reinvite-with-machine` |

Witnesses (each must be violated, the state reachable): `WitnessJoined`,
`WitnessAdminActs`, `WitnessSecondMachine`, `WitnessRoleChanged`,
`WitnessWindow` (the residual the bound states: a removed person's
session still open before the CRL reaches its verifier),
`WitnessOffboardReached`, `WitnessLostLaptop` (one machine of a person
still in the organisation revoked at the relay, its address ended),
`WitnessGranted`, `WitnessStale` (a join or redeem signed on a head the log moved past), `WitnessReinvited` (an invite cancelled, the person
invited again and joined), `WitnessBack` (a person whose only machine was
revoked joined again by a new invite). `-coverage 1` shows every action taken.

Results (2026-12-28, a person with no machine left comes back by a new invite): 5,574,078 distinct states, every invariant and action property holds; all 24 mutants caught; all 11 witnesses reached; every action taken. The second invite is modelled of a person with no grant, at time 0 and with nothing pending, which keeps the state small: none of these is read by the rule. (2026-11-30, the issuer as the member log's sequencer: joins and redeems signed on a head and appended by compare-and-set): 1,753,806 distinct states, every invariant holds; all 21 mutants caught (new: `append-stale`); all 10 witnesses reached; every action taken. (2026-11-29, the cancel added): 1,682,148 distinct
states, every invariant holds; all 20 mutants caught; all 9 witnesses
reached; every action taken. (2026-11-28, `People.cfg`: owner and two people,
two machines, MaxTime 2, Bound 1): 211,326 distinct states, every
invariant holds; all 18 mutants caught; all 8 witnesses reached; every
action taken. (2026-11-25: 245,346 states, 12 mutants, before the relay's
apply, the one-machine revoke and the grants were modelled.)

## Actions (`People.tla`)

| action | who |
|---|---|
| Invite | an owner (any role) or an admin (member) invites a new person, or one in the organisation with no live machine left (`Back`), who keeps their role |
| Cancel | the owner, or an admin for a member's invite, cancels a person's open invite: void, its join refused, the person can be invited again (one cancel a run, the state small) |
| SignJoin | the person's device signs in and signs a `join` entry with the invite's one-shot key on the log head it holds |
| AppendJoin | the issuer, the member log's sequencer, appends the join only with the person's sign-in (`EnrolSignIn`; a join entry alone is refused, `ErrJoinNeedsSignIn`), only by an invite the roster holds open, proved in the request (`checkInvite`: what the log holds alone joins no one, for a removal finds a person by the roster), and on the head it was signed on (`orglog.Log.Append`'s compare-and-set): a person with the invite's role (one who comes back: with the role they have), its first machine |
| Mint, SignRedeem | a person makes a machine code, in groups the issuer issues or not (`wide`: an nfltr before machines add checked them, or a hand-made code); a new machine signs a `redeem` entry with the code's key on the head it holds, valid only while the code's person is active |
| AppendRedeem | the issuer appends the redeem on its head and certifies the machine, only by a code in the groups it issues |
| RefuseRedeem | the issuer refuses a redeem by a code in groups outside its certificate before appending it: nothing changes, the code stays unspent |
| Stale | the issuer refuses an entry signed on another head (`orglog.ErrStale`, with the newer entries): the device catches up and signs again, or may no longer |
| Serve, Open | a machine serves an nf1 address through the relay; a verifier admits a session of a machine |
| Approve | an approver grants a holder access (Grant.tla, abstracted to the pair) |
| ChangeRole | the owner (the root's approval) makes a member an admin or back |
| Offboard | an owner or admin: the person removed, every machine's certificate listed and revoked in the status, the relay applying it (`RelayCut`), their grants held and approved revoked, one log line; somebody the member log holds and the roster does not (an older issuer took their join without its invite's proof) is removed the same way (`loggedOnly`) |
| RevokeOne | the owner revokes one machine (`nfltr machines revoke` on the issuer's machine): its certificate listed and revoked in the status, the relay applying it |
| RelayCut (in Offboard, RevokeOne) | the relay applies the status: the credential revoked, the machine's link cut (its sessions through the relay and the addresses it served end) |
| Reach | the CRL push reaches the verifiers (a session over a direct path ends here or at Tick) |
| Tick | time passes; a verifier whose CRL lapsed refuses (fail closed) |

## Environment assumptions

| assumption | source |
|---|---|
| the issuer's log is a single writer: an offboard and a redemption are ordered | org/orgissuer (one log, one lock); `spec/orgmove/OrgHolds.tla` |
| the member log's entries are signed over their `prev` (the head); the issuer appends one only on that head, so a pending join or redeem is independent of acts that append nothing (Mint, Serve, Open, Approve, Reach, Tick wait while one is pending: the state stays small) | relay `client/orglog` `Log.Append`; `spec/rootheld/MemberLog.tla` `StaleSign`, `Append1` |
| a verifier ends a session by the CRL's NextUpdate when no newer CRL arrives (fail closed) | `spec/enrol/Enrol.tla` RevocationBound, RFC 5280 §5.1.2.5 |
| the issuer serves (`nfltr org serve`): it puts its signed status at once on a change (the directory's notice), and the relay carries each put to the accounts service as it keeps it, so the relay's apply happens within the bound; the apply itself is code (the relay server `PersonEnrol.tla`), modelled in `RelayCut` | `org/orgenrol` `watchDir`, `putStatus`; the relay server `org_status_people.go`; `spec/enrol/RevokePush.tla` |
| the relay routes an nf1 open only to a live agent record; a revoked machine's cut ends its record, so the addresses it served end with it | relay-core `core/directory` (the nf1 index pruned with the record);  |
| the IdP authenticates; its compromise is `people.pv`'s | OpenID Connect Core 1.0 |
| a bearer address copied to a third party, or its key copied to a machine outside the organisation, is out of scope: nothing ends a copy (the offboard says so) | `cap_address.pv` |

## The code

`org/orgpki/people.go`: the roster is the issuer's log. An invite line
(`invite`: person, role, the invite's public key as its id, expiry 7
days, the actor and its role), the join (the `issued` line of a sign-in
naming the invite and its role), `role` lines, the removal (a `revoked`
line naming the person, the actor, the person's role and `filed`: each
machine's name and relay machine id, whose relay revoke and address
rotation it files). The owner's acts are the root's signature, an
admin's the key of one of the admin's machines' certificates, its role
read from the log at each request (`ApplyPeople`, carried as
`Request.People`). A sign-in enrols a new key only with an invite
(`SignInRequest.Invite`, `ProveInvite`): the invite is an Ed25519 key's
seed the inviter made, the log holds its public key, the device signs its
two keys with it (people.pv `BIND:people.invite`). The domain rules of
Domain rules (a sign-in rule's email domains enrolling anyone of a domain) are
gone (invites only). Go mutants per model
mutant: `org/orgpki/testdata/mutants.txt` "The people layer" (19; the
unlogged mutants cannot be planted: an act takes effect only by its log
line, `commit`).

## Traces

`scripts/spec-people.sh traces` (in `make spec-traces`, nightly): every
test of `org/orgpki` and `org/orgenrol` built `-tags enroltrace` with
`PEOPLETRACE=<dir>` writes the people lines of each issuer's log as it
commits them (`org/orgpki/trace_on.go` `peopleTrace`: invite, join, add,
role, remove, revoke), each trace checked by `TracePeople.tla`: every
line is one People.tla's rules allow after the lines before it; a wrong
line a model mutant names is reported by that mutant's property, any
other by `Conforms`. A rejected fixture per property in `traces/`
(`<Property>-*.ndjson`, in `make spec-people-ci`).

## Code map

| spec | code |
|---|---|
| People.tla, TracePeople.tla | org/orgpki/people.go, org/orgpki/signin.go, org/orgpki/trace_on.go |
| People.tla SignJoin, AppendJoin, SignRedeem, AppendRedeem, RefuseRedeem, Stale | org/orgpki/memberlog.go (`AppendLog`, `EnrolByLog`, `joinEntry`), org/orgpki/signin.go (`EnrolSignIn`'s join entry), org/orgenrol/memberlog.go (`JoinByCode`, `joinEntry`), org/orgenrol/machine.go (`JoinSignIn`) |
| People.tla Back, RejoinKeepsRole, ReinviteNeedsNoMachine | org/orgpki/people.go (`comesBack`, `liveName`, `joinRole`, `checkInvite`) |
| People.tla Cancel, CancelledNeverRedeemed | org/orgpki/people.go (`PeopleCancel`, `cancelInvite`, the `invite-void` line `ActInviteVoid`, `checkInvite`'s void case), org/orgpki/issuer.go (its replay) |
| People.tla Offboard (the grants) | org/orgpki/grant.go (`revokeOf`, `revokeApprovedBy`), org/orgpki/issuer.go (the removal's replay) |

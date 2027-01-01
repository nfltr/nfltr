# A join code that names what the machine may become

A join code admits a machine to an organisation. Before this model the
code fixed the machine's person and groups, the machine picked its own
name, and what the machine might do followed its person. So a code made
on the owner's machine yielded a machine that administers the
organisation's relay account, whatever the code was for. This model is
the rule by which a code names exactly what its machine may become, so
that a code that leaks, or one handed to a contractor or a CI system,
yields no more. The same rule holds for a machine that is in the log by no
code: it may do what the entry that added it names. The member log's rule is `client/orglog`
(`codescope.go`, `State.apply`, `Log.Append`); "Code map" below lists
the rest.

## Where a machine's groups and authority were decided before

| what | decided by | signed by | checked by |
|---|---|---|---|
| groups | the `code` entry of the member log (`client/orglog` `Code.Groups`; `State.apply`, `addMachine`) | the code's maker: the root, an admin key, or a member's machine within its own groups | every member replaying the log; the issuer before it appends (`org/orgpki` `EnrolByLog`, inside its own certificate's groups, which the root signed); a serving machine compares the leaf with the log (`client/orgid` `Verifier`, `ErrLogDisagrees`) |
| person | the `code` entry (`Code.Person`); nfltr always writes the maker's own person | the maker | as groups |
| name | the joining machine, in its `redeem` entry; the name in the code's text is signed by no one | the code's one-shot key | name free, name not revoked |
| the relay's admin tasks | the machine's person: the owner, or a person the signed status names admin (the relay server's `orgpeople.Admin`); the leaf names the person (`org/orgpki` `logGate`, `ownerMade`) | the issuer (leaf, status) | the relay |
| approving access | the machine's person is an approver the root named for the service (`approvers` entry), or its key is an admin key the root delegated (`client/orgid` `ApprovesAny`) | the root | the serving machine (`checkGrant`) |
| making further codes | any member machine, for its own person, within its own groups (`State.apply`, `OpCode`) | that machine | every member |
| uses, life | one use; any life the entry names; only the issuer's clock ends it (`orglog.Log.Append`) | the maker | the issuer |
| cancel | no entry: `nfltr machines cancel` redeems the code with a throwaway key | - | - |

What followed from it, each a planted mutant below (the code before):

- A code the root or an owner's machine made enrols an owner's machine:
  an admin of the relay account (`may-follows-person`,
  `act-follows-person`). That machine can make further codes for the
  owner's person.
- Whoever holds a code joins under any free name (`name-from-request`).
- The codes of a removed machine, an undelegated admin or a rotated root
  go on enrolling until they expire (`maker-gone-ignored`).
- An issuer restored from a backup voids its tokens, not the member log's
  codes (`restore-keeps-codes`).
- No listing says which code enrolled a machine (`code-unrecorded`).

## Design

**What a code carries, and who signs it.** The `code` entry of the member
log names a scope beside the one-shot key and the person: the machine
names the code may take (exact names, or a prefix ending in `*`), the
groups the machine gets, what the machine may do for its person (`may`:
any of `approve`, `admin`, `enrol`, `manage-own`; none by default), how many machines
it enrols (one by default) and when it ends. The maker signs it: the
root, or a member's key. The code's id is its entry's id. The text a
person carries to the new machine holds the organisation's id and the
one-shot key's seed; the name in it is a hint for the prompt and is
believed by no one.

**What a maker may name.** The root: anything. Any other maker: its own
person only, groups it is in itself (an admin key the root delegated:
any group the issuer issues, as today), and powers its own entry holds,
`enrol` among them or it makes no code at all. A maker hands on at most
what it holds.

**A machine holds a power only if an entry names it**, signed by the root
or by a holder of that power (or its key is an admin key the root
delegated). Absent is none, on every path into the log (`Machine.May`):

| path | the powers named by | signed by |
|---|---|---|
| `code`, `redeem` | the code's `may` | the root; an admin or a member's machine, for its own person, at most what it holds |
| `machine-add` | its `may` | the root; an admin, for its own person only |
| `invite`, `join` | the invite's `may` (`nfltr people invite` names all four: it is the person's own machine) | as a `machine-add` |
| `pair` | nothing: the act the phone signs names none | - |
| `delegate` | the key is an admin key: its codes and removals count as the root's delegation; its certificate still names only what its entry does | the root |

`may` is left out when it is empty, so a `machine-add` or an `invite` from
before it existed keeps its bytes, id and signature, and reads as naming
none. Until this rule it gave all four powers when the root had signed it,
so any server a `machine-add` had put in the log could make a code for an
admin, though no entry said it might (`absent-is-all`). An admin names no power for another person's
machine, else it could file a machine that approves or enrols as that
person.

**What is checked at enrolment, and by whom.** The joining machine signs
a `redeem` entry with the one-shot key over its own key and name, as
today. The log's rule takes it only when: the name is one the code
names; the code has a use left on this chain; no cancel of the code was
seen; the maker is still a key of the log, not removed, undelegated or
rotated out; and the maker's own groups and powers still cover the
scope. The machine's entry then holds the code's groups and powers and
the code's id. Every member replays this rule, so an issuer or a relay
that forges cannot widen a code (`spec/proverif/codescope.pv`). The
issuer, as the log's sequencer, applies the same rule first and adds
what only it can hold: the code's life (no verifier reads a clock; a
life longer than the maximum is refused when the code entry is
appended), and the void after a restore. It certifies the machine only
after the entry is appended, with the entry's name, groups and powers.
The same key asking again is answered again and spends no use.

**What a machine may do.** A machine does for its person what its entry
names and its person may still do, never more: the relay takes an admin
task only from a machine whose leaf names `admin` and whose person is
the owner or an admin; a serving machine takes an approval only from a
machine whose entry names `approve` and whose person is a named
approver; the log takes a code only from a machine whose entry names
`enrol`; and it takes the removal of another machine of the same person
only from a machine whose entry names `manage-own` or `admin` (a machine
removes itself with no power; the root and an admin key remove any
machine). The entry is the log's, not the certificate's: a certificate
that names no power, an older issuer's included, gives none, and one that
claims a power the entry lacks is refused. An admin key is still the root's own delegation of one key and
no code makes one. A rule that infers a machine's power from who made it
(the root's own code approves, a machine's code does not) is replaced by
the power the code names.

**Stopping a code.** A `code-cancel` entry names the code's id; the
maker, the root or an admin key signs it. Like a removal it takes effect
from any valid entry seen, on any branch. It replaces the throwaway
redeem, which would spend one use of several. Removing the maker (its
machine removed, its admin key undelegated, the root rotated out) stops
its codes the same way. Machines already enrolled stay, and are listed
with their code so the owner can review and remove them.

**Restart and restore.** The uses spent are the redeem entries on the
log, read back at every start; nothing is counted in memory. An issuer
restored from a backup may lack redeems and cancels the lost issuer
took, so it voids every code its log holds, in its own log, before it
serves; a code made after the restore works.

**A second kind of credential.** The scope and its rules do not depend
on how the request proves itself. The entry keeps them apart: the policy
(person, names, groups, `may`, uses, end) and the credential that may
use it (today `key`: the one-shot key). A workload's identity can name
the same policy later: an OIDC issuer and a subject pattern (cluster,
namespace, service account) in place of the key, the policy's id as the
token's audience, the name taken from a claim and held to the policy's
names. Everything this model checks then holds unchanged; only the
binding of the request to the credential is new (`cs.redeem` in the
ProVerif model, and the token replay rule of the relay server's
`WorkloadEnrol.tla`).

## Failure model

| failure | what it can do | what it cannot |
|---|---|---|
| a code leaks | enrol machines of the attacker inside the scope, while uses and life last and until it is cancelled; they are listed under the code | another name, group or power; more machines than the count; anything after the cancel or the maker's removal |
| the relay replays or withholds a request or an answer | delay a join; make a machine ask again | spend a use by a replay; enrol a second key; enrol after the code's end by holding a request back |
| the issuer restarts | nothing | forget a use or a void |
| the issuer is restored from a backup | lose the newest redeems and cancels: those machines join again with a new code | enrol by a code made before the restore |
| a maker is removed or loses a group or a power | - | enrol by its codes after that; keep handing on what it no longer holds |
| a maker's sign-in ends (it may not sign in again, or is away longer than a renewal waits) while the log still names its key | leave; what it signed before stays, its machines too | sign a code or an add; enrol by its codes, until it signs in again |
| a maker turns hostile before it is removed | codes inside its own groups and powers, for its own person | more than it holds; another person |
| the issuer forges (not in this model: `codescope.pv`) | with a leaked code, enrol inside the scope past the code's life, and a second machine on a fork | name, groups or powers outside the scope |

### A log that begins before this rule

An organisation made before a `code` entry named names has such entries at
the start of its log. They are history: every member replays the log from
its first entry, so each must read them as they were taken then, or the
machines they enrolled would be gone, the removed ones back, and every
later entry off the chain. They are no way in: nothing new is taken by
them. In the model they are what `Init` may hold (`Old`, `OldKeys`,
`OldCode`; `CodeScopeOld.cfg`), and no action makes one:

- Such an entry is a code of one use, for any name, that named no power,
  under the rule its log was written by: the root, an admin, or a machine
  of the person inside its own groups. Its machine stays a member and holds
  nothing (`NamedOnly`, mutant `old-code-gives-powers`); so does one a
  `machine-add` or an invite of before added
  (`TestOldFormsGiveAnAddedMachineNothingToWrite`).
- **No machine joins by it any more** (`NoOldUse`, mutant
  `old-code-enrols`): the sequencer refuses its redeem and the joining
  machine is told before it signs, both with the command that makes a new
  code (`CodeOld`: `State.stopped`, `CheckRedeem`, `Log.Append`). The
  sequencer appends no such code either.
- Its redeem in the chain stays read, also after its maker is gone or after
  a code that names names: an issuer of before took it then.
- No such code entry counts after a code that names names on the same
  chain: the history ends there. `nfltr org init` writes one in every log
  it begins, so a log of today has no such history.
- Such a log may also hold a removal that a machine of no power signed for
  another machine of its person, which the rule before took from any of
  them (`Remove`, mutant `remove-follows-person`). It is read on the log's
  own chain, before any code that names names, so the removed machine stays
  removed; the sequencer appends none, and on any other branch it denies
  nothing. `RemovesWithinCode` holds for every removal made since.
  One test per limit: `TestOldRemovalEndsAtTheFirstNewCode`,
  `TestOldRemovalOnAnotherBranchDeniesNothing`,
  `TestOldRemovalFromAPeerDeniesNothing`, `TestOldRemovalIsNotSequenced`.
- Its line, signed bytes and id are the bytes received. An absent, a null
  and an empty names field are three entries with three ids.

A reader cannot tell when an entry was written, so a log that holds no code
that names names yet still reads such an entry as its next one. The issuer
appends none, so only a relay that hands out entries the issuer never took
could show it one, and it would give no power.

Code and tests: `client/orglog/codescope.go` (OLD ENTRIES),
`client/orglog/oldcode_test.go`, `TestAnOldCodeEnrolsNoMachine`
(`org/orgpki`), Go mutants `old-code-*`, `old-remove-*`. The whole path on
an organisation the old nfltr made, or on copies of one's machines: nfltr's
a rehearsal on an old organisation.

## Actions (`CodeScope.tla`)

| Action | who | code |
|---|---|---|
| `AddMachine` | the root or an admin key admits a machine by no code | a `machine-add` or an `invite` entry (`State.checkMay`, `addMachine`); `nfltr people invite` |
| `MakeCode` | the root or another maker signs a code entry | `nfltr machines add`, `nfltr org token`; the log's rule for a `code` entry (`client/orglog` `State.apply`, `authority.within`; its life `checkCodeLife` in `Log.Append`) |
| `Redeem` | any holder of the code asks to join with a key and a name; the log takes the redeem, the issuer certifies | `nfltr join`; the log's rule for a `redeem` entry (`State.checkRedeem`, `covers`; a stop held on any branch: `Log.Append`); the issuer's enrolment by a log entry |
| `Retry` | a machine the code enrolled asks again | the same enrolment, answered again (`org/orgpki` `enrolledBy`: nothing appended) |
| `Cancel` | the maker, the root or an admin key | a `code-cancel` entry (`OpCodeCancel`; on any branch: `Log.removeEverywhere`); `nfltr machines cancel` |
| `Unmake` | the root removes a maker; a rotation replaces the root | `machine-remove`, `undelegate`, `rotate` |
| `EndSignIn` | a maker's certificate can be renewed no more (a sign-in puts back a state reached without it, so it is no action) | the issuer appends nothing such a key signs but its own leaving (`org/orgpki` `endedSigner`, before `Log.Append`) |
| `Demote` | a maker loses a group or a power | `machine-move`; a person's role change |
| `Use` | a machine approves, administers or makes a code | the serving machine's approval check (`client/orgid` `ApproverOf`: the entry names `approve`), the relay's admin check (the leaf's powers, `orgid.MayOf`), the log's rule for a `code` entry |
| `Remove` | a machine removes itself or another machine of its person | a `machine-remove` entry under a machine's own key (`State.checkRemove`); `nfltr machines revoke` |
| `Restart` | the issuer's process starts again | the log read back (the uses: the member log's redeems; the void: the issuer's own restored line) |
| `Restore` | the issuer is restored from a backup | `nfltr org move send --restored` (`org/orgpki` `Restore`: the restored line's `LogN`; `voidCode`) |
| `Tick` | the issuer's clock | - |

## Invariants, mutants and the test that fails

| invariant | means | mutants (`mutants.txt`) | the code round's failing test |
|---|---|---|---|
| `ScopeOnly` | a machine never gets a name, a group or a power its code did not name | `name-from-request` (today), `groups-from-request`, `may-follows-person` (today) | a redeem under a name outside the code's names is refused; the leaf and the entry of an owner's code without `admin` name no power |
| `NamedOnly` | a machine holds a power only if the entry that admitted it names it: a machine-add or an invite that says nothing of powers gives none, the root's too | `absent-is-all` (before: the root's gave all), `old-code-gives-powers` | a machine the root added with no `may` signs a code and a sibling's removal: the issuer refuses both and its certificate names no power |
| `ActsWithinCode` | no machine does what its code (or the entry that added it) did not name, whatever its person may do | `act-follows-person` (today), `absent-is-all` | the owner's machine without `admin` gets the relay's 403; an approver's machine without `approve` signs an approval the serving machine refuses; a machine without `enrol` signs a code the log refuses |
| `RemovesWithinCode` | a machine removes another machine only of its own person and only when its code named `manage-own` or `admin`; with no power it removes itself alone | `remove-follows-person` (before: any machine of the person), `remove-by-certificate`, `remove-any-person`, `absent-is-all` | a machine whose code named no power signs the removal of its maker's machine: refused, on the chain and on a branch; the same machine removes itself; one whose code named `manage-own` removes a sibling and no other person's machine |
| `NoWideCode` | the log holds no code, machine-add or invite naming more than its maker held, which is nothing once its sign-in ended | `make-unchecked`, `add-unchecked`, `ended-maker-signs` (before) | an admin's machine-add naming a power for another person is refused; a member's code naming a group or power it lacks, or another person, is refused |
| `NoEscalation` | no machine is enrolled by a code its maker's authority did not cover at that moment | `no-attenuation`, `check-at-make-only` | make a code, move the maker out of the group, redeem: refused |
| `UseBound` | a code enrols at most its count, over restarts and a restore | `count-ignored`, `uses-in-memory`, `restore-keeps-codes` (today), `void-in-memory` | the count plus one is refused; again after the issuer reopens its directory; a redeem after a restore is refused, also after a further restart |
| `NoLateUse` | no machine is enrolled past its code's life | `no-expiry` | a redeem at the end is refused; a code entry with a life over the maximum is refused |
| `NoUseAfterStop` | no machine is enrolled after its code's cancel, its maker's removal or the end of its maker's sign-in | `ended-makers-code` (before), `cancel-ignored`, `cancel-one-use` (today's cancel on a code of two uses), `maker-gone-ignored` (today), `restore-keeps-codes` | cancel a code of two uses after one, redeem: refused; remove the maker's machine, undelegate it, rotate the root, redeem: refused each time; a cancel on a losing branch still refuses |
| `NoOldUse` | a code from before codes named names enrols no machine beside the one it had | `old-code-enrols` | a redeem by an unused old code: refused by the sequencer and before the joining machine signs, with the next command; the machine it enrolled back then stays |
| `RetryIsFree` | the uses spent are the machines enrolled: a join run again costs none | `count-requests` | a join whose answer was lost, run again on a code with no use left, is answered |
| `Listed` | every machine in the log names the code that enrolled it, as certified; until a restore, every certificate's machine is in the log under its code | `code-unrecorded` (today), `leaf-without-entry` | `nfltr machines list` shows each machine's code; `nfltr machines codes` shows each code's machines |

Witnesses (each reached): `WitnessJoined`, `WitnessTwoUses`,
`WitnessUsedUp`, `WitnessExpiredUnused`, `WitnessCancelledKeepsMachines`
(a cancelled code's earlier machine still listed), `WitnessMakerGoneListed`,
`WitnessEndedKeepsMachines` (the same after the maker's sign-in ended),
`WitnessRestoreLost` (a certified machine the restore lost),
`WitnessActed`, `WitnessSubCode` (a machine enrolled by a code that is not
the root's), `WitnessOutgrown` (a code its maker no longer covers),
`WitnessOwnersServer` (the owner's code enrols a machine that is no
admin), `WitnessNewCodeAfterRestore` (`CodeScopeTwo.cfg`),
`WitnessRemovedSibling` and `WitnessLeft` (a machine of no power removes
itself; `CodeScopeOwn.cfg`), `WitnessAddedActs` and `WitnessAddedLeft` (a
machine added by no code uses a power its entry names; one of no power
leaves; `CodeScopeAdd.cfg`), `WitnessOldBesideNew` and `WitnessOldLeft` (a
machine an old code enrolled is a member beside one of today's code, and
leaves by its own key; `CodeScopeOld.cfg`).

## Results

`CodeScope.cfg` (one code of up to two uses, two machine keys, two
names, two groups, one tick): 5,723,392 distinct states, 13 min 48 s with
two workers on a busy machine. `CodeScopeTwo.cfg` (two codes of one use, one name):
1,012,160 states. `CodeScopeOwn.cfg` (removals: two codes of two
makers, `manage-own`, bounded by `OwnBound`): 677,764 states.
`CodeScopeAdd.cfg` (two machines added by no code, beside a code of one
use): 150,506 states, 19 s with two workers. `CodeScopeOld.cfg` (an old
code, unused or with its one machine, beside a code of today): 1,088,960
states. All 31
mutant lines caught, none deeper than 6 states; all 19 witnesses reached; `-coverage 1` every action
(`Restart` and `Retry` change nothing in the design: mutants
`uses-in-memory` and `count-requests` show them taken). The whole of
`scripts/spec-codescope.sh ci` (`make spec-codescope-ci`) took 4 min
22 s with four workers before `CodeScopeAdd.cfg` and its six runs, and before
`EndSignIn`, which doubles most configs' states. Nightly (`scripts/spec-codescope.sh full`):
`CodeScopeFull.cfg` (approving and administering as two powers, two
ticks: 4,967,616 states, 4 min 49 s) and `CodeScopeThree.cfg`
(three keys and names, a code of up to three uses: 8,520,320 states,
5 min 42 s), both with nothing explored past a removal (`RemovalLast`).

Not modelled: the member log's own rules (who signs what, forks, the
checkpoint: `spec/rootheld/MemberLog.tla`); the join over the relay's
mailboxes (`spec/enrol/Join.tla`); a person's removal
(`spec/people/People.tla`); how long a demotion takes to reach the relay
(the relay server's `MachineAdmin.tla`); codes for another person than
the maker's (the root's only; the same rule with the person's powers);
one clock for all.

## Who signed what (ProVerif)

`spec/proverif/codescope.pv` (`make spec-proverif`) holds what this
model takes as given: the scope a machine is admitted under is the one
the root signed, or one a member signed inside what the root gave that
member, and a code that did not leak enrols only the key its holder
asked for. The attacker owns the relay, holds two leaked codes and, in a
second phase, the issuer's key and a maker's key.

| # | query | mutants that break it |
|---|---|---|
| 1 | a machine is admitted only with groups and powers the root signed into a code or into its maker's own entry | `leaf-vouches` (the leaf believed without the log), `maker-unchecked` (a code entry under any key), `no-attenuation` (a member's code not held to its own entry) |
| 2 | by the root's code, only under the name, groups and powers that entry names | `name-unsigned` (today: the name is the redeem's alone), `maker-unchecked` |
| 3 | by a code that did not leak, only the key its holder asked for | `key-unbound` (the redeem does not cover the key), `code-in-clear` (the code travels in the request) |
| 4 | the honest issuer signs a leaf only with such groups and powers | `issuer-request-groups`, `maker-unchecked` |
| 5 | the relay does not learn a code it carries a join for | `code-in-clear` |
| 6-8 | witnesses: the code's machine admitted; the attacker's key admitted by a leaked code inside its scope; the issuer's leaf for a leaked code | - |

Under `issuer-request-groups` query 1 still holds: a serving machine
refuses a leaf the log does not back.

## What the user sees (for the code round)

- `nfltr machines add NAME` makes a code for that one name, one machine,
  15 minutes, no power, and says so: "web-3 joins group web: it uses
  and serves what your access rules allow. It has no admin powers; --may
  admin gives them." `--may`,
  `--uses`, `--ttl` and a name ending in `*` widen it; each asks one
  confirmation that names what is handed on, and is refused without a
  terminal unless `--yes` is given. A scope the maker does not hold is
  refused before anything is signed, naming the group or power.
- `nfltr join` prints what the code makes of this machine, read from the
  signed entry, before it signs anything; a name outside the code's
  names is refused there with the names that would work.
- `nfltr machines codes` lists the open codes: id, maker, scope, uses
  left, end. `nfltr machines list` shows each machine's code and powers.
  `nfltr machines cancel CODE-ID` cancels by id, from the maker's or an
  admin's machine, with no code text needed.
- Every refusal names one command: the scope outside the maker's, the
  count spent, the code ended, cancelled, void after a restore, the
  maker removed.
- Deleted: the throwaway redeem of `nfltr machines cancel`; the name in
  the code's text as anything but a hint; the `--review` claims of a
  machine code that nothing verified (the signed entry is read instead);
  the demo's detour of enrolling the serving machine under a person who
  is no admin.

## Dogfood

The first user is the access demo: its
serving machine joins with the owner's code, is refused adding a machine
and approves nothing, with no person made for it (the demo's relay is
the owner's own and serves no admin task; the hosted relay's refusal has
its own test there). The second is the project's own build
hosts: one code for `ci-*`, group `ci`, no power, a day, used by each
host as it starts.

## Prior art

| mechanism | prior art |
|---|---|
| a pre-authorised join credential naming groups, a count and an end | Kubernetes bootstrap tokens (usages, extra groups, expiration); Tailscale auth keys (reusable, tags, expiry); HashiCorp Vault AppRole (`secret_id_num_uses`, `secret_id_ttl`, `token_policies`); the relay server's own enrolment tokens (1 to 1000 machines, at most 30 days) |
| a holder hands on at most what it holds | macaroons' caveats (Birgisson et al., NDSS 2014); Kubernetes RBAC escalation prevention |
| rights compared at use, not only at issue | the relay server's `ScopedToken.tla` (`check-at-mint-only`) |
| one policy named by a second credential kind | Vault's Kubernetes auth roles (bound service accounts and namespaces to policies); cloud workload identity federation (attribute conditions); the relay server's `WorkloadEnrol.tla` |
| a machine manages its owner's other machines only with a right named for it | OAuth 2.0 scopes (RFC 6749 3.3); Tailscale's tagged devices, which hold no rights of the user who added them |
| a cancel as a signed log entry that wins on any branch | the member log's removals (`spec/rootheld/MemberLog.tla`) |

Nothing here is new: no new signature, encoding or protocol. The scope
is fields of an existing signed entry, read by the existing rule.

## Environment assumptions

| assumption | relied on by | source |
|---|---|---|
| signatures are unforgeable; a code entry is its maker's, a redeem its code key's | `MakeCode`, `Redeem` | `spec/proverif/codescope.pv`, `spec/proverif/rootheld.pv` |
| the issuer is the log's one sequencer: a redeem, a cancel and a removal are ordered | `Redeem`, `Cancel`, `Unmake` | `spec/rootheld/MemberLog.tla` (`Append1`); `spec/people/People.tla` (`append-stale`) |
| the issuer's clock decides a code's end; no verifier reads a clock | `Tick`, `NoLateUse` | `spec/rootheld/README.md` (the sequencer's clock) |
| the log a start reads back is the log written: a line is synced before the issuer acts on it | `Restart`, `UseBound` | POSIX fsync(2), rename(2); `org/orgissuer` `Store` |
| a restore's operator runs the restore step before the issuer serves; the fleet holds every removal, so a restored log is never behind on who was removed | `Restore`, `Unmake` | `spec/orgmove/OrgMove.tla` (`Revive`); `spec/rootheld/MemberLog.tla` (`SeenKept`) |
| a maker's groups and powers are read from the log at the redeem's position | `Covers`, `NoEscalation` | the member log's replay (`client/orglog` `State`) |
| a person's role reaches the relay within the status's life | `Use` | the relay server's `MachineAdmin.tla` |

## Code map

The files that hold this model's rule; the drift check holds them to
this spec. Go mutants of the model's names, with a `code-` prefix:
`client/orglog/testdata/mutants.txt`.

| model | files |
|---|---|
| CodeScope.tla (`MakeCode`, `Redeem`, `Cancel`, `Unmake`, `Demote`: the log's rule) | `client/orglog/state.go`, `client/orglog/codescope.go` |
| CodeScope.tla (`Redeem`, `Retry`, `Restart`: the issuer's enrolment by a log entry; the leaf's powers) | `org/orgpki/memberlog.go` (`EnrolByLog`, `enrolledBy`, `voidCode`, `logGate`; `EndSignIn`: `endedSigner`) |
| CodeScope.tla (`Restore`) | `org/orgpki/restore.go` (`Restore`'s `LogN`, `applyRestored`) |
| CodeScope.tla (`Use`: approving) | `client/orgid/grant.go` (`ApproverOf`) |
| CodeScope.tla (`Redeem`: the joining machine reads the signed scope before the code's key signs) | `org/orgenrol/memberlog.go` (`JoinByCodeReviewed`) |

The issuer's Go mutants are in `org/orgpki/testdata/mutants.txt`, the
approval's in `client/orgid/testdata/mutants.txt`. The relay's admin
check (`Use`: administering) reads the leaf's powers (`orgid.MayOf`)
in the relay server.

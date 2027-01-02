# An organisation's root rotation, followed by other organisations

`nfltr org rotate` replaces an organisation's root: the
recovery key certifies the new root and signs a `rotate` entry in the
member log (`spec/rootheld/`), and the organisation's own machines move
to it (`spec/enrol/`). Machines of other organisations follow it by the
rule this model checks. The code: the record and its check alone
(`client/orglog/record.go` `CheckRecord`), what a partner keeps
(`client/orgid/partner.go` `Partners`, the file `partners.jsonl` in the
machine's directory), a customer's serving machine
(`client/orgid/crossgrant.go` `KeepVendor`) and a vendor's machine
(`org/orgenrol/crossorg.go` `TrustOrg`).

## Where a partner held the other organisation's root before this code

| who | holds | pinned by | kept | when that organisation rotates |
|---|---|---|---|---|
| a customer's serving machine, of a vendor | the vendor's root, recovery certificate, member log, checkpoint and CRLs, in a verifier of its own (`client/orgid/crossgrant.go` `Verifier.Vendor`, the `vendors` map), taken from the engineer's head exchange (`TakeVendor`) | the grant's `VOrg`: the genesis id of the vendor's member log (`pinLog` in `client/orgid/verify.go`) | in the process only | the verifier made before keeps the old root (`Vendor` returns it), so every session of the vendor is refused until the process restarts; a new process takes whichever root the client presents that the log's genesis or its newest `rotate` names, and remembers no rotation it saw |
| a vendor's machine, of its customer | the customer's root, recovery certificate and CRL (`org/orgenrol/crossorg.go` `TrustOrg`, read from the relay's root mailbox at each start), no member log | the organisation id typed at `nfltr access request --org` (or an invite's): the hash of the customer's first root key | the id only (the `customers` file) | refused: "a rotated root is not followed across organisations yet". No invite the new root signs is taken either |
| the relay | the first root, bound to the account | the id | its store | follows the `rotate` entries of the member log from the bound genesis; cross-organisation reach compares ids only |

So a rotation broke every partner: loudly on the vendor's side; on the
customer's side the verifier moved in the process when a session showed
the new root, but a restart forgot the rotation and no held session was
told. Nothing was taken without the recovery key's signature, but a
partner kept no memory of a rotation.

## Design

**The record.** A rotation is proved to a partner by two lines of the
member log: the genesis entry (signed by the first root, the key the
organisation id names; it names the recovery key) and the newest `rotate`
entry (signed by that recovery key; it names the new root; its position
`n` in the log orders rotations). Both exist today. Nothing new is
signed. The record travels three ways, and a partner checks it the same
way on each: beside the root in the relay's root mailbox (which keeps
only the newest, so a record is checked alone, from any earlier position);
in the head exchange of every session with a machine of that organisation
(so a relay cannot withhold it from a partner that still reaches a real
member); and as a file a person carries.

**Both recovery keys.** Since v2.1.146 "the recovery key" on this page and in
the model is the key or keys the log's rule asks for: both recovery keys, or
one of them in an organisation made before that no two keys changed yet. The
record is then the genesis entry and every change of a key after it, each
checked by the keys in force there (`client/orglog/record.go`), and a record
that leaves out a change the partner took is refused whatever its position.
A recovery key's replacement signed again on another head is the same change
(`spec/rootheld/RecoveryKeys.tla`): the partner keeps the copy, and the position, it
has.
What a thief of one key can do is `spec/rootheld/RecoveryKeys.tla`'s; here the
signers are honest, and asking for a second signature takes nothing from
`VouchedOnly` or `NoRollback`.

**Who may rotate.** Only the recovery key. The old root signs no part of
a rotation. "The old root names its successor" (the key update of RFC
4210, section 4.4) assumes the old key is still the owner's alone; a root
is rotated because it was lost or stolen, and a thief holding it would
name its own successor first. This is the rule inside one organisation
already (`spec/proverif/enrol.pv`, mutant `rotate-by-primary`), and
mutant `old-root-vouches` shows the attack across organisations. The
new root does not countersign the record: it signs the member log's
first checkpoint in the same act, which is its proof of possession, and
a partner moves on the recovery key's word alone, because waiting for a
second signature would keep a stolen root trusted for longer.

**What a partner keeps.** For each organisation it holds: the genesis it
follows, the highest record position it took, and that record's root,
written and synced before it is applied. It takes a record only when the
recovery key of that genesis signed it and its position is above the one
it holds. Taking one ends every session under the old root, drops the old
root's CRLs and checkpoint, and from then the old root admits nothing,
also after a restart. A record at or below the position held (a replay)
is refused.

**The pin.** A partner that was given the genesis id out of band follows
that genesis only: a customer's machine has it in every grant (`VOrg`),
and an invite will carry it. A partner given only the organisation id
(`nfltr access request --org o-...`) takes the genesis the relay shows on
first use, checked against the key the id names, and keeps it. The id
does not name the recovery key, so a thief of the first root can sign a
second genesis naming its own recovery key. A partner that followed one
genesis and is shown another refuses the organisation, and says so, until
a person pins the genesis id by hand; a partner pinned out of band
ignores the second one (a thief cannot make it refuse). In the code a
first-use line that a grant later pins (the same genesis) becomes a
pinned one, and a person's import (`nfltr org partner FILE`) replaces
either kind after a yes at the terminal.

**Statements.** A partner admits a peer only on a fresh statement of the
root it holds: the issuer's CRL (24 hours) on a vendor's machine, and
also the member log's checkpoint (7 days) on a customer's. After a
rotation the old root signs no more, so a partner the relay keeps the
record from admits no one of that organisation once what it holds lapses.
Its refusal names the organisation, the root it holds, and the one
command that reads the record again. `nfltr org rotate` already signs the
new root's first checkpoint in the same act, so a partner that takes the
record has a statement to take with it.

**What carries over, what ends.**

| thing | rule | why |
|---|---|---|
| a partner's grant that names the rotated organisation (a customer's grant for a vendor's person) | carries over | it pins the genesis id, which a rotation does not change; the person's key must still be in the vendor's log |
| a removal or revocation the rotated organisation made | carries over | the member log is one log across the rotation, so a removed key stays removed, and the issuer gives a revoked name no certificate under the new root |
| a grant the rotated organisation's old root, or the issuer under it, signed (a customer's grant, after the customer rotates) | ends; the person asks again | after a theft, a grant "signed before the rotation" and one the thief dated back cannot be told apart; a cross-organisation grant lasts 7 days at most |
| a revocation of such a grant | moot | every grant of the old root ended |
| an add code or invite the old root authorised, not yet used | ends (proposed; a rule of the member log, `spec/rootheld/`) | the same reason |

**The compromise cases.**

| what happened | who rotates | what partners do |
|---|---|---|
| planned move, or the root lost | the recovery key | nothing: the record reaches them, or they refuse within a statement's life and the refusal names the command |
| the root stolen | the recovery key | nothing once the record reaches them. A partner that the thief's relay keeps the record from goes on trusting the stolen root while the thief signs fresh statements with it: no bound holds there (`WitnessStolenWithheld`). The owner tells partners out of band; a person runs the command the refusal names, or imports the record file |
| the first root stolen, a partner pinned by the id only | the recovery key | a partner shown both genesis entries refuses and a person pins the genesis id by hand, after checking it with the owner |
| one recovery key lost, or one stolen | the root and the other recovery key replace it (`nfltr org recovery-key`; `spec/rootheld/RecoveryKeys.tla`) | nothing: the record carries the change, and a partner that took it refuses a record without it |
| both recovery keys lost, or two of the three keys stolen | not modelled: whoever holds two of them is the organisation (`spec/rootheld/README.md`) | a new organisation, a new id, by hand |

**Failure model.** The attacker owns the relay: it withholds, delays and
replays every record and statement, to each machine as it likes. It
steals roots, the current one included, and signs with them. Partners are
offline for any time. The recovery key is the owner's.

**Prior art.** An offline key that alone replaces the working root, and
a version number a client never lets go down: The Update Framework
(specification 5.3, root rotation and the rollback check). The
cross-signed certificate the recovery key issues: RFC 5280. Trust on first use with a
refusal when the key changes: SSH's known hosts (RFC 4251 section 4.1).
Nothing is invented: the record is two existing log lines.

**Dogfood.** The demo's two organisations (the customer and the vendor of
`make smoke-test-demo`, steps 21 on): rotate the vendor, then the
customer, and run the same session again in each direction without a
restart. The first nfltr-internal user is that script.

What runs today: row 21g of that script rotates the vendor while its
engineer holds a session to the customer's `db-1`, which is never
restarted: `db-1` takes the record from the engineer's next session, cuts
the held session and refuses the engineer's old certificate; the
engineer's `nfltr` names `nfltr daemon install`, whose keeper reads the
root once when the machine's own member log names a newer one
(`org/orgenrol` `Keeper`, `TestRenewOnlyKeeperRenewsIntoARotationItsLogNames`)
and renews, and the grant from before the rotation admits again. The
customer's direction (the customer rotates, the vendor's engineer asks
again by the organisation's id) runs as the CLI's
`TestAVendorAsksAgainAfterTheCustomersRotation`; it is not a row of the
script yet, because rotating the demo's own organisation changes the
issuer under the rows that follow it.

## Actions (`PartnerRoot.tla`)

| Action | who | design (the code names the Go) |
|---|---|---|
| `Rotate` | the owner, with the recovery key | `nfltr org rotate`: the `rotate` entry, the new root's first checkpoint, the new issuer |
| `Steal` | the attacker takes a root | - |
| `Remove` | the organisation removes a member | `machine-remove`, the issuer's CRL |
| `Deliver` | the relay, a session's head exchange or a carried file shows a machine a record | the root mailbox's message (`org/orgpki` `RootMessage`), `client/orggossip` `VendorProof`; taken by `client/orgid` (`TakeVendor`) and `org/orgenrol` (`TrustOrg`) |
| `DeliverS` | the relay hands a machine a statement of the root it holds | `Verifier.TakeCRL`, `TakeCheckpoint` |
| `Open` | a machine admits a peer of the organisation | `Verifier.Check`, `CheckCrossGrant`, `CrossCheckServer` |
| `Restart` | a machine's process restarts and reads its trust back | `client/orgid/partner.go` `LoadPartners`: `partners.jsonl` beside `revokes.jsonl`, appended and synced before a record is applied (`Partners.Take`) |
| `HandPin` | a person pins the genesis id and root by hand | `nfltr org partner FILE` (`Partners.Take` with `Pin.Hand`), the command the refusal names |
| `Tick` | time passes; a session whose statement lapsed ends | `Checked.Until` |

## Invariants and mutants

| property | means | mutant (`mutants.txt`) | the test |
|---|---|---|---|
| `VouchedOnly` | a partner holds only a root the owner's recovery key vouched, at its own position, never the attacker's; the one exception is first use by a machine given only the id, against a thief of the first root | `old-root-vouches` (the old root names its successor) | `TestRecordOnlyTheRecoveryKeyRotates` (`client/orglog`), `TestAVendorsRootMovesOnlyByItsRecoveryKey` (`client/orgid`), `TestTrustOrgFollowsARotationAndKeepsIt` (`org/orgenrol`: a root the old root cross-signed) |
| `OneRoot` | every open session is under the root the machine holds now: no window with two roots | `keep-old-sessions` | `TestIdentitySignalsAVendorsRotationAndKeepsIt` (the signal a held session is checked again on), `TestAVendorsRotationEndsWhatTheOldRootAdmitted`, `TestAVendorsRotationTakenByAnotherProcess` (`client/orgid`) |
| `NoRollback` (action property) | a machine's record position never goes down, across a restart and any replay | `replay-accepted`, `epoch-memory-only` (the code before `partners.jsonl`: the process only) | `TestPartnerPositionNeverGoesDown`, `TestAVendorsRotationIsKeptAcrossARestart` (`client/orgid`), `TestTrustOrgFollowsARotationAndKeepsIt` (`org/orgenrol`) |
| `Kept` | what a restart reads is what the machine took | `epoch-memory-only` | `TestPartnerWrittenBeforeTaken` (`client/orgid`) |
| `RotationBound` | a rotated-out root that was not stolen admits no one a statement's life after its rotation, whatever the relay withholds | `old-issuer-runs`, `no-lapse` | `TestTrustOrgWithheldRotationLapsesAndIsImportedByHand` (`org/orgenrol`; the refusal names `nfltr org partner FILE`) |
| `RemovedStaysOut` | a member the organisation removed has no session a statement's life on, under any of its roots the attacker does not hold | `rotation-forgets-removals`, `no-lapse` | `TestAVendorsRemovalHoldsAcrossItsRotation` (`client/orgid`) |
| `GrantsEnd` | no session stands on a grant of an earlier root than the one its machine holds | `old-grant-kept` | `TestCrossGrantEndsAtTheCustomersRotation` (`client/orgid`; the refusal names `nfltr access request`) |
| `ConflictRefuses` | a machine that follows by first use and was shown two genesis entries admits no one until a person re-pins it | `conflict-ignored` | `TestPartnerTwoGenesisRefusedUntilPinnedByHand` (`client/orgid`), `TestTrustOrgTwoMemberLogsRefusedUntilImported` (`org/orgenrol`) |
| `PinnedNeverBroken` | a thief of the first root cannot make a pinned partner refuse the organisation | `pinned-breaks` | `TestPartnerPinnedIgnoresASecondGenesis` (`client/orgid`) |
| `Converges` (liveness, `PartnerRootLive.cfg`: the newest record's delivery fair) | every pinned partner ends at the owner's newest root | `chain-step-only` (a record taken only at the next position: a machine offline over two rotations never moves, since the relay keeps only the newest) | `TestPartnerTakesTheNewestRotationAlone` (`client/orgid`), `TestTrustOrgTakesTheSecondRotationAlone` (`org/orgenrol`) |

Witnesses (each violated): `WitnessMoved` (a pinned machine at the last
root, a session open), `WitnessStolenWithheld` (a session under a stolen,
rotated-out root past a statement's life: the limit above),
`WitnessLapsedRefused` (a machine behind, its statement lapsed: the
refusal), `WitnessFirstUseCaptured` (a first-use machine on the
attacker's root, a session open), `WitnessConflict` (a machine that
refuses on two genesis entries), `WitnessHand` (a session after a hand
pin), `WitnessRemovedOverRotation` (a new root's statement listing a
removal made under the old one), `WitnessGrant` (a session on a grant of
the root after the first).

`PartnerRoot.cfg` (one pinned machine and one that follows by first use,
two rotations, one stolen root, a statement's life of 1 tick in 2):
505,670 distinct states, depth 17, about 30 s with four workers; all 13
mutant lines caught, none deeper than 7 states; every witness reached;
`-coverage 1` every action (`Restart` finds no new state: it is shown
taken by mutant `epoch-memory-only`). `PartnerRootLive.cfg` is the same
under `LiveSpec`. The whole of `scripts/spec-partnerroot.sh ci` (`make
spec-partnerroot-ci`) took 3 min 30 s with four workers. Nightly
(`scripts/spec-partnerroot.sh full`): `PartnerRootLong.cfg` (3 ticks:
1,441,452 states, depth 18), `PartnerRootLarge.cfg` (3 ticks, two stolen
roots, a life of 2 ticks: 8,795,444 states, 11 min) and
`PartnerRootThree.cfg` (three rotations, one pinned machine: 19,021
states).

Not modelled: the member log's own rules (who signs what, forks, the
checkpoint's signer: `spec/rootheld/MemberLog.tla`); what a grant names
and its window (`spec/crossgrant/`); the organisation's own machines
(`spec/enrol/`); one clock for all (a real bound is plus the skew).

## Who signed what (ProVerif)

`spec/proverif/partnerroot.pv` (`make spec-proverif`) holds the one
property this model takes as given: the record a partner takes was signed
by the recovery key of the genesis the owner made. The chain is new for a
partner: from what it was given (the genesis id, or only the organisation
id) to the genesis entry, to the recovery key it names, to the new root.
A member never walks it (it pins the recovery key when it joins). The
attacker owns the relay and, in a second phase, the organisation's first
root; a second organisation of the same owner shares the recovery key.

| # | query | mutants that break it |
|---|---|---|
| 1 | a partner given the genesis id moves only to a root the owner's recovery key signed for that organisation and position, also once the first root is stolen | `rotate-by-root` (a rotate entry the root held signed is taken), `gid-unpinned` (any genesis of the id is taken), `gid-unbound` (the rotate entry's own genesis id is not compared: the owner's other organisation's rotation is taken) |
| 2 | a partner given only the organisation id too, while the first root is the owner's | `genesis-unsigned` (the genesis entry not checked under the key the id names), `gid-unbound` |
| 3 | the stated limit: once the first root is stolen, a partner given only the organisation id can be moved by a second genesis. Reads false, as `WitnessFirstUseCaptured`; `ConflictRefuses` is what a machine does about it | - |
| 4-6 | witnesses: a pinned partner at the first rotation's root, at the second's alone, a first-use partner at the first's | - |

The order of rotations, a replay and a restart are state: `NoRollback`
and `Kept` here.

## What the user sees

- `nfltr org rotate` writes the record (the genesis entry and the new
  `rotate` entry) to a file beside the new root and prints its path with
  one line: send this file to your partners by hand; a relay can keep the
  rotation from them, and a partner that imports the file needs no relay.
  The partner's command that imports it checks it as it checks any other
  copy.
- `nfltr org status` shows, on the owner's machine, the root's rotate
  position (0: never rotated) and its date; and, on a machine that holds
  another organisation, for each one the root it holds, its rotate
  position, and when the machine last confirmed it: the signing time of
  the newest record or statement of that root it took (`st[v].at` in the
  model). A partner far behind is then visible before anything is
  refused.
- The guides state the limit in plain words where they describe a
  rotation and where they describe vendor access: if the root was stolen
  and the relay is hostile, a partner the relay keeps the rotation from
  goes on trusting the stolen root until the record reaches it another
  way, so after a theft the owner sends the file. The claim's evidence is
  `WitnessStolenWithheld`, and a test that withholds the record.
- Every refusal names one command: a peer under a root the machine does
  not hold, a statement that lapsed, two genesis entries of one id.

## Environment assumptions

| assumption | relied on by | source |
|---|---|---|
| signatures are unforgeable; only a key's holder signs with it | `Records`: the attacker signs only with stolen roots and its own keys | `spec/proverif/partnerroot.pv`, `spec/proverif/rootheld.pv` |
| the recovery key is the owner's | `Owners`, `VouchedOnly` | `spec/rootheld/README.md` (a recovery key is honest) |
| SHA-256 is collision resistant: a genesis id names one genesis entry, an organisation id one first root key | the pin | FIPS 180-4 |
| the root a rotation replaces signs no more: the same act replaces the issuer under it | `Tenure`, `RotationBound` | `org/orgpki` `Issuer.Rotate` |
| a statement is taken only when newer than the one held, and refuses all once it lapses, by the machine's own clock | `DeliverS`, `Fresh` | RFC 5280 5.2.3; `spec/enrol/CrlCarriers.tla`; `spec/rootheld/MemberLog.tla` `Fresh` |
| the trust file is on disk once its write and fsync (and, for a new file, the directory's) return, and is read back whole | `Deliver`'s write, `Restart`, `Kept` | POSIX fsync(2), rename(2); `client/orgid/direct.go` `KeepRevokes` |
| a relay may withhold, delay or replay any message, to each machine apart; the root mailbox keeps one message, the newest | `Deliver`, `Converges` | `org/orgpki/wire.go` (`RootMailbox`: one replace key) |
| a person who pins by hand checked the id and root with the owner out of band | `HandPin` | the guide's "checks that id with the vendor first" |

## Code map

The files this model is about; the drift check holds them to this spec.
The planted bugs of each are in its package's `testdata/mutants.txt`
(`partner-*`, `record-*`, `trust-*`).

| model | files |
|---|---|
| PartnerRoot.tla (the record: `Records`, who signed it) | `client/orglog/record.go` |
| PartnerRoot.tla (what a machine keeps: `Deliver`'s write, `Restart`, `HandPin`, the pin) | `client/orgid/partner.go` |
| PartnerRoot.tla (`Deliver`, `Open`, `Restart` on a customer's machine) | `client/orgid/crossgrant.go` |
| PartnerRoot.tla (`Deliver`, `HandPin` on a vendor's machine) | `org/orgenrol/crossorg.go` |

# The root-held member log (design)

nfltr. Every fact that
admits a machine key (which key is which machine of which person, in which
groups) is an entry of an append-only, hash-chained log signed by the root
or by an admin key the root delegated in the log; the issuer only orders
and carries the log and attests freshness (CRL, status) for keys already
in it. `MemberLog.tla` checks that the attacker, owning the relay AND the
issuer, can withhold and deny but never admit. Its message-level half
(signatures, the grant's approval, secrecy) is `spec/proverif/rootheld.pv`.

The model covers, ahead of its code `client/orglog`,
the root's rotation by a recovery key, invites and add codes (one kind
of one-shot signer: `inv` authorises the key, `use` is its one machine
add), the sequencer's refusal of a use past its key's expiry, and an
attacker key `X` an admin might delegate.

## Actions (`MemberLog.tla`)

| Action | who | design (the code names the Go) |
|---|---|---|
| `Delegate(a)`, `Undelegate(a)` | the root | `delegate`, `undelegate` entries |
| `Rotate` | the recovery key (honest; either of genesis's two stands for both) names the new root `r1`; the genesis root `r0` becomes a revoked signer, by the position rule of an undelegated admin | `rotate` |
| `Invite(s, j)` | the root or an admin authorises one-shot key `j` | `invite`, `code` (an admin's `code` signed on whichever machine of theirs runs `nfltr machines add`, posted to the issuer over the relay: nfltr `orgcli` `remoteCode`) |
| `Join(j, k)` | the device holding `j` adds its own key `k`, once on a chain | `join`, `redeem` |
| `CancelStart(j, k)`, `CancelFinish(s, j)` | cancel an unused add code `j`: the machine that made it signs, with `j`'s key, a use of `j` for a throwaway key `k` (derived in memory from `j`, never stored, no machine's) and marks `j` cancelled; the sequencer takes it only while `j` is unused (a joiner's use first: cancel is refused, reports "used"); then it removes `k`. A crash between the two leaves `CancelFinish` enabled: the re-run finishes it | nfltr `orgcli` `cancelcode.go` |
| `Expire(j)` | time passes `j`'s expiry: the honest sequencer takes no use of `j` after it | `orglog.Log.Append`'s `now` |
| `Append1(i)`, `Seq1(i)` | an honest signer's entry the honest issuer sequenced on its head (the step `Delegate` .. `Remove` take; `Seq1` is that sequencing without the cancel bookkeeping, shared with `CancelStart`) | the compare-and-set append |
| `Add(s, k)`, `Remove(s, k)` | the root or a delegated admin, on the head it holds | `machine-add`, `machine-remove` (an admin's removal from any machine of theirs: nfltr `orgcli` `remoteRemove`; where the issuer runs is no part of the model: it is the sequencer `Append1` reaches through the relay) |
| `StaleItem(i, n)`: `StaleSign(s, k, n)`, `StaleUndelegate(a, n)` | an honest signer whose copy is stale (the stale-head case) signs on an old prefix: an addition, or with `Twice` the root its undelegation of an admin; the honest issuer's compare-and-set refuses it, the entry exists | the issuer's refusal and the signer's re-sign |
| `Steal(a)` | the attacker takes an admin key, a one-shot key, or (with `Rotation`) the old root | - |
| `Forge(p, o, k, b)` | the attacker signs an op of `ForgeOps` with the issuer key, its own key `X` or a stolen key on any prefix (a fork or a later entry) | - |
| `TakeRoot(v)` | a verifier takes the new root's certificate (the recovery key cross-signed it at the rotation; `orgid.Verifier.TakeRotation`), apart from the log's rotate entry, which the relay may withhold; from then it uses a chain only when it holds the rotate (`Tied`) |
| `Poison(v, e)` | whoever carries a verifier a line (the relay, a session peer) hands it a copy of an entry whose signature does not verify: the same id, since an id is the hash of the signed bytes without the signature. The verifier checks a line's signature before it keeps it: nothing changes | `orglog.Log` `take` (`Merge`, `Hold`: a line is kept once its signature verifies under the key its signer's id names, which an entry held binds; else `ErrEntry`, `ErrSigner`) |
| `Deliver(v, e)` | the sequencer's channel hands a verifier an entry: the relay any entry, any order, or none; with `HonestRelay` only the sequencer's own. It is held and ranked after the siblings that came before it on that channel (`Arrive`) | the log mailbox (the issuer's broadcast: `Identity.TakeSequenced`, `orglog.Log.Merge`), the enrolment answer |
| `Part(v, e)` (with `Parts`) | the relay or a peer hands a verifier one entry and not those before it, at any time: any part of a chain, in any order. It is held, and counts once what it is signed on is here | `orglog.Log.Hold`, and `Merge` before the prefix (`early`) |
| `Gossip(v, e)` (with `HonestRelay`) | a session peer hands a verifier any entry: held, never ranked | `orglog.Log.Hold` (`Verifier.HoldLog`) |
| `Sync(v)` | an honest carrier (a session with a member holding the log: head exchange) gives a verifier the whole log: held, not ranked (the peer is not the sequencer), and the checkpoint the verifier holds then names the chain when its head arrived (`Promote`) | `orggossip.ExchangeHeads` (at most 256 entries a session, the rest in the next; a model step takes the whole log) |
| `Open(v, k)` | a serving machine admits `k`'s session: the log it holds admits `k` | `client/orgid` `Verifier.Check` (`logAdmits`) |
| `Recheck(v)` (part of `Deliver` and `Sync`) | entries a serving machine takes mid-session re-check its open sessions: one its new copy no longer admits is cut | `Identity.Changed`, `holdAdmission`; `serverGossip`'s check after the exchange |
| `Restart(v)` | a serving machine restarts: its sessions end, it reads back every entry it held, on every branch, and the order the sequencer's channel gave them (`log.jsonl`: the sequenced lines, a mark, the peers' lines) | `orgid.Identity` / `orgmachine.Machine` `Reload` (`TakeLogFile`) |
| `Renew(s)` | the root or a delegated admin, not stolen, signs a checkpoint of the head and the CRL of issuers it holds at the clock's tick, at most once a tick | an admin machine's `nfltr daemon` (`orglog.NewCheckpoint`, `orglog.SignCheckpoint`; nfltr `orgcli` renewal) |
| `ForgeCp(h, r, t, b)` | the attacker signs a checkpoint with the issuer key, `X` or a stolen key, naming any chain that exists, dated the last tick | - |
| `DeliverCp(v, c)` | the relay hands a verifier any checkpoint; it keeps only its newest, and takes one only when it holds the head it names, valid, and the CRL of issuers it names (`CpTakes`, `CpValid`); the chain of the head it names then goes before its siblings (`Promote`: a checkpoint names the chain) | `client/orgid` `Verifier.TakeCheckpoint` (the log mailbox's `checkpoint`, a session's head exchange) |
| `RevokeIssuer` | the root revokes the issuer (its CRL of issuers) | `nfltr org issuer revoke` |
| `DeliverIcrl(v)` | the relay hands a verifier the CRL of issuers, or withholds it | `Verifier.TakeIssuerCRL` |
| `Tick` | the clock moves on; a session whose checkpoint lapses is cut | `Verifier.check`'s `fresh` (`Checked.Until` ends at the lapse) |

The verifier's copy is the chain it adopts from the valid entries it
holds: from the genesis, at each entry the valid child the sequencer's
channel handed it first, the chain of its newest valid checkpoint before
any other (`ChainOf`, `Promote`), and an entry it passes over (below) only
where no valid one is. No rank by signer or by entry id: a
second entry on a parent (a one-shot key used twice, a stale signer, a
forgery) is held and refused, never chosen, and a peer's entry waits for
the sequencer's channel or a checkpoint. An addition admits only from that
chain; a removal or an undelegation takes effect from any valid entry
seen, on any branch: the root's and an admin's always, a member's only
where it counts (`Counts`, `orglog.Log.counts`). A member may remove
machines of its own person, and on an old branch it can add any key it knows
as one of them; so its removal counts where the signer that added the
machine there is the one that added it on the chain. That covers the same
addition signed again on another head. It counts too where the machine is the
member's own key, or came on the chain by any code the member made. The key
of a code or an invite is no one signer, since everybody who was shown it has
it: beside the very addition it was made against, a removal counts there only
when its signer is a machine of the chain that may remove this one there.

Nothing else the chain says of the signer or its code voids a removal: not that
the code was cancelled, spent or left without its maker, nor that the signer has
no power there. A removed machine can bring that about on the head before its
removal, or a relay by an entry an honest signer signed twice, and would come
back at a holder handed that branch first. `client/orglog/counts_test.go` holds
these cases; whoever adds a reason why a removal does not count has to get past
them.

What is left of it. A machine that two different signers added, or a code
added twice, removed by a member the holder's chain does not count, is admitted
by a holder whose relay and issuer keep it on the other branch, until a
checkpoint names the chain (`CheckpointBound`). Whoever has the key of a code
that carries `manage-own` can enrol a machine off the chain and remove any
machine of that person, also after the code was cancelled or spent. A machine
that a member removed (which revokes nothing) can still sign a removal on the
head before, of a machine that was there then; one the root or an admin removed cannot.

## An entry that is passed over

The root removes admin or machine A. The head has moved, so the issuer refuses
the entry and the root signs it again on the new head. The first copy exists,
and whoever carried it can hand it on. For a holder that has it, what A signed
in between is refused: it is not in the prefix of that revocation (`NotRevoked`).

Up to v2.1.146 a refused entry ended its chain, so everything after it was
refused as well: a removal of machine B by the root, and each later checkpoint.
That holder admitted B until its checkpoint lapsed, 7 days, and then nobody,
for good.

Now it is passed over (`Says`, `orglog` `State.passOver`):

1. It stays in the chain, and the entries after it are checked without it. Who
   came by it (a machine it added, whoever used its code) is not there, so what
   they signed is passed over too.
2. It adds nothing, and what it takes away stays (`RevokedShutsNobodyOut`), but
   for one thing: the name of a machine it removed is free for an addition
   after it. Where the root or an admin adds one by that name, the old machine
   goes. One that comes by a code or an invite is not in while the old one is:
   the revoked key may have made that code.
3. On the chain that a checkpoint names, what it takes away is gone. That
   checkpoint's signer counted it, and so does everybody without the first copy.
   This holds while the signer may sign one: a checkpoint of an admin whose key
   is revoked since keeps no chain (`OnTheWay`, `supports`).
4. At each entry the chain goes the way of a key change that stands, then that of
   such a checkpoint, then to the valid entry that came first. It goes through a
   refused one only where there is no valid one beside it and a valid one comes
   after it. Where two refused ones each lead on, the chain ends before both. So
   the order in which refused entries come decides nothing.
5. Only an entry valid on its own branch is passed over, and only such an entry
   is ever valid. Any other ends its branch: no honest signer signs on one, and
   a holder without the revocation refuses it.
6. A removal of what only a refused entry added counts: another branch may have
   added the same. So do the root's undelegation and its removal of an approver
   key; a member's removal counts as `Counts` has it. A person goes with every
   machine and admin key, also one that a refused entry had removed before.
7. The sequencer appends none.
8. A refused entry goes to a peer together with the entry that counts and follows
   it, after all that follow none, the fewest refused ones first (`orgid`
   `gossipLines`). A serving machine keeps those of another organisation's log
   too (`validLines`), and no others.

A removal that is taken by itself, whatever is before it, was the other way. It
gives a revoked key its power back: A signs a code on an old head, a machine
of its own joins by it there and removes others, and none of these signers is
revoked but A. And the holder would still take no checkpoint, and admit nobody
after 7 days.

**What stays open.** A removal that A itself signed in between, or a machine that
came by what A signed in between, does not count for a holder of the first copy
until a checkpoint names a chain with it, at most 7 days as before
(`CheckpointBound`). What the root adds for a person that only A's refused entry
added is refused with it, on the named chain too: such an admin's checkpoints
and removals do not count for this holder until the root adds the person again. An admin's machine that is handed the first copy and holds no
checkpoint past it goes to that branch, as before, until a newer checkpoint of
another signer.

A recovery key's replacement that was signed twice is another case: the two
copies are one change (`RecoveryKeys.tla`, below), and which one came first
decides nothing (`CopyOrder.tla`).

## Invariants and mutants

| property | means | mutant (`mutants.txt`) |
|---|---|---|
| `AdmitOnlyLogged` | an admitted key has an add entry signed by the root, or by an admin delegated (not undelegated) on that entry's own prefix | `issuer-member` |
| `RevokedDelegateRefused` | no entry of an undelegated admin in a verifier's chain past its undelegation, nor outside the prefix of an undelegation it saw | `undelegate-ignored`, `revoke-not-retroactive`, `passed-over-adds` (`MemberLogTwice.cfg`) |
| `NoForkAccepted` | what a verifier admits comes from one chain of valid entries it holds | `admit-from-seen` |
| `NoForkAdopted` | with an honest relay and no stolen key's checkpoint, every verifier's adopted chain is a prefix of the sequencer's log: any two are prefix-comparable, and a one-shot key adds at most one key over all of them (`MemberLogFork.cfg`). With a hostile relay the property is `CheckpointOnChain`: the chains agree up to the checkpoint | `lowest-id-choice` (the rule before: the root's entry, then the lowest id) |
| `AdoptedKept` (action property) | an entry a verifier adopted leaves its chain only when it stops being valid (a removal of its signer) or a checkpoint names another chain: no later sibling, however signed, replaces it | `lowest-id-choice` |
| `SignedHeld` | every line a verifier keeps verifies: a copy with a broken signature is never kept, so it never stands where the entry of its id would (a removal, an undelegation, a change of approvers) | `copy-unchecked` (the first line of an id is kept unchecked and the entry itself refused as held; also caught by `RemovalTakesEffect`) |
| `AddedStays` (`MemberLogMember.cfg`, `MemberLogCode.cfg`) | no member shuts out a machine it may not remove: one the root or an admin added is admitted by every verifier whose chain holds that addition, while neither of them signed its removal; so is one a code added, unless a machine of the chain that may remove it did, or one that took the code after it | `old-branch-shuts-out` (the rule before v2.1.146: every valid removal counts, so a removal on an old branch shuts out a key added later), `shared-code-shuts-out` (a code's key taken for one signer: whoever has it enrols a machine on an old head that removes one the code enrolled later), `shared-code-any-machine` (any machine of the chain will do, also one that may not remove it there) |
| `SeenRemovalDenies` (`MemberLogMember.cfg`) | a removal in the sequencer's log denies its key at every verifier that holds the log, whatever chain the relay handed it; a member's unless somebody else added the key on that chain (`MemberLogOwn.cfg`) | `one-addition-only` (a removal counts for the one entry that added the key: an admin's stale addition of the same machine admits it), `own-code-readmits` (a machine comes back by another code of the member that removed it) |
| `RemovalHolds` (`MemberLogTwice.cfg` and six others) | a verifier that was handed a removal whose signer may remove refuses the machine from then on, whatever else it was handed and in whatever order | `refused-stops` (the rule before: a refused entry ends its chain) |
| `OrderFree` (`MemberLogTwice.cfg`) | while no two valid entries stand on one place, verifiers that hold the same entries of the sequencer's channel are on one chain, in whatever order they came | `arrival-alone` (a refused entry that came first keeps the valid one out) |
| `OnTheWay` (`MemberLogTwice.cfg`, `MemberLogTwiceCp.cfg`) | a verifier's chain goes through a refused entry only on the way to the head of a checkpoint whose signer may still sign one, or where no valid entry stands beside it and a valid one comes after it | `passed-over-last` (any refused entry is gone through), `named-for-good` (`MemberLogTwiceCp.cfg`: a checkpoint keeps its chain after its signer is revoked) |
| `RevokedShutsNobodyOut` (`MemberLog.cfg`, `MemberLogTwice.cfg`, `MemberLogTwiceCp.cfg`) | a machine of a verifier's chain is out only by a removal that is valid, or one on the chain that a checkpoint it holds names | `passed-removal-everywhere` (what a refused entry takes away is gone on every branch) |
| `RemovalTakesEffect` (liveness, `LiveSpec`: weak fairness on `Sync`) | a removal in the log ends the key at every verifier | `rm-in-copy-only` |
| `RotationTied` (`MemberLogRotate.cfg`, `MemberLogRotateCp.cfg`) | after a rotation nothing the old root signed is accepted: a verifier that trusts the new root's certificate (`TakeRoot`, which reaches it apart from the log's rotate entry) admits, and holds a session, only from a chain that holds the rotate, and the checkpoint it holds fresh names such a chain; kept from the entry, it admits no one (`orglog.Log.TrustRoot`, set by `orgid` `pinLog` and `KeepRotation`) | `rotation-not-tied` (the log is tied to the root only when first pinned) |
| `RevokedRootRefused` | no entry of the old root in a verifier's chain past the rotate, nor outside the prefix of a rotate it saw | `old-root-signs` (the verifier ignores the rotate; `MemberLogRotate.cfg`) |
| `OneShotOnce` | a one-shot key adds at most one key to a verifier's chain | `join-twice` (`MemberLogJoin.cfg`) |
| `UseBeforeExpiry` | the honest sequencer appends no use past its key's expiry; what every member checks beside it is `OneShotUse.tla`, below | `redeem-after-expiry` (`MemberLogJoin.cfg`) |
| `OnlyRootDelegates` | every delegation in a verifier's chain is the root's of its position (an admin never delegates) | `admin-delegates` (`MemberLogDlg.cfg`) |
| `SessionsAdmitted` | no session stays open for a key its verifier's copy no longer admits: entries taken mid-session (`Deliver`, `Sync`) re-check every open session (`Recheck`: `Identity.Changed`) | `keep-session` |
| `SeenKept` (action property) | a verifier never holds fewer entries than before: a restart reads back every one, so a removal off its chain keeps denying | `restart-forgets` |
| `CheckpointBound` (`MemberLogCheckpoint.cfg`) | a `Life` after a removal of `k` entered the log (or the root revoked the issuer), no verifier admits `k` (anyone), unless its fresh checkpoint is a stolen key's | `ignore-lapse`, `omit-removal`, `renew-old-head`, `passed-removal-lost` (`MemberLogTwiceCp.cfg`: what a passed-over removal took away comes back on the chain a checkpoint names) |
| `CheckpointSigner` | a checkpoint a verifier holds valid is the root's or a delegated admin's of the head it names | `cp-any-signer` |
| `CheckpointLapses` (`MemberLogCheckpointAhead.cfg`) | a checkpoint a verifier holds is dated no later than its clock, so it lapses within a `Life` from now whoever signed it, and the next honest renewal is newer: a stolen admin key, or an admin about to be undelegated, cannot sign one that outlives the life (`orgid` `keepCheckpoint`, with a five-minute allowance for a signer's clock). The lapse is a liveness property; on the model's bounded clock it is stated as this invariant | `cp-future-taken` |
| `CheckpointOnChain` | a verifier holding a valid checkpoint adopts a chain that extends the head it names: every entry the signer checkpointed is on the chain it admits from (`Promote`; `orglog.Log.Anchor`) | `cp-off-chain` (the checkpoint does not move the chain), `valid-before-named` (`MemberLogTwiceCp.cfg`: a revocation signed twice keeps the verifier off the named chain) |
| `CancelledNeverLive` (`MemberLogCancel.cfg`) | a cancelled add code never yields a live machine: the sequencer's log holds its cancel's use, for the throwaway key, and no other use of the code (no joiner's machine comes from it), and once the throwaway's removal is logged no entry adds it again. Stated on the sequencer's log: a stolen code key's forged use on a fork is the one-shot residual of `AdmitOnlyLogged`, not the cancel's | `cancel-local-only` (cancel forgets the code without redeeming it: a later join is taken), `cancel-used` (cancel marks a code a joiner used as cancelled) |
| `RenewedStaysFresh` (liveness, `CpLiveSpec`: the root renews, `Sync` fair; `MemberLogCheckpointLive.cfg`) | every verifier ends up holding a fresh checkpoint for good, and one whose checkpoint names the whole log is on it: no admission needs a checkpoint newer than the life allows, and a verifier the relay handed a stale sibling first (`StaleSign`, then `Deliver`) is moved to the signers' chain by the checkpoint that covers it (until then it stays on the sibling; before, it admitted no one for good) | - |

`AdmitOnlyLogged`'s ground truth counts a use as logged only when it is
its key's first on its prefix and an `inv` of the true root or a true
delegate of that prefix authorised the key.

Witnesses (each violated): `W_AdminAdmits`, `W_RevokedForkRefused`,
`W_ForkSeen`, `W_IssuerRefused`, `W_RemovedOffChain` (`MemberLog.cfg`),
`W_ForkRefused` (a valid sibling of an adopted entry held and not chosen) and `W_PeerEntryHeld` (a peer's entry held, not adopted: `MemberLogFork.cfg`),
`W_RemovedPastRefused` (a removal after a refused entry denies: `MemberLogTwice.cfg`), `W_CpPastRefused` (a checkpoint past a refused entry taken) and `W_RefusedRemovalDenies` (both `MemberLogTwiceCp.cfg`),
`W_MemberRemovalOffChain` (a member's removal on another branch held, its key admitted) and `W_MemberRemoves` (one that counts; both `MemberLogMember.cfg`),
`W_Joined` (a key a one-shot key added, admitted: `MemberLogJoin.cfg`),
`W_SessionOpen` (a session open at a verifier), `W_Rotated` (the new root's entry in a chain) and `W_OldRootRefused` (the
stolen old root's entry, after a rotate the verifier saw, refused:
`MemberLogRotate.cfg`), `W_CancelFinished` (a cancelled code's throwaway removed) and `W_CancelRaced` (a joiner's use came first: cancel is refused; both `MemberLogCancel.cfg`).

Configs (one machine key, one verifier, chains of three, one forged entry,
the numbers under a load average of 14):

| config | adds | distinct states |
|---|---|---|
| `MemberLog.cfg` | one admin; forges add and rm | 109,855 |
| `MemberLogTwice.cfg` | the root undelegates an admin twice (`Twice`), single entries handed over in any order (`Parts`), two machines, chains of four, no forgery | 55,182 |
| `MemberLogTwiceCp.cfg` | the same under checkpoints, one machine, chains of three; no admin adds a machine | 133,417 |
| `MemberLogRotate.cfg` | no admin; the rotation, the old root stealable; the new root's certificate reaches a verifier apart from the rotate entry (`TakeRoot`) | 21,731 |
| `MemberLogRotateCp.cfg` | the same under checkpoints, chains of two, one forged checkpoint, the clock standing: `RotationTied` on the checkpoint a verifier holds | 101,221 |
| `MemberLogJoin.cfg` | no admin; one one-shot key, stealable; forges use and add | 118,902 |
| `MemberLogMember.cfg` | the attacker is a member and holds an add code; it forges inv, use and rm, three entries the rule takes on their branch; no cancel, no expiry: `AddedStays`, `SeenRemovalDenies` | 122,166 |
| `MemberLogOwn.cfg` | the member is honest (`HonestMember`) and makes two codes; the machine that joined by one is removed and signs with the other, one entry; chains of four: `SeenRemovalDenies` | 78,161 |
| `MemberLogCode.cfg` | one code of the root's for two machines (`Uses`), whose machines may remove each other; the attacker has it: three entries, chains of four, machines come by the code alone: `AddedStays`, `SeenRemovalDenies` | 24,584 |
| `MemberLogCancel.cfg` | no admin; one add code key, two machine keys (a joiner's and the throwaway); no forgery | 34,922 |
| `MemberLogDlg.cfg` | one admin; forges dlg (of `X`) | 112,000 |
| `MemberLogLive.cfg` | `MemberLog.cfg` under `LiveSpec`: `RemovalTakesEffect` | 109,855 |
| `MemberLogFork.cfg` | no admin; an honest relay (`HonestRelay`), a session peer's entries (`Gossip`); one one-shot key, stealable; chains of two; forges use and add: `NoForkAdopted`, `lowest-id-choice` | 128,286 |
| `MemberLogTwo.cfg` | `MemberLog.cfg` with two verifiers: nightly the whole check | see Evidence |
| `MemberLogCheckpoint.cfg` | no admin, one key, chains of two; checkpoints, the CRL of issuers, a life of 1 tick in 2; one forged checkpoint, dated now or the last tick | 130,019 |
| `MemberLogCheckpointAhead.cfg` | the same with one admin, whose key the attacker steals, and chains of one: `CheckpointLapses`, `cp-future-taken` | 299,949 |
| `MemberLogCheckpointLive.cfg` | the same, no forgery, under `CpLiveSpec`: `RenewedStaysFresh` | 5,451 |
| `MemberLogCheckpointFull.cfg` (nightly, `full`) | `MemberLogCheckpoint.cfg` with 3 ticks | 1,025,663 |

`scripts/spec-rootheld.sh ci` (`make spec-rootheld-ci`, in `make ci`,
about 10 minutes at a load average of 150, a quarter of that on an idle machine): the check configs, live, every mutant on its
config, every witness on its config, and `-coverage 1` over the
check configs, summed: an action (each a disjunct of its own in `Next`)
none of them takes fails (`Poison` is skipped: it changes no variable, and `copy-unchecked` shows it taken; `CancelFinish` too: a `Remove` of the throwaway key, the same successor, reached by `W_CancelFinished`). Each scope is its own config because
together they do not finish (the delegation config with two forged
entries passed a million states in a minute).

## The sequencer's rules every member holds (`client/orglog/strict.go`)

Three rules only the issuer had are replayed by every member after the log's
first entry two keys sign (a genesis of v2.1.146, or the first key change by
two): a code or an invite lives at most 30 days from its own date, no code or
removal of the old form is taken, and a machine added has a DNS label as its
name. They begin there because a member may refuse nothing another member
took: no nfltr before v2.1.146 reads past such an entry, and none since
sequences what the rules refuse. An entry from before stays taken.
A replay of stored checkpoints names each one they would refuse.

The fourth, no entry dated ahead, stays with the issuer. The log holds no time
but its signers' own dates: the entries before one say only that its date is
not too early, and the ones after it come when others have built on it. A
date ahead ends an open code or invite early and gives nobody anything.

## The end of an invite or a code (`OneShotUse.tla`)

Every member replays the log under one rule from its first entry, so the
rule that takes a use of a one-shot key (an invite's `join`, a code's
`redeem`) cannot be made stricter later: a member that refused an entry the
others hold would leave the chain there. So all of it is in the rule, not
only at the sequencer:

- **Cancel.** A `code-cancel` entry names an invite as it names a code; no
  use of it is taken after.
- **Maker.** No use is taken once the maker was undelegated, removed or
  rotated out. An invite's maker is the root or an admin key.
- **Expiry.** Each entry carries its signer's date (`at`, RFC 3339 in UTC to
  the second). A use is refused when it, or any entry between the key's own
  entry and it, is dated `Skew` (`orglog.MaxEntryAhead`, one hour) or more
  past the expiry. The sequencer takes no entry dated more than `Skew` ahead
  of its clock, so a use by an honest clock is never refused by a date. Only
  the entries after the key's own count: a wrong date once in the log stops
  no key made after it.

| property | means | mutant |
|---|---|---|
| `NoUseAfterCancel` | no use after the key's cancel, whoever sequences | `cancel-ignored` (invites before: no entry cancelled one) |
| `NoUseAfterMaker` | no use after the end of the key's maker, whoever sequences | `maker-gone-ignored` (invites before) |
| `NoUseAfterDate` | no use follows an entry dated past the key's expiry, whoever sequences | `expiry-at-append-only` (before), `own-date-only` (the use's own date alone, which its signer picks) |
| `NoLateUse` | an honest sequencer takes no use past the expiry by its own clock | `redeem-after-expiry` in the code |
| `OpenKeyWorks` | a use of an open key signed by a right clock, or one `Skew` ahead, is taken | `dates-before-the-key` (a wrong date stops every later key), `no-allowance` |
| `NoneAhead` | an honest sequencer's log holds no entry dated more than `Skew` ahead of its clock | `ahead-taken` |

Witnesses: `W_Used`, `W_UsedAfterWrongDate`, `W_EvilUse`, `W_LateRefused`,
`W_SecondKeyUsed`, and the residual `W_QuietLog`: while the log holds no
entry dated past the expiry, a sequencer taken over that also holds the
key still adds its one use. `OneShotUse.cfg` (one key, three ticks): 1,212,967
distinct states; `OneShotUseTwo.cfg` (two keys, two ticks): 556,582.
A code's count, scope and longest life are `spec/codescope`'s.

## Traces (`TraceMemberLog.tla`)

`client/orglog`'s tests built `-tags relaytrace` (`ROOTHELDTRACE=<dir>`)
write one line per step of each log (a merge that added an entry, a
peer's entry held, a checkpoint that names the chain, an append): every
entry it holds as `<<prefix, item>>`, those the sequencer's channel handed
it in that order (a checkpoint's chain first), the adopted chain and the
keys it admits, in the spec's
names (`r0`, `r1`, `rec`, `a<n>`, `k<n>`, `j<n>`, `iss` for any key the
log does not bind). `TraceMemberLog.tla` accepts a line when it is a step
of the spec (a merge a `Deliver`: the held set grows and the order by
that entry; `hold` a `Gossip`: the held set grows, the order stays;
`anchor` a `DeliverCp`'s `Promote`: the order's entries move, none is
added; an append an `Append1` on the chain's head; genesis the empty
chain) and the chain is `ChainOf` of the held set under that order (at
each entry its valid child handed first) and the admitted keys its additions less every valid removal held. Ops the
spec abstracts map to items of the same signer authority on a subject of
their own (`person-add`, `person-remove`: `rm` of `p<n>`, the root or an
admin; `machine-move`, `approvers`: `undlg` of `p<n>`, the root); any other
op is rejected. Traced tests (`TRACE_TESTS` in `scripts/spec-rootheld.sh`):
those whose logs the spec can express (no machine-signed entries, no
person removal, no entry off its `n`), among them a one-shot key's
second use beside its first (refused), a peer's entry on the head (`hold`)
and a checkpoint of the other branch (`anchor`). The trace check found one bug
before landing: an `undelegate` also ended the admin's machine
(`TestUndelegateKeepsTheMachine`).

Fixtures (`testdata/reject-memberlog-*.ndjson`, each a real trace with its
last line changed; each rejected): `issuer-admit` (an issuer-signed add in
the chain and admitted: `AdmitOnlyLogged`), `revoked-fork` (the undelegated
admin's fork kept: `RevokedDelegateRefused`), `old-root-fork` (the old
root's fork behind the rotate kept: `RevokedRootRefused`), `late-sibling` (the
sibling the sequencer's channel handed later chosen: `AdoptedKept`'s rule), `join-twice` (a
one-shot key's second use: `OneShotOnce`), `removed-off-chain` (a key
removed on a losing branch still admitted: `RemovalTakesEffect`),
`unmodelled` (an op the spec does not model). `scripts/spec-rootheld.sh
traces`, in `ci` (about 12 s).

The issuer's append path: `org/orgpki`'s member-log tests
(`ISSUER_TRACE_TESTS`: the compare-and-set, a redeem's and a join's
enrolment, a removal, a move, a redeem signed before a removal) record
their issuer's copy of the log with the same hook (`Issuer.AppendLog` is
`orglog.Log.Append`), and `TraceMemberLog.tla` checks them the same way:
a stale entry refused leaves no line, an appended one is an `Append1`.

Not in the traces: `Expire` (a trace line holds no clock; the expiry is
`TestRedeemAfterExpiry` and the Go mutant `redeem-after-expiry`), and the
attacker's `Steal`/`Forge`, which appear only as the entries they sign.

## Environment assumptions

| assumption | relied on by | source |
|---|---|---|
| signatures are unforgeable; only a key's holder signs with it | `Forge` signs only with the issuer key and stolen keys | `spec/proverif/rootheld.pv` |
| SHA-256 is collision resistant: an entry id binds its whole prefix, and not its signature (two lines of one id may differ in it: `Poison`) | entries are `<<prefix, item>>`; `bad` | FIPS 180-4 |
| the honest issuer appends only on its head (compare-and-set) | `Append1`, `StaleSign` | the design, section 3 |
| a file a member wrote (`log.jsonl`, by rename) is read back whole, in its order, after a restart or a crash | `Restart` keeps `seen` and `seqd` | POSIX rename(2) atomicity; `org/internal/orgfiles` `Write` |
| the organisation's log mailbox is the issuer's broadcast: only the issuer writes it, and an honest relay hands its readers what the issuer wrote | `Deliver` under `HonestRelay`, `NoForkAdopted` (a hostile relay can order a verifier's siblings as it likes: `CheckpointOnChain` is then the bound, up to the newest checkpoint) | the design, section 3; the relay server's mailbox rule |
| every member session carries both ends' heads end to end | `Sync` and its fairness | the design, section 2; `spec/proverif/e2ee_tcp.pv` (the session is the members') |
| the sequencer's clock decides a one-shot key's expiry; no verifier check reads a clock, only the entries' own dates | `Expire`, `UseBeforeExpiry` (a hostile issuer holding a stolen, expired, unused one-shot key can still admit one key for its person, until the log holds an entry dated past that expiry: `OneShotUse.tla` `NoUseAfterDate`, `W_QuietLog`) | the design, section 4 ("clock set back") |
| a recovery key is honest | `Rotate` by `Rec` only; no `Steal` of it (`RecoveryKeys.tla` has the thefts) | the design, section 1 "Root custody" |
| a verifier's own clock decides a checkpoint's lapse (the only clock in the verifier's rule); a signer's clock dates it | `Tick`, `Lapsed`, `CheckpointBound` (one clock for all: a verifier clock set forward stops it early, one set back extends the bound by as much; a checkpoint dated after the verifier's clock is not taken, `CheckpointLapses`, so a signer's clock ahead extends nothing in the model and at most the code's five-minute allowance in the field) | owner decision 2026-11-30 (nfltr design doc section 10, question 1, answer (a)) |
| an honest signer's copy holds every removal and the CRL of issuers when it signs a checkpoint (it is the root's or an admin's machine, which signed or fetched them) | `Renew` names `log` and `irev` | the design, section 14 |

## A role change or a removal over two stores (`RoleChange.tla`)

A person's role is on the issuer's roster; what their machines may sign is in
the member log. One act changes both, and a run of it can stop between any two
steps. Authority taken away starts in the log, authority given at the issuer.
The next run of the same act finishes it: the issuer refuses an act its roster
holds already as exactly that, and the run goes on to the log's half. The root
may read the log from the relay, whose copy can be behind, so a run ends well
only on a copy that reached the head the issuer named in its answer. `Init`
also takes the states an earlier release left: a member with an admin key, a
removed person the log still holds.

| property | means | mutant |
|---|---|---|
| `DoneMeansBoth` | "done" is said only when the roster and the log both hold the change | `issuer-only` (a request approved from the dashboard, before), `any-copy` (a copy with nothing to do, of any age) |
| `RetryFinishes` | an act run again ends done, whatever stopped before | `refusal-ends` (a second removal, before) |
| `RemovedHoldsNoKey` | the log removes no person who holds an admin key | the log's own rule (`client/orglog/state.go`) |

1,742 states; `RoleChangeLive.cfg` checks `RetryFinishes`. The code's crash
test (nfltr `TestStoppedPersonActIsFinishedByTheNextRun`) stops a run at each of
its posts, before and after the issuer took it.

## What a removed admin takes with them (`AdminOut.tla`)

An admin may remove any machine, another admin's too, and a revocation counts
on every branch. A removed admin could so sign, on an old head, the removal of
the other admin: a holder refused it, and what that other admin signed since
with it, so a machine they had removed was in again there. An entry refused
for revocations that are refused themselves now takes away what it removes,
and adds nothing. `AdminOut.cfg`: 2,352,443 states.

| property | means | mutant |
|---|---|---|
| `OutStaysOut` | what an honest admin removed stays out, whatever a removed admin signs beside their removal | `refused-undoes` (the rule before) |
| `NoSignatureBack` | a stolen admin key an honest admin removed adds nothing after it, also where the root did not know of that removal and removed the honest admin on an older head | `refused-revokes-nobody`, `contested-adds`, `named-by-the-root` (a checkpoint signed with the root's removal decides which revocations count: the relay and the issuer choose what the root is shown) |
| `RemovedShutsNoneOut` | an admin the root removed shuts nobody out beside that removal | `refused-removes` |

## How many machines a member may have (`MachineLimit.tla`)

The root signs a number with the access rules (`machines` of
`nfltr-org-policy-v1`, 0 or absent: none). The issuer, the log's only
sequencer, reads it in the same step in which it appends a redeem or a pair
act, and refuses one of a member who has as many machines that still renew. No
other holder reads the number: a machine the log holds is a member whatever it
says.

| property | means | mutants |
|---|---|---|
| `NeverAddedPast` | a member's added machine is never one more than the number | `no-check`, `check-at-code` (two codes made while there was room for one) |
| `OnlyRemovalRemoves` | a machine leaves by its removal only: a lower number ends none | `lower-removes` |
| `RefusedCodeStays` | a refused code still enrols once there is room | `refusal-spends` |
| `RoomIsTaken` | a machine whose certificate ended long ago takes no place | `count-lapsed` |
| `AdminsUnlimited` | the owner and the admins are never refused | `limit-admins` |

126,260 states. Releases from before the number:

| older | what it does | safe because |
|---|---|---|
| member | ignores the field, whose signature it checks over the bytes it got | it admits whom the log admits, as a newer one does |
| issuer | carries the number and holds nobody to it; its status has no `machine_limit`, and `nfltr people limit` says so | no machine gets in that no code of the person names |
| command on the root's machine | signs the next rules without the number, which ends it | nobody loses access; `nfltr people limit` sets it again |

Assumed: the issuer is honest about the count (a hostile one may append what the
codes allow, as without a number), and one issuer appends at a time
(`spec/orgmove`).

## A person leaves by themselves (`Leave.tla`)

`nfltr people leave` removes the person's other machines from the member log,
then the machine it runs on, then that machine's membership files. Each removal
is the entry every release takes. A run can stop between any two steps and a
machine of theirs may add another meanwhile, so the machine removes itself only
on a head at which no other is left. A code somebody else made for them does not
die with their machines, so on a head that holds one open the run refuses, until
the code is used or cancelled.

| property | means | mutants |
|---|---|---|
| `CanFinish` | while a machine of theirs is admitted, the one they leave from is, and holds its files | `self-first`, `resign-blind` (an entry refused as stale signed again without a look), `forget-first`, `owner-code-unseen` (such a code looked for at the start only) |
| `DoneMeansGone` | "done" is said only when none is admitted, and none comes back by a code | `code-outlives-maker` (the log's rule: `CodeMakerGone`) |
| `LeaveFinishes` | run again after any stop, it ends done, once such a code is used or cancelled | |

6,702 states; `LeaveLive.cfg` checks `LeaveFinishes`. Assumed: a person leaves
from one machine at a time. The relay ends a removed machine's
credential when it takes the issuer's status, often before the issuer's answer
is read: once this machine sent its own removal, that refusal counts as the
answer. A relay that lies there can only end a leave early, on a machine it
could cut off anyway.

## The version a checkpoint names (`RulesFloor.tla`)

The root signs two numbered lists: the access rules (carried in the issuer's
status) and, where the relay renews machines, the version of rules and
members (carried by the relay). Who carries a list also says, with a key of
its own, that it is the newest one. So an issuer or a relay that lies kept a
removed rule working: the relay up to the version's end (7 days, the relay
server's `HostedRules.tla`), the two together with no end, since an issuer
signs a status of old rules for as long as it likes.

1. The checkpoint (`nfltr-org-checkpoint-v2`) names both numbers. Its signer
   names the highest number it holds the root's signature of, or saw in
   another checkpoint, and never a number only a carrier said.
2. A member keeps for each number the highest it saw in a checkpoint its log
   supports or in a list the root signed, on disk. It takes no older list,
   and goes by none it holds. A checkpoint older than the one held raises the
   number too.
3. A carrier's own word (the relay's stamp) raises nothing that lasts: a
   false high number refuses only while it is the newest word.
4. The root's machine keeps the number of what the root signed as soon as the
   carrier took it (one that refuses it fails the command, and the change is
   not made), so its next checkpoint names it whatever a carrier shows it.
   The model has the two as one step.
5. A restore from a backup takes the root's newest rules from what was last
   published, so the root counts on above every number a member saw.
6. A checkpoint that names no number is refused.

| property | means | mutants |
|---|---|---|
| `NoOlder` | a member goes by no list older than the newest a checkpoint or a signed list showed it, also after a restart | `older-rules`, `list-no-floor`, `newest-cp-only`, `floor-in-memory` |
| `Bound` | carriers that lie and withhold: a `Life` after every signer of checkpoints held the removal, the rule admits no one | `no-number-taken` |
| `RootBound` | the checkpoints signed on the root's own machine: a `Life` after the removal | `root-not-recorded` |
| `RootStands` | no member's floor is above the root's newest list, whatever was said: that list is always taken | `word-is-floor`, `signs-the-word`, `restore-keeps-old` |
| `Recovers` (liveness, `RulesFloorLive.cfg`) | once the liar is gone, every member goes by the root's newest list again | `word-is-floor` |

Witnesses (each violated): `W_Window` (the rule admits after its removal: the
window is real), `W_CpEnds` (only the checkpoint's number refuses), `W_Lapsed`
(the checkpoint withheld: the member admits no one), `W_FalseHigh`,
`W_LaterLower` (a later checkpoint names less than one seen before),
`W_Restored`, `W_DarkSigner`.

**What stays open.** Up to 7 days from the removal: a carrier that lies can
withhold the next checkpoint until the one a member holds lapses. And the
bound counts from the time every admin machine that signs checkpoints held the
removal: one that liars alone keep in the dark goes on signing the old number
(`W_DarkSigner`). The root's own machine is never in the dark.

Abstracted: one number for the two (each has a floor of its own and the same
rule), the checkpoint's signer and log head (`MemberLog.tla`; here every
checkpoint is an honest signer's; a stolen admin key can name a high number,
which the root's next number passes: `orglog.MaxNumber` leaves it
room), a rotation (the floors are the root's and end with it), one member.
`SignerLearns`: an admin machine learns the numbers from the lists it takes.
There is no trace recorder: the Go mutants of the code map bind the rule.

| config | what | distinct states |
|---|---|---|
| `RulesFloor.cfg` | the root's machine signs; carriers that lie; 3 lists, 4 ticks, a life of 2 | 401,338 |
| `RulesFloorAdmin.cfg` | an admin machine signs too, on what the carriers show it; 3 ticks | 1,294,464 |
| `RulesFloorLive.cfg` | the liar is replaced, the issuer moves: `Recovers` | 316,198 |
| `RulesFloorAdminFull.cfg` (nightly, `full`) | `RulesFloorAdmin.cfg` with 4 ticks | 16,290,472 |

## The recovery keys (`RecoveryKeys.tla`)

Three keys decide an organisation: the root and two recovery keys. Two of them
change the third. In
an organisation made before that rule, one recovery key replaces the root, until
the first entry signed by two. The relay and the issuer are the thief's: a member
is shown every chain anybody could sign, in any order.

1. A root is replaced by an entry both recovery keys signed, a recovery key by
   one that the root and the other recovery key signed.
2. A recovery key that made a root alone (the old rule) is that root's hand: the
   two do not count as two keys against the other recovery key.
3. The key changes a holder took stand. One beside them is void, whoever signed
   it, and it revokes nothing. Without that, two valid entries on two branches
   would each revoke the other's signer. A copy is no such entry: a recovery key
   replaced by the same new one, after the same earlier key changes (so by the same
   signers), on another head (`Hist`, `Holds`). `nfltr org recovery-key` makes one
   when the head has moved and it is run again. It is in force already, so it is
   neither void nor refused, and what follows it counts. The first copy keeps its
   place until a later key change is signed after another one.
   A new root has no copies. `nfltr org rotate` makes another root each time, and
   the replaced root did sign entries: a copy of its replacement would say anew
   which of them count, and one recovery key of an organisation made before the
   rule of two could bring back a machine that was removed (`root-copies`).
4. An entry handed over without the chain before it (`Plant`) has no place in
   that order until the chain is here. Else a thief hands one over, the owner
   replaces the thief's key, and the chain that comes last makes the thief's entry
   the first.
5. What stands is in force: the chain a holder goes by holds every key change
   that stands, whatever other entry came first on the same place.
6. An issuer that comes back from an old copy goes on after what the members
   hold. Where the relay's copy and a member's part at a key change it stops:
   which one is right is not to be told from the entries.

| property | means | mutants |
|---|---|---|
| `OneKeyNeverWins` | a member that holds the owner's log keeps to the owner's keys, whatever one live key and every replaced one sign | `one-key-rotates`, `replaced-key-signs`, `first-does-not-stand`, `two-sign-no-switch` (`RecoveryKeysOld.cfg`) |
| `OneKeyEvictsNone` | one stolen key throws no recovery key out, under either rule | `other-key-alone` (the recovery key that stays signs alone), `root-alone`, `own-hand-counts` (`RecoveryKeysHand.cfg`) |
| `ReplacedKeyDead` | a member that saw a key replaced goes by no entry it signed beside or after | `replaced-key-signs`, `first-does-not-stand` |
| `StandingInForce` | a key a member saw replaced is no key of the organisation in anything it goes by | `standing-off-chain` |
| `StandsKept` | a key change that stands goes on standing, but for a restore from an old copy | `place-on-arrival` (`RecoveryKeysHand.cfg`) |
| `RestoreKeeps` | an issuer that was restored goes on after every key change the members hold: no replaced key comes back | `restore-takes-the-copy`, `restore-takes-the-longest` |
| `OnlyByTwo` | a member goes by a key of the thief only when the thief held the keys to change one at a state the member had still to learn was over | `copy-by-anyone` (`RecoveryKeysTwiceOld.cfg`: whoever signs the same new key passes for the owner) |
| `RemovalHolds` | a removal signed by the root in force counts for every member that holds it with what is before it, also after a second copy of a key change (`RecoveryKeysTwice.cfg`) | `copy-is-void` |
| `RemovalStays` | what the owner's log holds on the way to a key change that stands goes on counting, whatever is signed beside it | `root-copies` (`RecoveryKeysTwiceOld.cfg`: a new root has copies too) |
| `LogTaken` | a member that holds the owner's whole log can go by its end | `copy-is-void` |
| `LogSafe` | the owner's log stays the owner's | |

**What stays open.** A member that was off, or came back from an old copy, still
counts a key that was replaced since. A thief with that key and a second one, and a
relay that hides the replacement, misleads it (`W_BehindMisled`). Two live keys
at once are the owner's own power (`W_TwoKeys`). One rotation signed by hand on
two heads is still two: a holder of the first refuses what follows the second.
A holder of the first copy of a recovery key's replacement goes by its chain until
a checkpoint names the other, and again when that checkpoint's signer is removed,
until the next one: machines added since are out that long; removals count. A root
that is replaced after one copy says nothing beside that chain any more, as after
any change: a removal it signed only on the other copy's branch, which no issuer
kept, ends with it.

Abstracted: who admits a machine and the choice among other entries
(`MemberLog.tla`), the checkpoint's life (it names a chain; here a member may go
by any chain the rule lets it), the certificates of the root and the recovery
key (each is inside the entry that names its key, so under both signatures), one
member. `MemberLog.tla` has the choice among other entries without the way to a
standing key change; its traces hold no two key changes. The member that a restored
issuer asks holds the log (`spec/orgmove` `IssuerNotBehindFleet`). A partner that
follows an organisation holds its key changes only, in order. It is this member
but for one thing: it is shown changes without the entries between them, so a
replaced key can sign its copy at any position. It takes no record that holds
fewer changes than its own (`TestReplacedKeysMoveNoPartner`), and a copy only in
the place of the change it copies (`TestACopyPutsNoReplacedKeyBackAtAPartner`): beside the same three
keys, also where its record leaves out a rotation that a later one made moot
(`TestARecordWithoutAnEarlierChangeAndTheOtherCopy`). One that is behind
takes such a copy, as it always took a change by keys replaced since; a person with
the owner's record puts it right (`TestAPersonPutsAMisledPartnerRight`).

| config | what | distinct states |
|---|---|---|
| `RecoveryKeys.cfg` | the rule of two from the first entry; 2 changes by the owner, 1 entry of the thief, 2 thefts, 1 restore | 10,900 |
| `RecoveryKeysOld.cfg` | an organisation made before | 43,676 |
| `RecoveryKeysHand.cfg` | the same; the thief makes two entries, one on the other | 22,632 |
| `RecoveryKeysFull.cfg` (nightly, `full`) | `RecoveryKeys.cfg` with 3 changes by the owner | 230,590 |
| `RecoveryKeysTwice.cfg` | a recovery key's replacement signed on two heads; 1 change by the owner, 1 entry of the thief, 1 theft, 2 other entries of the root | 6,359 |
| `RecoveryKeysTwiceNext.cfg` | 2 changes by the owner, 1 other entry | 28,401 |
| `RecoveryKeysTwiceLog.cfg` | 2 changes by the owner, no thief, 2 other entries | 10,409 |
| `RecoveryKeysTwiceOld.cfg` | an organisation made before; 1 change by the owner, 2 entries of the thief, 1 theft, 1 other entry | 34,354 |

## Which copy came first (`CopyOrder.tla`)

A recovery key's replacement was signed on two heads. An admin added machine M
between them, and the root's removal of that admin, signed on an old head and
refused by the issuer, reaches two holders that have both copies. What is on the
way to a key change that stands counts whatever revokes its signer elsewhere, and
the copy that came first stood. So the holder that took the later copy first let
M in and the other did not, with the same entries and the same checkpoint
(mutant `first-copy-decides`).

Now a holder asks whom it would let in with each copy it holds as the one that
stands, and lets in whom every one of them does. The rest is that of the first
copy: the chain, the sequencer's checks and which checkpoint is taken.

| property | means | mutants |
|---|---|---|
| `OneAnswer` | holders of the same entries and checkpoint let in the same machines, whichever copy came first | `first-copy-decides` |
| `OneAnswerNamed` | the same where the checkpoint names a chain through a copy | `first-copy-decides` |
| `NoMoreThanBefore` | no holder lets in a machine that it kept out before this rule | `any-copy-admits`, `lowest-copy-decides` (the copy nearest the start stands for all) |
| `NobodyOutForACopy` | with no removal of the admin about, a second copy shuts out no machine of the chain that the checkpoint names | `common-way-only` (what is on the way to every copy, and no more) |

`CopyOrder.cfg`: 2 machines, 4 entries, 99,522 states; `CopyOrderFull.cfg`
(nightly, `full`): 5 entries, 1,021,720.

**What stays open.** M is out at both holders: the machine is added again with a
new key (`nfltr machines add`). A removal that the removed admin signed on the way
to one copy counts at each holder that has it. Until a checkpoint names a chain
through a copy, what was added after the last entry that both copies are signed
on is out at every holder of both. Whether a holder takes a checkpoint is still judged by its first
copy: one signed by an admin whose own machine a removed admin added between the
copies can be taken by one holder and refused by the other, whose older one goes on
until a checkpoint of another signer or its lapse (`CheckpointBound`). It lets in
nobody whom the rule before kept out.

## Later kinds of entries (`LaterKind.tla`)

An entry of the second form says under its signature whether it is critical. A
release that does not know the kind stops at a critical one and says so, and
keeps any other in the chain and passes over what it says. The model reads the
same lines with two releases. It holds because a kind that is not critical is
taken whenever the root or an admin signed it (what is wrong inside is ignored),
changes nothing another entry is checked against, and lets nobody in or out.

| property | means | mutants |
|---|---|---|
| `SameAdmitted` | with no critical entry of a later kind, both releases let in the same machines at the same head | `bad-note-refused` (the later release refuses a note with a wrong content), `anybody-notes`, `note-admits`, `note-binds-a-key` |
| `OldIsAPrefix` | the old release's chain is the new one's, or its beginning | `critical-skips-the-line` (it takes another line beside the critical one) |
| `StopsAtCritical` | the old release goes past no critical entry | `mark-not-signed` (a carrier changes the mark), `critical-passed-over` |
| `OnlySignersStop` | nobody but the root or an admin stops a member with a made-up kind | `anybody-stops` |
| `NoteKept` | what was passed over is in the chain | |

`LaterKind.cfg`: 3 lines from anybody, 217,834 states.

## Code map

| spec | code |
|---|---|
| MemberLog.tla (the verifier's rule: `Authorised`, `NotRevoked`, `Valid`, `Says`, `ChainOf`, `Arrive`, `Promote`, `Removed`, `Admit`; the sequencer's `Append1`) | `client/orglog/state.go`, `client/orglog/log.go`, `client/orglog/entry.go` |
| MemberLog.tla (`CancelStart`, `CancelFinish`: cancel an unused add code) | nfltr `orgcli` `cancelcode.go` |
| OneShotUse.tla (`Takes`: every member's rule; `Dated`: the sequencer's) | `client/orglog/oneshot.go`, `client/orglog/state.go`, `client/orglog/log.go` (`Append`), `client/orglog/entry.go` (`at`) |
| AdminOut.tla (`Refused`, `Contested`, `Out`) | `client/orglog/log.go` (`contested`, `removeEverywhere`) |
| RoleChange.tla (`LogStep`, `IssuerStep`, `Check`; a run is one `nfltr people set` or `remove`, or one request approved from the dashboard) | nfltr `orgcli` `peoplelog.go` (`ownerAct`, `do`), `adminpeople.go` (an admin's machine: the removal's last two steps), `org/orgpki/people.go` (`ErrAlready`), `org/orgenrol/order.go` (`SendPeopleAt`) |
| Leave.tla (`Start`, `RemoveOther`, `RemoveSelf`, `Forget`) | nfltr `orgcli` `peopleleave.go`, `admincode.go` (`appendSigned`), nfltr `fleetcli` `logout.go` (`Forget`) |
| Leave.tla (`Join`'s refusal once the maker is out) | `client/orglog/codescope.go` (`covers`) |
| MachineLimit.tla (`Room`, `Count`, `Add`, `Refuse`) | `org/orgpki/machinelimit.go`, `org/orgpki/memberlog.go` (`appendLog`) |
| MachineLimit.tla (`SetLimit`) | nfltr `orgcli` `peoplelimit.go`, `org/orgpki/policy.go` (`TakePolicy`) |
| TraceMemberLog.tla | `client/orglog/trace_on.go`, `client/orglog/trace.go` |
| MemberLog.tla (the verifier after its check: `Open`, `Recheck`, `Restart`) | `client/orgid/verify.go`, `client/orgid/identity.go`, `org/orgmachine/orgmachine.go` |
| MemberLog.tla (`Sync`, `Gossip`: the head exchange of a member session, a peer's entries held) | `client/orggossip/orggossip.go`, `client/orgid/gossip.go`, `client/agent/org.go`, `client/nfnet/org.go` |
| MemberLog.tla (`Cp`, `CpAuthorised`, `CpValid`, `CpTakes`, `Fresh`, `Renew`, `DeliverCp`, `Tick`) | `client/orglog/checkpoint.go`, `client/orgid/verify.go` (`TakeCheckpoint`, `fresh`), `client/orgid/gossip.go`, `client/orggossip/orggossip.go`, `org/orgpki/memberlog.go` (`TakeCheckpoint`: the issuer carries, never signs), `org/orgenrol/memberlog.go` (`SendCheckpoint`, `followLog`) |
| RulesFloor.tla (`fl`, `TakeList`, `SeeCp`, `Goes`, `Restart`) | `client/orgid/newest.go`, `client/orgid/marks.go`, `client/orgid/verify.go` (`keepCheckpoint`, `TakeDelegation`, `stampOK`), `client/orgid/policy.go` (`Keep`, `fresh`, `statusPolicy`), `client/orgid/gossip.go`, `client/orgid/identity.go` (`ReloadNewest`), `client/orglog/checkpoint.go` (`Numbers`) |
| RulesFloor.tla (`Sign`, `SignerLearns`) | `client/orgid/verify.go` (`SignCheckpoint`), `org/orgenrol/checkpoint.go` (`learnNumbers`) |
| RulesFloor.tla (`RootSign`, `Restore`) | nfltr `orgcli` `checkpoint.go` (`noteRules`, `ownNewest`), nfltr `transportcli` `org_redate.go` (`noteVersion`), `org/orgpki/restore.go` (`newerRules`) |
| MemberLog.tla (`Append1`, `StaleSign` at the issuer: the sequencer's compare-and-set, a leaf only for a logged key; a verifier holding no log admits no one, `client/orgid/verify.go` `logAdmits`) | `org/orgpki/memberlog.go`, `org/orgissuer/store.go` (`MemberLogFile`), `org/orgenrol/memberlog.go`, `client/orglog/state.go` (`OneShot`) |
| RecoveryKeys.tla (`RuleOK`, `Apply`, `hand`) | `client/orglog/keys.go`, `client/orglog/state.go`, `client/orglog/entry.go` |
| RecoveryKeys.tla (the root a member goes by) | `client/orgid/verify.go` (`checkLoggedRoot`, `pinLog`), `client/orgid/partner.go` (`Take`), `client/orgid/crossgrant.go` (`vendorPinned`) |
| RecoveryKeys.tla (the owner's changes) | nfltr `orgcli` `recoverykey.go` |
| RecoveryKeys.tla (`Fix`, `Views`, `Now`, `Show`, `Plant`) | `client/orglog/log.go` (`take`, `place`, `result`), `client/orglog/checkpoint.go`, `client/orglog/record.go` (a partner) |
| RecoveryKeys.tla (`Hist`, `Holds`) | `client/orglog/keys.go` (`history`, `holds`, `inForce`, `standing`), `client/orglog/record.go` (`holdsChange`), `client/orgid/partner.go` (`Take`) |
| CopyOrder.tla (`Admit`) | `client/orglog/log.go` (`result`, `resultWith`), `client/orglog/keys.go` (`stand`), `client/orglog/state.go` (`only`) |
| RecoveryKeys.tla (`RestoreIssuer`) | `org/orgpki/restore.go` |
| LaterKind.tla (`Read`, `Known`) | `client/orglog/entry.go`, `client/orglog/state.go`, `client/orglog/log.go` |

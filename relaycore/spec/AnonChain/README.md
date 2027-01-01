# AnonChain.tla: relay chaining of an anonymous share

Owner requirement 2026-12-10: every user connects to the relay that suits
it (nearest, least loaded, same zone or not); the relays carry the share
between them (chaining), a relay-to-relay leg may use several parallel
connections (stripes), and E2EE is unchanged (relays forward ciphertext).

`AnonChain.tla` models one share. The sender opens it at a listed relay
with room (home; a full relay answers ErrBusy and the sender picks
another); the code names home's relay id. Each claim dials any listed relay
(the entry) with the code; a relay that is not home forwards the claim, home
itself or (from the entry only) one listed gateway that then goes to home,
at most `MaxHops` relay-to-relay legs. The claim travels on stripe 1.
Home pairs the first claim that reaches it while the share is open and
refuses every other: pairing happens once per session. The other stripes
then join the paired session (send `spec/XferAnon.tla`'s stripe slots j
inside one CPace session; relay-core `spec/proverif/anon_xfer.pv`): each
stripe has its own connection on the end legs (receiver-entry,
home-sender) and its own stream on every relay-relay leg. Relay-to-relay
legs reuse link's chaining (`FeatureChain`, `Chain`, `ForwardConfig.MaxHops`)
over quiclink: a small pool of long-lived QUIC connections per relay pair
(`Config.Conns`, about 4; measured between two regions with BBR: 1 connection
80-96 MB/s, 4 connections 140-165), relay-authenticated, shared by every
session; each stripe-leg is a stream on one of them, opened for that
stripe and that session only, so stripes of one session may ride
different pool connections. A pool connection's death kills every stream
on it, of every session; each such session loses only those stripes.
Every node holding a stripe closes its connections of that
stripe, in one step, as soon as it sees one die; a refusal is home's
close. A stripe's death ends only that stripe: the receiver puts its
unread part back in the pool and another stripe fetches it (XferAnon's
refetch rule). The session ends on the commit (XferAnon `Finish`, then
the typed, acked END end to end), when its last stripe dies, on cancel,
on expiry, or when home is lost. The PAKE, the records and their E2EE are out of scope: they
are `AnonShare.tla`, `AnonAck.tla`, `AnonDirect.tla` and
`spec/proverif/anon_share.pv` (spec/README.md), unchanged by chaining since
the relays see only ciphertext; here a claim that reaches an open share
pairs. A second claim stands for a second receiver or for the same receiver
retrying through another relay.

In code: `core/relaychain` is the entry's and home's
side (claim and carrier legs over a quiclink pool, `peerlink.Forward` with
`MaxHops` 2, relays named by their pinned identity keys, `relaylist.Relay.Pin`);
`anonshare.Client.ClaimVia` claims through the entry. Record version 1
carries one stream a party (`anonshare.Conn.MaxStreams`): the stripes
(`Join`) wait for `CapMultiStream`; each stream is then one more carrier,
one more pool stream on the least loaded connection. The restart's "code
lost" (`LostDistinct`) is open question 5.

An app's share (`Client.App`, `Rendezvous.OpenApp`) is an open like any other
here: home without room for apps is a full home, and one cut at the apps' bytes
of the day ends as a session that home lost (`spec/AppPool.tla` has the counts).

## The chain to single switch

Home's answer to a chained claim carries a chained token and an "alt"
offer of kind `"relay"` naming home itself (`anonshare.AltRelay`: a word
that home takes the move; the receiver dials home at its own signed list's
URL and pin, `Client.HomeBase` and `HomePin`, never at the offer's, which
the entry could forge); the
receiver's carrier runs receiver -> entry -> (chain leg, a QUIC stream on
the pool) -> home. The `"relay"` alt is dialled when that carrier breaks
(the entry dies: TCP RST to the receiver; or the relay-to-relay leg or its
pool connection dies: the QUIC stream reset runs back to the entry, which
closes the receiver's connection): the receiver re-dials its carrier
directly at home with the same end token (`Redial`). Home serves it as a
takeover: it closes the old (chained) carrier leg first, so neither home
nor the entry keeps an orphan leg (`NoOrphanLegSafe`, `NoOrphanLeg`), then
splices the new carrier to the sender. The records resume from the ack
(`CarrierResume.tla`, `AnonAck.tla`): the sender resends its unacked
records in order, records in flight on the old carrier are gone, the
receiver drops a record at or below its last (`NoLossDupReorder`). A
direct carrier that breaks is re-dialled the same way at home. Single to
chain is not modelled: it would be a fresh claim, and the code is burned
at the first pairing (`PairOnce`).

The claim and its carrier are two legs that the entry opens for one request
of the receiver's, whose connection is the carrier from the answer on. A
receiver that lost its connection before the answer came claims at home with
the same claim id: home hands it the end it made for that id
(`spec/ClaimCarrier.tla`), which is the first pairing still, not a second
(`PairOnce`), and serves the new carrier as a takeover, as `Redial` does. A
receiver from before this claims at the entry with a request of its own and
brings its carrier with the token: the same two legs, one after the other.

A relay dying mid-chain (`MidChainDeath`): the entry's death falls back to
home directly as above (or, if home ended the session first, both parties
hear "share ended, send again"); home's death ends the share for both
parties with "share ended, send again" (`RecvEnds`, the sender's
`SenderSees`), never "committed" with missing records: no partial file is
kept as complete.

The pass is presented only at the open, at home, and spent at the issuer
keyed by (pass, share id) (`spec/PlusPass.tla`'s spend; idempotent per
(pass, share)). A chained claim, a re-dial and a sender retry of the same
share at another relay (`OpenFail`, then `Open`) spend nothing more:
`PassSpentOnce` (the issuer's spent set holds one key). No relay on the
path forwards a pass: `Forward`, `Arrive` and `Redial` carry none.

`AnonChainSwitch.cfg` (safety) and `AnonChainSwitchLive.cfg` (liveness)
set `Switching = TRUE` and `Recs = 2`; the other configs set
`Switching = FALSE`, `Recs = 0` (no record layer, no re-dial, no failed
open), and their state spaces are the earlier ones.

## A sender that is away

A phone suspends an app soon after it leaves the screen. Home keeps such a
sender's share for up to 10 minutes (`spec/SharePark.tla`: the word PARK, its
bound, the cap on such shares), and over a chain three things may meet it:

- A claim arrives through an entry while the sender has no connection to
  home. Home pairs it as ever (`Arrive` never looked at the sender); the
  entry's leg waits, and its count of the claim stays open until the
  sender's device judged the code (`outcomeWait`).
- The receiver's chained carrier breaks, or its own phone leaves the app, and
  it re-dials at home (`Redial`) while the sender is still away.
- The sender's connection comes back (`SenderBack`) to the session that home
  kept: the same one, never opened again (`park-rearm`).

The word is home's alone: an entry and a gateway pass a paused end's frames
as bytes and never hear of the pause, so no relay but home keeps state for
it. `HomeSees` may end the share at any time in between, which stands for the
pause's bound. `AnonChainPark.cfg` sets `Parking = TRUE`; the other configs
set it `FALSE`, and their state spaces are the earlier ones.

## The hop end-ack

Every pool connection speaks quiclink's `ALPNEndAck` (both TLS configs of
`core/relaychain/tls.go` offer it): a stream's `CloseWriteSync` is
`CloseWrite`, then the wait for the far end's acknowledgement ('E' on the
connection's control stream), sent once the far end read every byte and
the FIN; a relay that joins two legs (`peerlink.Join`: the entry's splice
of the receiver's TCP carrier onto its stream to home, a gateway's
`peerlink.Forward`) holds its inward leg's acknowledgement (`HoldEndAck`)
until its own `CloseWriteSync` onward returned nil (`AckEnd`). Home's
`anonshare.ServeStream` reads its leg to the FIN, which acknowledges it
(no hold at an end). So a relay's sync on a leg returns nil only once
every relay after it, home included, read the end and every byte before
it (`EndAckTruth`); a hop never acknowledges ahead of its onward peer
(`HopHoldsAck`).

`AnonChainEndAck.cfg` sets `EndAck = TRUE` and models one end: the
receiver's last upward unit and half close on the paired chain's stripe 1
(the carrier), passed relay to relay up to home (entry, gateway, home:
three listed relays, one claim, one stripe). One unit stands for the
bytes; a leg's death stops its end there (no 'E' comes: the sync fails,
the join aborts the other side, `Cut`). The other configs set
`EndAck = FALSE`: the end-ack actions are never enabled and their state
spaces are the earlier ones. The downward end (home's `CloseWrite` after
its END, `lingerClose`) waits for no acknowledgement: it is not modelled.

## Model

| action | Go |
|---|---|
| `Open(r)` | the sender opens at relay r; a full relay refuses (`Rendezvous.Open`, `ErrBusy`) |
| `BgOpen(r)` | other sessions at r, inside its cap |
| `Begin(c, e)` | claim c dials listed relay e with the code and home's id, on stripe 1; past `AttemptCap` claims from one source the entry refuses it at the edge (`limited`) (not written). The model counts every claim; the code gives a claim that paired back (`Limits.FailedClaims`, `outcome`), so it takes at most `AttemptCap` that did not |
| `Forward(c, n)` | a relay that is not home forwards the claim to n on stripe 1: a new stream on pool connection k of the pair, dialed if down (link `Forward`/`OpenChain`, `ForwardConfig.MaxHops`; quiclink `pick`) |
| `Arrive(c)` | home pairs the first claim (`Rendezvous.claim`'s burn) or refuses; past `HolderCap` forwarded claims via one forwarding relay it refuses (`limited`); after a restart it answers "code lost" (`lost`) |
| `Join(c, j)` | stripe j joins the paired session along the claim's relays, naming the session, with a new stream on a pool connection of each relay-relay leg: no new pairing, no new admission (not written) |
| `Assign(c, j)` | the receiver gives stripe j a part from the pool (XferAnon `Open`) |
| `Stream(c, j)` | stripe j moves its part end to end, charged to the quota at home |
| `Commit(c)` | every part received: the typed END on a whole stripe, acked end to end; both ends close every stripe |
| `Cut(c, i, j)` | position i sees a connection of stripe j gone (at home: the sender's stripe j, or the session ended) and closes its connections of stripe j only; at the receiver the stripe's part goes back to the pool (not written: link `JoinClose.tla`'s per-hop close, per stripe) |
| `HomeSees` | home holds no stripe of the paired session (the last died), or the sender's connection is gone before pairing: the session ends |
| `SenderSees` | the sender has no connection to home left: it ends |
| `SenderEnd` | the sender cancels |
| `ReceiverEnd(c)` | the receiver cancels |
| `Expire` | the share's deadline at home (`AnonShare.tla`'s timers) |
| `Die(c, l, j)` | one connection of leg l, stripe j dies |
| `DieSender(j)` | the home-sender connection of stripe j dies |
| `SenderBack` | a sender that was away dials home again and gets its end of the kept share (`HTTPMailbox`'s carrier re-dial after `Back`) |
| `PoolDie(e, k)` | pool connection k of relay pair e dies: every stream on it dies, of every session (quiclink `conn.end`) |
| `OpenFail(r)` | the sender presents the pass at r, r spends it at the issuer (key (pass, share)) and fails before the share opens; the sender retries the same share elsewhere (`Open`) |
| `Send(c)` | the sender sends its next record on the receiver's carrier (chain or direct) |
| `Deliver(c)` | the receiver reads a record: one at or below its last is a duplicate, dropped (AnonAck) |
| `AckBack(c)` | the receiver's ack reaches the sender (it may lag) |
| `Redial(c)` | the receiver, its carrier broken, dials home's `"relay"` alt with the same end token; home's takeover closes the old carrier leg, splices the new one; the sender resends from its acked record (`HTTPMailbox` carrier re-dial; relaychain's takeover) |
| `DieDirect` | the direct carrier's connection dies |
| `DCut(e)` | an end of the direct carrier sees it gone (home: also the session or the sender's connection) and closes its end |
| `RecvEnds(c)` | the receiver, with no carrier, finds the share over at home (its re-dial refused): "share ended, send again" |
| `UpWrite(c)` | the receiver writes its last upward unit on its carrier (stripe 1, leg 1: TCP) |
| `UpFin(c)` | the receiver half-closes its carrier (FIN after every unit) |
| `HopCopy(c, i)` | relay i (entry or gateway) copies a unit from leg i onto leg i+1 (`peerlink.Join`) |
| `HopFin(c, i)` | relay i reads leg i's FIN after every unit and passes it on: `CloseWriteSync` on leg i+1 starts, leg i's acknowledgement held (`HoldEndAck`) |
| `HomeRead(c)` | home reads a unit off its inward leg (`anonshare.ServeStream`) |
| `HomeEnd(c)` | home reads the FIN after every unit and acknowledges it (quiclink `readEOF`: 'R', 'E'); over a relay-relay leg the 'E' reaches the previous relay's sync |
| `HopAck(c, i)` | gateway i's `CloseWriteSync` onward returned nil: it acknowledges its inward leg's end (`AckEnd`); the entry's inward leg is TCP, no acknowledgement |
| `Restart(r)` | relay r restarts and forgets every chain and session it held; at home the share is lost (`ss = "lost"`, the code is burned) and the paired claim is told "code lost: ask the sender for a new code" (`lost`), a terminal outcome apart from a pairing failure (`refused`) |

All claims of the model come from one source (the worst case: one client
retrying a code through every relay); the entry keys `tries` by the
client's address, so other sources have their own counters. Home sees no
client address on a forwarded claim (none is on the wire): it keys `hc` by
the forwarding relay (the authenticated peer of the pool connection),
summed over all its pool connections. `MaxHops` is pinned to 2 (`ASSUME`).
A pool connection exists only between two listed relays; a forward or a
join dials a dead slot on demand (no separate redial action). Other
sessions on the pool are abstract (`bg`); the second claim is the other
session whose streams share a pool connection with the paired one.

`Faults` bounds the deaths, ends, expiries and restarts of one behaviour
(1 in the configs); the closes they cause are not bounded. A part is
XferAnon's chunk set of one stripe, moved whole; records, keys, pn and
verification are XferAnon's and anon_xfer.pv's.

## Invariants and properties

| name | the requirement |
|---|---|
| `PairOnce` | a code pairs at most once across all relays |
| `HopsBounded` | no claim crosses more than `MaxHops` (2) relay-to-relay legs |
| `NoLoop` | no claim visits a relay twice |
| `ListedOnly` | a relay forwards only to listed relays (mutual auth assumed) |
| `CapHonoured` | no relay admits past its cap |
| `CountedOnce` | a chained session counts once, at home, whatever its stripes |
| `QuotaOnce` | the quota is charged once, at home |
| `StreamWhole` | no unit moves on a stripe with a connection gone |
| `JoinOwn` | every stripe home attaches belongs to the paired claim's session |
| `Accounted` | every part is received, in the pool, or with exactly one stripe: none lost on a stripe's death |
| `Once` | no part received twice |
| `ForwardLimited` | an entry takes at most `AttemptCap` claims per source; home takes at most `HolderCap` forwarded claims per forwarding relay |
| `PoolAuthed` | pool connections join listed (authenticated) relays only |
| `StreamOnPool` | a live relay-relay stream rides a live pool connection: a pool death kills every stream on it |
| `PoolDeathScoped` | a pool death kills only the streams on that connection: other connections' stripes live on |
| `NoMix` | a stream carries one session's data, never another claim's |
| `LostDistinct` | only a home restart tells a claim "code lost"; the paired claim is told so; a refusal means another claim paired or the share ended before any restart |
| `NoLossDupReorder` | the receiver's delivered records are a prefix of the sender's sent ones (1, 2, ...), across any number of switches |
| `NoOrphanLegSafe` | home never holds the direct carrier and a leg (or its hold) of the old chain together: after a switch home holds one carrier for the receiver |
| `MidChainDeath` | the receiver commits only with every record and never after home died; once the share ended or home died it hears "send again" (or it cancelled); the sender is done only with the receiver's commit |
| `PassSpentOnce` | the issuer's spent set holds one key per pass across every hop, re-dial and retry, and one once the share is open |
| `EndAckTruth` | a relay's `CloseWriteSync` on a relay-relay leg returns nil only once every relay after it, home included, read every unit written onto that leg and the FIN: no data lost at a hop's end |
| `HopHoldsAck` | a gateway acknowledges its inward leg's end only after its own `CloseWriteSync` onward returned nil |
| `NoOrphanHalf` (liveness) | a refused, limited or lost forwarded claim is torn down at every relay |
| `NoOrphanLeg` (liveness) | a stripe with a connection gone is torn down on every leg (that stripe only); after a switch the old chain's leg closes at the entry too (the reset runs back), and a dead direct carrier closes at both ends or is replaced by a re-dial's takeover |
| `SessionEnds` (liveness) | once no stripe is whole, or the session ended, was lost or committed: every connection closes and the session is over |
| `Commits` (liveness) | with a live stripe path (and no more faults) the session commits |
| `ClaimSettles` (liveness) | a claimed share either pairs or ends |

Liveness holds under weak fairness of the relays' and ends' reactions
(`Forward`, `Arrive`, `Cut`, `HomeSees`, `SenderSees`, `Assign`,
`Stream`, `Commit`); deaths (pool deaths too), ends, restarts, joins and
other sessions are the environment's. The liveness config replaces `BgOpen` with `NoBg`
(the cap is the safety configs').

| config | what | TLC (4 workers) |
|---|---|---|
| `AnonChain.cfg` | safety: 3 listed relays + 1 unlisted, 2 claims, 2 stripes, 1 part, 1 pool connection per pair, `AttemptCap = HolderCap = 1`, symmetry, `VIEW` | 3,276,977 states, 687,887 distinct, 2 min 22 s |
| `AnonChainPool.cfg` | safety: as `AnonChain.cfg` with 2 pool connections per pair, no other sessions, no restarts | 1,346,726 states, 318,772 distinct, 1 min 4 s (symmetry with `VIEW`: the count follows the state's fingerprint; without `SYMMETRY` 32,223,151 states, 7,626,310 distinct, as before the end-ack's variable) |
| `AnonChainHops.cfg` | safety: 4 listed relays, 1 claim, 1 stripe, 1 pool connection (a loop-free path longer than MaxHops) | 35,721 states, 10,152 distinct, 2 s |
| `AnonChainLive.cfg` | liveness: 3 listed relays, 1 claim, 2 stripes, 1 part, 1 pool connection per pair, no other sessions | 71,203 states, 27,730 distinct, 51 s |
| `AnonChainSwitch.cfg` | safety of the switch: 2 listed relays (entry, home), 1 claim, 1 stripe (the carrier), 0 parts, 2 records, 2 faults, no other sessions, symmetry, `VIEW` | 77,043 states, 34,462 distinct, 9 s |
| `AnonChainSwitchLive.cfg` | liveness of the switch: as `AnonChainSwitch.cfg`, `NoOrphanHalf`, `NoOrphanLeg`, `ClaimSettles` | 154,076 states, 68,922 distinct, 37 s |
| `AnonChainPark.cfg` | safety with a sender that leaves and comes back: 2 listed relays (entry, home), 2 claims, 1 stripe (the carrier), 0 parts, 1 record, 2 faults, no other sessions, symmetry, `VIEW` | 1,951,122 states, 637,942 distinct, 1 min 50 s (3 workers, a loaded VM) |
| `AnonChainEndAck.cfg` | safety of the hop end-ack: 3 listed relays (entry, gateway, home), 1 claim, 1 stripe (the carrier), 0 parts, 0 records, 1 fault, no other sessions, symmetry, `VIEW` | 9,167 states, 4,776 distinct, 1 s |

Times on the shared Mac (4 workers). `-coverage 1`: every action
taken in `AnonChain.cfg` and `AnonChainLive.cfg` but the switch's
(`OpenFail`, `Send`, `Deliver`, `AckBack`, `Redial`, `DieDirect`, `DCut`,
`RecvEnds`: `Switching = FALSE`); `Join` not in the one-stripe
`AnonChainHops.cfg` and the switch configs, `Assign` and `Stream` not in
the switch configs (no parts: the records stand for them); every switch
action taken in `AnonChainSwitch.cfg`; the end-ack's (`UpWrite`, `UpFin`,
`HopCopy`, `HopFin`, `HomeRead`, `HomeEnd`, `HopAck`) only in
`AnonChainEndAck.cfg` (`EndAck = FALSE` elsewhere), `SenderBack` only in
`AnonChainPark.cfg`; in `AnonChainEndAck.cfg` every action is
taken but the switch's, `Join` (one stripe), `Assign` and `Stream` (no
parts) and `BgOpen` (`NoBg`). `VIEW View` drops stream entries of dead
legs, which no action reads again (safety configs only: no `VIEW` with
liveness).

## Mutants

`scripts/spec.sh mutants` puts each bug back; each must be caught by the
invariant named.

| mutant | the bug | caught by |
|---|---|---|
| `rearm` | home re-opens the share when the paired session's last stripe died (to let the receiver retry via another relay) | `PairOnce` |
| `count-forward` | a forwarding relay counts the chained session too | `CountedOnce` |
| `count-conn` | a relay counts its pool connections as sessions | `CountedOnce` |
| `cap-per-stripe` | home counts each stripe of the session against its cap | `CountedOnce` |
| `no-cap` | `Open` past the cap | `CapHonoured` |
| `charge-hops` | every relay on the path charges the quota | `QuotaOnce` |
| `half-stripe` | a stripe moves a unit with one of its legs gone | `StreamWhole` |
| `join-other` | home attaches a stripe dialed by another claim (a stripe joins a different session) | `JoinOwn` |
| `lost-on-death` | the receiver drops a dead stripe's part instead of refetching it | `Accounted` |
| `no-ack` | a received part stays the stripe's and is received again | `Once` |
| `loop` | a gateway forwards to any relay but itself | `NoLoop` |
| `pool-unlisted` | a relay takes a pool connection from (and so forwards to) a relay outside the list | `PoolAuthed` |
| `no-hop-limit` (`AnonChainHops.cfg`) | gateways forward to gateways, no hop count | `HopsBounded` |
| `keep-half` (`AnonChainLive.cfg`) | a forwarding relay ignores a refusal from its next hop and keeps its half | `NoOrphanHalf` |
| `keep-stripe` (`AnonChainLive.cfg`) | a relay keeps its inward connection of a stripe whose outward one died | `NoOrphanLeg` |
| `home-keeps-share` (`AnonChainLive.cfg`) | home keeps the paired session (and the sender) when its last stripe died | `SessionEnds` |
| `stripe-ends-session` (`AnonChainLive.cfg`) | one stripe's death ends the whole session | `Commits` |
| `queue-second` (`AnonChainLive.cfg`) | home holds a claim for a share that is not open instead of refusing it | `ClaimSettles` |
| `no-edge-limit` | the entry forwards every claim of a source | `ForwardLimited` |
| `no-holder-limit` | home takes every forwarded claim of a forwarding relay | `ForwardLimited` |
| `lost-as-ended` | a home restart ends the share like an expiry; the paired claim is not told "code lost" | `LostDistinct` |
| `lost-as-refused` | a claim reaching a restarted home is refused as a pairing failure | `LostDistinct` |
| `pool-death-pair` (`AnonChainPool.cfg`) | one pool connection's death kills every connection's streams of the pair | `PoolDeathScoped` |
| `pool-death-spares` (`AnonChainPool.cfg`) | a stream lives on after its pool connection died | `StreamOnPool` |
| `reuse-stream` (`AnonChainPool.cfg`) | a relay puts a stripe on a live stream another claim (session) opened on that connection | `NoMix` |
| `limit-per-conn` (`AnonChainPool.cfg`) | home counts `HolderCap` per pool connection, not per forwarding relay | `ForwardLimited` |
| `no-takeover` (`AnonChainSwitch.cfg`) | home attaches the re-dialled carrier without closing the old chained leg: two carriers at home | `NoOrphanLegSafe` |
| `no-gap-check` (`AnonChainSwitch.cfg`) | a record past a gap (a dropping relay on a hop, or a re-dial that went on from the sender's next record: the old `resume-no-ack`, healed by this check and the receiver's RESUME from its offset) is delivered as the next | `NoLossDupReorder` |
| `stall-resend` (`AnonChainSwitch.cfg`) | with records on their way the sender takes the quiet for a loss and resends from its acked one (a stall is not loss: ShareCore.tla) | `NoStallResend` |
| `no-dedup` (`AnonChainSwitch.cfg`) | the receiver keeps a resent record it already has: a duplicate | `NoLossDupReorder` |
| `lost-committed` (`AnonChainSwitch.cfg`) | after home died the receiver keeps its partial file as complete | `MidChainDeath` |
| `chain-spends` (`AnonChainSwitch.cfg`) | a chained claim spends a pass at the issuer again (keyed by the claim) | `PassSpentOnce` |
| `spend-per-relay` (`AnonChainSwitch.cfg`) | the issuer keys a spend by (pass, relay): the sender's retry at another relay spends again | `PassSpentOnce` |
| `keep-direct` (`AnonChainSwitchLive.cfg`) | home keeps a dead direct carrier | `NoOrphanLeg` |
| `keep-stripe` (`AnonChainSwitchLive.cfg`) | as above, with switching | `NoOrphanLeg` |
| `park-rearm` (`AnonChainPark.cfg`) | home opens the share again for a sender that is back, and a second claim pairs | `PairOnce` |
| `sync-before-ack` (`AnonChainEndAck.cfg`) | `CloseWriteSync` returns nil at its `CloseWrite`, before the far end's 'E' | `EndAckTruth` |
| `hop-acks-early` (`AnonChainEndAck.cfg`) | a gateway acknowledges its inward end once it passed it on, without its onward sync | `HopHoldsAck` |

The code's side of these mutants (relays, legs, pool):
`core/relaychain/testdata/relaychain-mutants.txt` (`make test-go-mutants`):
`no-hop-limit`, `loop`, `pool-unlisted` (and `dial-unpinned`, home's key
unchecked), `claim-at-entry` (double pairing: the entry claims a code
number of its own), `no-edge-limit`, `no-holder-limit`, `keep-stripe`
(an orphan leg), `pool-one`, `home-uncounted` and `home-bytes-uncounted`
(home's metrics miss a chained claim or its carried bytes; the quota stays
charged once, at home: `TestChainQuotaOnceAtHome`, `QuotaOnce`).

Witnesses (each must be violated: the states the invariants guard are
reached): `WitnessChained` (paired over 2 relay-to-relay legs),
`WitnessBusy` (opened elsewhere while a relay is full), `WitnessRefused`
(a forwarded claim refused), `WitnessParallel` (both stripes whole over
a chain), `WitnessSurvived` (committed over a chain after a stripe
died), `WitnessRefetched` (committed after a part went back to the pool), `WitnessRestartTorn` (a chain torn down after its entry restarted),
`WitnessEdgeLimited` (a claim refused at the edge), `WitnessHolderLimited`
(a forwarded claim refused by home's per-forwarder limit), `WitnessLost`
(both claims told "code lost" and torn down); in `AnonChainPool.cfg`:
`WitnessShared` (two claims' live streams on one pool connection),
`WitnessPoolSurvived` (committed after a pool death killed one of the
session's streams); in `AnonChainSwitch.cfg`: `WitnessSwitched`
(committed after a chain to single switch), `WitnessEntryDied` (committed
after the entry died mid-chain), `WitnessResent` (committed after a
resent duplicate was dropped), `WitnessTakeover` (committed after a
takeover closed a leg home still held), `WitnessRedialDirect` (committed
after a second re-dial, while direct), `WitnessHomeDied` (home died
mid-chain, both parties told "send again"), `WitnessRespent` (committed
with the pass presented twice, spent once); in `AnonChainPark.cfg`:
`WitnessParked` (committed over a chain, the claim paired while the sender
was away); in `AnonChainEndAck.cfg`:
`WitnessEndAcked` (the entry's sync returned nil over a gateway, a unit
carried end to end).

## ChainClaim.tla: a start whose receiver is cut

`ChainClaim.tla` models the start of one share, frame by frame: a receiver
claims the code through another relay (the entry) or at the code's relay
(home), and the two sides exchange PAKE and CONFIRM up, PAKE, CONFIRM,
ADDRESS and OFFER down. Nobody writes one of them again: each side waits
for the other's. The receiver's connection is cut at any moment, twice at
most, with whatever is on it.

What it found: a chained carrier did not resume its hop
(`spec/CarrierResume.tla` was direct carriers' alone), so a cut while the
two sides paired lost a frame for good, and the start ended after 45 s,
as a used or wrong code, or not at all. The same was true of a WebSocket
carrier, a browser's only one, with no chain at all.

The proof of the same receiver is what it already has, so there is no new
message: before it read the claim's answer the claim's id (128 random
bits, `spec/ClaimCarrier.tla`), good only until a frame of its came; after
that the end's token, which the answer brought. What is new is who keeps
frames. The keep needs both ends of the hop to agree, and a chained
carrier's far end is home: the entry says on its legs that the party asked
(`resume` in the leg's header), and home says in the claim's answer that
it does it. The ask is a field of the claim, not the carrier's
`Carrier-Resume`: an older receiver sends that header on every claim and
does not read home's word. A WebSocket's two sides agree by its
subprotocol. An older
relay on either side leaves it out, and the start is as it was: a lost
frame ends it within a minute (`ChainClaimOlder.cfg`).

| action | Go |
|---|---|
| `Ask` | `core/anonshare` `Client.ClaimVia`, `HTTPMailbox.claimOnce`: the same id again, at home once its carrier broke |
| `Take`, `Serve` | `core/anonshare` `ServeClaim`; chained: `core/relaychain` `Chain.forward`, `Chain.homeClaim`, then the carrier's leg |
| `LateLeg` | `Chain.forward`'s carrier leg, opened though the party is gone |
| `Read` | `core/anonshare` `HTTPMailbox.claimOnce` (the answer's `resume`) |
| `Reopen` | `HTTPMailbox.run` (`resend`), `serveDown`'s and `serveUp`'s FROM |
| `Write`, `HomeRead`, `SenderSays`, `Take1` | the mailbox's frames, kept until the other side's ACK (`resume.go`) |
| `EndsAtGap`, `GiveUp` | send's `share.Claim` and the client's `HandshakeWait` on each frame it waits for |
| `Cut`, `Finds` | the party's connection cut; the relay finding it dead |

Invariants: `OneGuess` (the code is taken once: no second guess),
`OnlyItsOwn` (no other claimer is served or has the token), `EachOnce` and
`OneQuestion` (no frame twice, one offer shown), `NeverBurned` (the owner
is never told its code is used), `NeverLost`; properties `AlwaysStarts`,
and with an older relay `Starts` (it starts, or it is told).

Mutants: `chain-unresumed` (the code before), `entry-drops-ask` (home's
answer says yes, the carrier's leg does not ask), `home-silent` (home
keeps, the receiver is not told), `no-skip` (a frame both have is read
twice), `any-id` (another claimer's id has the end), `rearm` (a claim that
is asked again is a new guess), `no-bound` (the wait for the ADDRESS or
the OFFER has no end). An id taken after the first frame changes nothing
here; what it would break is `ClaimCarrier.tla`'s mutant `late-takes`.
Witnesses: `W_CutAndStarted`, `W_AskedAgain`, `W_LateLeg`,
`W_OtherRefused`, `W_Lost`.

## Environment assumptions

| assumption | source |
|---|---|
| TCP/QUIC: a peer's close or death is seen by the other end of that connection (eventually: keepalive, carrier silence; each side of a share carrier bounds its reads by 3 pings, the party pinging up as the relay pings down) | RFC 9293 3.6, RFC 9000 10; `core/anonshare/serve.go` `carrierSilence`, `serveUp`; `core/anonshare/client.go` `clientCarrier.ping` |
| a node can close all its connections of one chain together (one context) | Go `context` cancellation |
| relays authenticate each other; a relay forwards to and accepts forwards from relays in the signed relay list only | `core/relaylist/relaylist.go` `Verify`, `Lookup` |
| QUIC: a connection's close or death ends every stream on it; a stream reset ends that stream only | RFC 9000 10, 19.4; quiclink `conn.end` |
| a stream is opened for one session: a relay maps a stream to the one chain it opened it for | link `Chain` (one `Session` per stream) |
| a restart loses all session state (in-memory rendezvous) | `core/anonshare/rendezvous.go` |
| the code's E2EE and PAKE are end to end, relays see ciphertext only | `spec/proverif/anon_share.pv` |
| QUIC: a pool connection's death resets every stream on it, and the reset reaches the entry, which closes the receiver's connection (the switch's trigger) | RFC 9000 10, 19.4 (RESET_STREAM); quiclink `conn.end` |
| TCP: an entry relay's death reaches the receiver as a RST (or, host gone, as carrier silence within 3 pings) | RFC 9293 3.5.2-3.5.3; `core/anonshare/client.go` `clientCarrier.ping` |
| the issuer's spend is idempotent per (pass, share) within its retry window: a second spend of the same share answers as the first | `core/pluspass/spent.go` `spend`, `RetryWindow`; `spec/PlusPass.tla` |
| QUIC: a stream delivers its bytes in order and its FIN after every byte; a stream's or its connection's death discards what is unread | RFC 9000 2.2, 3.2, 19.4; quiclink `readEOF` |
| the receiver's carrier re-dial carries its ack; the sender resends from its acked record in order; records carry sequence numbers | `spec/CarrierResume.tla`; `core/anonshare/resume.go` |
| the relay's peer notices (detached, attached: `spec/ShareGone.tla`) are the home relay's, written on the end's carrier: a chained receiver's carrier carries them through the entry as bytes, and a hop that ends (the receiver's death, an entry's, a pool connection's) is the end's detach at the home relay; this spec's hops and switch are unchanged by them | `core/anonshare/rendezvous.go` `peerTell`, `serve.go` `serveDown`; `cmd/nfltr/internal/anoncli` `TestSimSendPaths` chain/kill, chain/away |

## Prior art

Claim routing by the holding relay's id with a hop counter: link's chain
forwarding (`ForwardConfig.MaxHops`, `CodeHopLimit`; link `spec/Join.tla`,
`spec/JoinClose.tla`), as in TURN/Tor-style relay circuits where a broken
hop tears the circuit down (Tor `DESTROY` cells, tor-spec "Tearing down circuits"). Parallel
connections per hop: link `Pool.tla` / nfltr-send xfer stripes; streams
of many sessions multiplexed on a few long-lived connections per relay
pair: QUIC streams (RFC 9000 2), HTTP/2 connection reuse (RFC 9113
9.1.1), Tor's circuits on one channel per relay pair (tor-spec). A
subflow's death that ends only that subflow, its unacknowledged data
sent again on another: MPTCP (RFC 8684 3.3.6 and 3.6, reinjection).

## Open questions for the implementation

1. Forward legs count against no cap (`CountedOnce`): `ForwardLimited`
   bounds claims per source at the entry, but a gateway still needs a
   bound on forward state in flight (the claim's deadline).
2. Home's per-forwarder limit (`HolderCap`) is shared by every source
   behind that forwarder: one source at its `AttemptCap` on many entries
   can spend a forwarder's budget for others. Size `HolderCap` well above
   `AttemptCap` and window both in time (the model's counters never reset
   except on restart).
3. A stripe's death ends only that stripe (`NoOrphanLeg`, `Commits`). The
   join must name the session (the code's channel and a value only the
   paired peers hold, e.g. a MAC under the CPace key: `JoinOwn`), and the
   relays must close per stripe, not per chain. A dead stripe may rejoin
   (`Join` on a gone slot); XferAnon's open count g keeps its keys fresh.
   The session ends when home holds no stripe (`SessionEnds`): a receiver
   between two stripes must keep one open or the session is gone.
4. `ForwardConfig.MaxHops` must be the relay constant 2 here (link's
   default is 8), with a test that refuses a third relay-to-relay hop;
   routing by the claim's relay id (entry → [gateway →] home) keeps paths
   loop-free, the counter is the backstop.
5. A home restart burns the code (`rearm` must stay out) and is its own
   outcome (`LostDistinct`): "code lost: ask the sender for a new code".
   The restarted home has no record of the code, so telling "lost" from
   "unknown code" needs state that outlives the restart (e.g. the relay's
   boot time against the code's open time); until then the paired claim
   (whose chain dies) is the case the code can name, and a later claim
   gets "unknown or expired code".
6. Pooling (`AnonChainPool.cfg`): open a new stream per stripe-leg and
   map it to its chain; never hand a live stream to another session
   (`NoMix`). Home's per-forwarder limit keys on the authenticated peer
   of the pool connection, summed over its connections (`limit-per-conn`).
   A pool connection's death must reach every chain with a stream on it,
   and only those (`StreamOnPool`, `PoolDeathScoped`); a session whose
   stripes are spread over the pool survives one death, a session with
   every stripe on one connection does not: spread a session's stripes
   over the pool (quiclink `pick`'s least loaded does this).
7. Pool connections are not sessions (`count-conn`): admission counts
   the share once at home, whatever the pool.

## Dogfood

The first nfltr-internal user: nfltr's own `nfltr send` of build
artifacts between two machines that pick relays in different zones, once
the code lands.

### Code map (drift check)

The relay-to-relay legs are link's chaining over quiclink, outside this
repository (the drift check sees only this repository's paths; a change
there reaches this spec through the link bump in go.mod): link (v0.14.8)
`join.go` (`ForwardConfig.MaxHops`, `DefaultMaxHops` 8; the relay sets 2),
`chain.go` (`Chain`, `CodeHopLimit`), `conn.go` (`FeatureChain`);
quiclink (v0.10.8) `dialled.go` (`peerConns`, `pick`: the pool per relay
pair), `quiclink.go` (`Config.Conns`, `conn.end`: a connection's death
ends its streams), `chain.go` (`Session`: one stream per chain). The
hop end-ack (v0.11.1 pseudo-version, link v0.14.10 pseudo-version):
quiclink `endack.go` (`ALPNEndAck`, `CloseWriteSync`, `HoldEndAck`,
`AckEnd`, `readEOF`: `HopFin`, `HomeEnd`, `HopAck`), link
`peerlink/chain.go` (`Join`'s `holdEnds`, `sync`, `ackEnd`: `HopCopy`,
`HopFin`, `HopAck`).

| what the spec models | file |
|---|---|
| `Open` (admission, `ErrBusy`), `Arrive` (the claim's burn), the per-source limits | `core/anonshare/rendezvous.go` |
| the claim `{v, channel, relay, digits}` (the placement: spec/CodeJoin.tla; a claim naming another spends nothing, so it is no `Arrive`) and the relay it dials | `core/anonshare/client.go` |
| the relay list a relay forwards to (`ListedOnly`, `PoolAuthed`) | `core/relaylist/relaylist.go` |
| `Forward`, `Arrive` of a forwarded claim, the per-forwarder limit, `MaxHops`, a carrier leg's splice (`Cut` of one leg ends the other) | `core/relaychain/relaychain.go` |
| `PoolAuthed`: a pool connection only between listed keys, both ways | `core/relaychain/tls.go` |
| the hop end-ack: every pool connection negotiates `quiclink.ALPNEndAck` (`EndAckTruth`, `HopHoldsAck`) | `core/relaychain/tls.go` |
| the end-ack's hops: the entry's splice (`peerlink.Join`), a gateway's `peerlink.Forward` (`HopCopy`, `HopFin`, `HopAck`) | `core/relaychain/relaychain.go` |
| `HomeRead`, `HomeEnd`: home's `ServeStream` reads its leg to the FIN | `core/anonshare/serve.go` |
| ChainClaim.tla: the ask on the legs (`header.Resume`), home's word in the answer, home's `ServeStream` | `core/relaychain/relaychain.go`, `core/anonshare/serve.go` |
| ChainClaim.tla: the WebSocket's subprotocol, the receiver's side | `core/anonshare/ws.go`, `core/anonshare/claim.go`, `core/anonshare/client.go`, `core/anonshare/resume.go` |
| home's `"relay"` alt in a chained claim's answer; `Redial`'s takeover (home closes the old chained carrier leg first) | `core/relaychain/relaychain.go` |
| `Redial`: the `HTTPMailbox` carrier re-dials home's `"relay"` alt with the same end token when its chained carrier breaks | `core/anonshare/client.go` |
| the alt offers (`AltPath`, `AltRelay`) and the resume token the re-dial carries | `core/anonshare/altpath.go`, `core/anonshare/client.go` |
| `PassSpentOnce`: the issuer's spent set keyed by (pass, share) | `core/pluspass/spent.go` |

# spec: nfltr-send's resume, offer, commit, end, stripe and delivered count, and nfltr cp's end (TLA+)

`Resume.tla` models one file of a transfer on the receiving side across
sessions that end at any point, receiver crashes that lose or tear the tail
of what it wrote, a chunk on its disk that is not what was written (a bad
disk, another program; between sessions, or in a session a chunk it did
not write), and a sender's file rewritten (between sessions or during one).
The offer pins the file's BLAKE3 root (an ideal hash tree: the root fixes
every chunk). The receiver verifies each chunk on arrival against that root
(Bao verified streaming, each chunk after the part of the tree's outboard
that verifies it; from protocol version 7 the rest of the tree follows the
data) and
writes only a chunk that verifies; one that does not is refused at once
and ends the session (`Bad`). A session opens with the receiver verifying
its part chunk by chunk with the tree it kept and asking the sender for
every chunk that is missing or does not verify, keeping every other: a
resume set, not a prefix (`Open`; the sender sends the asked chunks in
order, each written at its place). At the end it verifies the whole file on
its disk and commits it only when every chunk verifies, else keeps it for
the next session to verify again (`Finish`). A crash loses any chunk
written since the last sync, or tears one (`Crash`). The code reads ahead:
up to 8 chunks are verified at once while the next frames are read, but
each is written (the model's `Send`) only after it verified and every
asked chunk before it was written; a chunk read but not yet written when
the session ends is not kept (the model's `Cut` then), and the first that
does not verify ends the session with nothing after it written (`Bad`).
The from-disk checks verify the chunks in parallel. `make spec` (TLC 1.8.0, fetched by `scripts/fetch-tla.sh`; or `spec/check.sh` with `TLA_JAVA`, `TLA_JAR`) runs the model
with `-coverage 1`, each witness (must be violated) and each mutant (must
be caught). Witnesses and mutants run with deadlock checking off: TLC
reports the first error any worker finds, and a mutant that also reaches a
deadlock (End `close-cuts`, Commit `sweep-deletes-intent`) read "not caught"
when a loaded machine reported the deadlock first. N = 3 chunks, two chunk values, two faults: 41792 states.

`Commit.tla` models the step after it, with two receivers of the same
offer into the same directory: each opens the offer's stage by taking its
exclusive lock (held until that receive ends; a receiver that finds it
held refuses, busy), writes and verifies the files, then the commit writes
an intent record (the offer's whole manifest digest) into the stage,
synced, and renames the entries one by one into the receiving directory.
A rename can fail and the receiver can crash at any point; either leaves
things as they are, and the next receive of the same offer finds the
intent and rolls forward: it renames what the stage still holds, and takes
a name the stage no longer holds as moved only when what the directory
holds there has the manifest's content (someone may have deleted it and
made another between the crash and the recovery). A name that is neither
staged nor in place was moved away by someone (`Take`): the commit goes on
with the others, removes the stage once it holds nothing more, and ends
refused, naming it (`Settle`). A commit that ends alive says which names are
saved and which are still staged (`Say`). Another's name in the
directory refuses the offer, also one that appears during the renames: a
rename never replaces. A stale stage (nobody wrote to it for StageLife)
is removed by another receive's sweep only when its lock is free and it
holds no intent record of its own; one with its intent is finished by
that sweep exactly as a recovery would finish it (the intent record carries
the manifest, so the sweep compares moved entries too). A file that does
not verify keeps its verified part (Resume.tla), so for this model its
session is a Cut. `spec/check.sh` checks it the same way. N = 2 entries, P = 2
receivers, two faults: 2380 states.

| invariant / property | meaning |
|---|---|
| `Safe` | only the offered file (the pinned root's) is ever committed, whole |
| `Kept` | a chunk the receiver writes verifies against the pinned root (an action property) |
| `Resumed` | a session keeps only chunks that verify: every chunk it does not ask for is the offer's (an action property) |
| `Minimal` | a session resuming a part asks for no chunk that verifies (an action property) |
| `Done` | with finitely many faults, the transfer commits, or the sender's file is no longer the offered one |

| witness (violated) | shows |
|---|---|
| `WitnessResumedCommit` | a commit after a resume at a non-zero offset |
| `WitnessChangedThenCommit` | a commit after the maximum of faults |
| `WitnessDiscarded` | a resumed part discarded |
| `WitnessRefusedThenCommit` | a commit after a chunk was refused |
| `WitnessAdoptedCommit` | a commit that kept chunks of a part another offer of the same files left (`Adopt`) |
| `WitnessGap` | a session that asks for a chunk before one it keeps (not a prefix) |

| mutant | the failure it plants | caught by |
|---|---|---|
| `accept-unverified` | a chunk written without verifying it | `Kept` |
| `resume-unverified` | keep a chunk that is on disk but does not verify | `Resumed` |
| `adopt-unverified` | keep every chunk of a part taken over from another offer's stage | `Resumed` |
| `skip-missing` | leave out of the ask a chunk that is missing | `Resumed` |
| `resend-verified` | ask for everything from the first missing or bad chunk on (the prefix resume this replaced: a 1 GiB file with 4 KiB overwritten at 100 MiB was sent again from there) | `Minimal` |
| `root-unbound` | chunks verified against the root of the file the sender has now, not the pinned offer's | `Kept` |
| `commit-cut` | a session that ends cleanly between chunks is taken as the end (a tar stream's clean EOF between entries) | `Safe` |
| `no-final-check` | commit without verifying the file on disk when a chunk of it was kept from an earlier session (one that rotted since) | `Safe` |

### Commit.tla

| invariant / property | meaning |
|---|---|
| `Kept` | verified data is never deleted by a receiver: every entry that arrived is in the stage, in place, or deleted there by someone else |
| `Intact` | what a commit puts in place is verified (no other receiver rewrote it in the stage) |
| `Committed` | a done commit holds every entry in place with the manifest's content and no stage; no other's name is taken for the offer's |
| `AllOrNone` | with no intent pending, the directory holds none of the offer's entries, unless all were put in place and someone took one away |
| `Gone` | an entry a commit finds neither staged nor in place was in place before, and someone took it away |
| `Once` | an entry in place is not received or written again (an action property) |
| `Told` | what a commit says as it ends is so: each name said to be saved is in place with the manifest's content, each said to be left is staged and verified, any other someone took away (an action property) |
| `NoReplace` | another's name in the directory is never replaced (an action property) |
| `Done` | with finitely many faults, the offer is committed, or another's name refuses it (the stage kept), or every entry was put in place and someone took one away |

| witness (violated) | shows |
|---|---|
| `WitnessPartWay` | a commit with some entries in place and some still staged |
| `WitnessRecoveredAfterCrash` | a commit finished by a later receive after one stopped part way |
| `WitnessOtherFinished` | a commit finished by another receiver than the one that stopped |
| `WitnessBusy` | one receiver holds the stage while another waits idle (refused busy) |
| `WitnessForeignRefused` | an intent pending while another's name holds an entry's name |
| `WitnessRefusedMidCommit` | a name that appeared during the renames stops the commit, some entries in place |
| `WitnessReplacedRefused` | an entry in place deleted and made again by someone else while the intent is pending |
| `WitnessExpired` | an abandoned stage removed by the sweep |
| `WitnessSettled` | a commit that saved the others while one entry was taken away |
| `WitnessToldPartWay` | a commit that said some entries are saved and some are not |

| mutant | the failure it plants | caught by |
|---|---|---|
| `drop-stage` | a commit that stops part way removes the stage (review 2026-11-17, finding 1) | `Kept` |
| `no-intent` | roll forward without an intent record: names in the directory taken as moved | `Gone` (and `Intact`, `AllOrNone`) |
| `trust-foreign` | an intent record that is not this offer's (torn, or another offer's) trusted | `Gone` (and `Committed`) |
| `replace` | a rename that replaces a name that appeared after the check | `NoReplace` |
| `sweep-deletes-intent` | the stale sweep removes a stage holding its intent (review 2026-11-17) | `Kept` |
| `no-lock` | receivers open the stage without its lock: one rewrites what another verified and commits (review 2026-11-17 #2, finding A) | `Told` (and `Kept`, `Intact`, `Done`) |
| `trust-moved` | recovery takes any name the stage no longer holds as moved, without comparing it with the manifest (review 2026-11-17 #2, finding B) | `Committed` |
| `sweep-trust-moved` | the sweep (receiver P) finishes a stale stage with its intent without that comparison: the intent held only the digest | `Committed` |
| `refuse-saved` | a name in the directory refuses the offer before its intent is read: a share received again after a stopped save said "already exists" for good | `Done` |
| `fetch-saved` | the offer of a stopped commit received from the start, not finished | `Once` |
| `refuse-gone` | an entry someone took away stops every later commit there: what is still staged is never saved | `Done` |
| `say-moved` | every name the stage no longer holds said to be saved, unlooked | `Told` |

### End.tla

`End.tla` models the end of a transfer, both processes and the sessions
between them (docs/reliability.md "Defects
found and fixed"): the receiver commits, writes its answer, closes the
session and exits; the sender reads the answer and counts the transfer
done (a `--once` sender exits). A close delivers what was written before
it, then a clean end; a cut (the network, the sender's death, the relay)
delivers some prefix of what was written, then a reset, at any time, also
after the receiver's close returned (it returns once the relay has the
frames, not the sender). The sender ends a session cleanly once it read
the answer, and the receiver takes that end (end to end, under TLS after
its close_notify) as the sender's word. A receiver that committed and whose
session was cut before that end dials the address again and answers the
manifest at once (`Retell`), up to
`MaxTries` dials (receive's `--tries`); a dial while the sender no longer
serves fails (`Unserved`), and after the last the receiver exits ok all the
same (`GiveUp`). Two cuts, three dials: 712 states. Not traced (two
processes; see "Traces").

| invariant / property | meaning |
|---|---|
| `ExitRight` | a receiver exits ok exactly when it committed |
| `Told` | a reset reaches the sender only from a cut |
| `Confirmed` | a sender ends only on an answer, so only once the receiver committed |
| `Retold` | with more dials than cuts, a receiver exits ok only once the sender read an answer |
| `Done` | the receiver exits; once it committed, the sender ends |

| witness (violated) | shows |
|---|---|
| `WitnessCommittedCut` | a receiver that committed, whose session was cut before its answer reached the sender, exits ok |
| `WitnessTold` | the sender reads the answer |
| `WitnessRetold` | a cut lost the committed receiver's answer, and the sender ended all the same (told on a later session) |

| mutant | the failure it plants | caught by |
|---|---|---|
| `close-cuts` | the receiver's close cuts the nf1 data connection at once, its unwritten frames lost, and the relay resets the session (defect 1: a `--once` sender read "session reset by the peer" and served on in 74 of 130 relayed runs) | `Told` |
| `exit-on-answer` | a receiver that committed exits failed because its answer did not go (defect 2: exit 3, and the next receive of a new address refused, the names taken) | `ExitRight` |
| `no-retell` | a receiver that committed exits ok when its session was cut before its answer arrived, telling no one (defect 3: a link drop longer than the session's liveness left the `--once` sender serving, 4 of 20 relayed drops) | `Retold` |
| `close-confirms` | the receiver takes its own close's clean return as the sender's word (an earlier fix: the soak's link drop still left the sender serving, the relay having taken the answer) | `Retold` |
| `sender-gives-up` | the rejected design: a `--once` sender that reads a reset after its last byte exits as if delivered | `Confirmed` |

### Offer.tla

`Offer.tla` models an offer of F files to its one commit.
Resume.tla is one file, whose `Finish` commits it at its final check; an
offer commits once, after its last file, so an earlier file can change
after its check and before that commit: on the sender's disk (`Change`) or,
written by another program, in the receiver's stage (`Touch`). A file is a
version (the offered one 0; a write makes the next), sending it is one step
(`SendFile`: Resume.tla's whole session of it, the sender's check at its
end, the receiver's verify of what landed). After the last file the sender
checks every file again before its done frame (`Done`: size and mtime, as
`unchanged`), and the receiver checks every staged file again before it
commits (`Commit`: size and mtime against those it saw when it verified
the file); either refuses typed: the sender's `ErrChanged`, which it tells
the receiver before the session ends (`Answer.Changed`), the receiver's
`ErrUnverified` with the stage kept (the next session verifies it again,
Resume.tla `Open`). A write between the done frame and the commit, one
frame's flight, is after the transfer (`WitnessChangedAfterDone`). F = 2
files, two faults: 128 states. Not traced (both processes; see "Traces").

| invariant / property | meaning |
|---|---|
| `Safe` | every committed file is the offered one (what was sent) |
| `Current` | at its done frame, the sender's last word before the commit, every one of its files is the offered one |
| `Ended` | the offer commits, or fails typed (the sender's `ErrChanged`, the receiver's refused commit) |

| witness (violated) | shows |
|---|---|
| `WitnessEarlierChanged` | an earlier file changed on the sender's disk after its check, refused at the done frame |
| `WitnessEarlierTouched` | a staged file changed after its verify, the commit refused |
| `WitnessCutThenCommit` | a commit after a cut session |
| `WitnessChangedAfterDone` | a sender's file written after the done frame, the offer committed (the window the design leaves) |

| mutant | the failure it plants | caught by |
|---|---|---|
| `no-sender-recheck` | the done frame after the per-file checks only (an earlier file rewritten while a later one was sent was committed as offered) | `Current` |
| `no-receiver-recheck` | the commit after the per-file verifies only (a staged file written after its verify, while later files were received) | `Safe` |

### Stripe.tla

`Stripe.tla` models one file of a transfer striped across up to K
sessions at once, each on a QUIC connection of its own (the code,
protocol version 7: `xfer/stripe.go`). The receiver holds the chunks
still to fetch (`pool`); it opens a session for them (`Dial`: the
opening exchange, the transport's open and the offer's manifest read
from it), and once that is done the session's want names a set of them,
taken out of the pool at once (`Open`; one others emptied the pool for
ends, `Spare`); the first session's tree frames
give it the file's tree (`Tree`; from version 7 a chunk's part of the tree
comes just before the chunk and a chunk before it is refused, which the
model's `Read` guard on `tree` stands for: a chunk is read only with what
verifies it). The sender sends the set's chunks in
index order, at most W unread on a session (its stream window, `Send`);
the receiver reads them in order, verifies each at the offset its want
says comes next (a data frame carries no offset) and writes it there
(`Read`): no session waits for another and nothing is reassembled in
memory. A session ends cleanly once its set is read. A connection dies at
any time, its unread chunks lost (`Die`); the receiver notices and puts
every chunk of the set it did not write back into the pool (`Notice`).
An opening exchange breaks part way (`OpenBreak`). The receiver opens
another session for them, or gives up with no session open, its stage kept
for the next receive (`GiveUp`, then `Restart`): when is `Reopen.tla`'s.
The receiver ends a slow session itself to hand its set to idle ones
(`Close`, the slow tail; which one and when is the code's: `tail`, or in a
receive spread over connections that loss bounds one by one,
`Receiving.Spread`, `overdue`; or as its caller asks, `Receiving.Moves`,
`movers`; or a silent one while a session its sender opened in its place
waits, `Receiving.Waiting`, `quietest`; or one that a session beside it is
clearly faster than, `Receiving.Beside`, `besides.slower`; the model closes
any, at any time). A receive that crawls opens that session beside those it
has (`Dial`, with the pool empty) and gives it the later part of what a slow
one has not read (`Split`, `receiver.split`): both go on, no chunk is in two
sets, and the slow one's sender, which is told nothing, sends its whole first
set: the receiver ends that session where its own part ends, so what of the
given part is on its way by then, at most W chunks, was sent for nothing, and
a file's start among it empties no file the other writes (`openFile`,
`parted`; mutant `split-empties`). A chunk that does not verify (`Corrupt`) ends
its session as Resume.tla's `Bad`. The receiver crashes (`Crash`): its
sessions end, its memory goes, its disk loses any chunk since the last
sync; the next receive verifies the disk (`Restart`, Resume.tla `Open`).
The final check commits once the pool is empty and no session is open
(`Finish`): a file whose every chunk this receive verified on arrival and
wrote (`fresh`) is trusted, nothing read back; of any other the chunks
that are not fresh are verified on disk (Resume.tla `Finish`: a resumed
file is not read back whole; another program's write after this
receive's last changes the mtime, and then every chunk is read back). Then the recheck refuses a file another program
wrote once it was complete (`Touch`: its mtime, `touched`; Offer.tla
`Commit`), the stage kept for the next receive (`Restart`). A chunk this
receive did not write can rot (`Rot`). `spec/check.sh` checks it the same
way. C = 3 chunks, K = 2 sessions, W = 2, two faults: 72373 states (24 s).

| invariant / property | meaning |
|---|---|
| `Right` | every chunk this receive verified and wrote is the offer's chunk for its offset, unless another program touched the file since |
| `Once` | no offset is written twice in one run (no chunk fetched twice) |
| `Accounted` | while running, every chunk is on disk (right, or rotted: the final check's), in the pool or in the set of a session the receiver holds; the pool and the sets are disjoint |
| `Bounded` | a session holds at most W unread chunks (the receiver's memory: K windows, no reassembly buffer) |
| `Safe` | a commit holds the offer's whole file |
| `Done` | with finitely many faults, the file commits |

| witness (violated) | shows |
|---|---|
| `WitnessParallel` | every session with chunks on its wire at once |
| `WitnessDiedThenCommit` | a commit after a connection died mid-set |
| `WitnessClosedThenCommit` | a commit after the receiver closed a slow session |
| `WitnessSplitThenCommit` | a commit after a slow session's set was split, every chunk fresh |
| `WitnessSplitOvertakes` | the session beside wrote a chunk while the slow one still had one of its own part to read |
| `WitnessRefusedThenCommit` | a commit after a chunk was refused |
| `WitnessResumedCommit` | a commit after a crash, keeping chunks written before it |
| `WitnessTrustedCommit` | a commit that read nothing back (every chunk fresh) |
| `WitnessRotThenCommit` | a kept chunk that rotted, caught by the check, then a commit |
| `WitnessTouchedThenCommit` | a file another program wrote once complete, refused by the recheck, then a commit |
| `WitnessBrokenOpenThenCommit` | a commit after a reopened session's opening exchange broke part way |
| `WitnessReopenedCommit` | a commit by the receive that saw a session die and opened another (no restart between) |

| mutant | the failure it plants | caught by |
|---|---|---|
| `lost-on-death` | a dead session's sent but unread chunks taken as delivered: only its unsent ones go back to the pool (with `Done` alone: deadlock, the transfer never ends) | `Accounted` |
| `steal-live` | a slow session's set given to others while it still sends (with `Once` alone: the offset written twice) | `Accounted` |
| `split-keeps` | a set split with the slow session keeping the given part too | `Accounted` |
| `split-returned` | a split session that dies gives back all its sender still had to send, the given part too | `Accounted` |
| `split-lost` | a session beside that dies gives nothing back, its part taken as the slow one's still | `Accounted` |
| `split-reads-on` | a split session reads past the end of its own part | `Accounted` |
| `split-empties` | a split session's file, asked for whole, emptied at its start with the given part written in it | `Right` |
| `resume-trust-log` | a restart from a progress record of chunks written, not from verifying the disk: a chunk the crash lost is never asked | `Accounted` |
| `no-window` | a sender past its stream window | `Bounded` |
| `accept-unverified` | a chunk written without verifying it at its offset | `Right` |
| `commit-early` | commit once the pool is empty while a session is still open | `Safe` |
| `trust-resumed` | commit with a chunk unverified: one kept from an earlier receive trusted as if this one had verified it (the check skipped once every chunk is on disk) | `Safe` |
| `no-recheck` | a chunk verified, then overwritten by another program: the file's mtime not compared before the commit | `Safe` |
| `fresh-across-runs` | a missing chunk: the fresh set kept over a crash (a progress record) and its chunks not fetched again | `Right` |

Trace recorder: `xfer/trace_on.go` writes,
per non-empty file of a stage's generation, `<stage>-s<entry>.ndjson`:
`Start` (a receive's pool there: the chunks that do not verify on disk),
`Open` (session `k`'s set), `Split` (what `k`, opened beside `from`, took
of its set), `Send` and `Bad` (`Read` of a chunk written,
refused), `Cut` (`Die` then `Notice`), `Close` and `Finish`; the sessions
are goroutines of one receive, their lines written under the receive's
mutex in the order the receiver acted (a session's end is recorded by the
coordinator before the next `Open`), so one file is a linearization.
`TraceStripe.tla` checks each (`spec/traces.sh`): the sender's `Send`,
`Corrupt`, `Die` and a `Crash` are hidden steps taken only towards the
next line. The mutant traces in `traces/`, each rejected: `out-of-order`
(a chunk written at an offset its set does not say comes next: `Right`),
`refetch-written` (a written chunk asked again: `Once`), `steal-live` (a
live session's chunk in another's set: `Accounted`), `split-reads-on` (a
split session writes a chunk of the part it gave away), `resume-trust-log`
(a restart pool missing a chunk the disk lost: `Accounted`),
`commit-early` (`Safe`), `unknown-step`. `Bounded` (the stream window) is
the sender's and QUIC's: no receiver line shows it, so no trace fixture;
the model's `no-window` mutant covers it. When the receive gives up is
the whole receive's (a file's lines show neither the other files' chunks
nor an opening exchange): `Dial` is a hidden step towards an `Open` line,
and `Reopen.tla`'s mutants and their Go tests cover it. A receive of one session also
writes Resume.tla's per-file lines (`TraceResume.tla`); a striped one
writes only Stripe's (its sessions' chunks of a file interleave), so a
Resume trace may open on chunks no line of it sent: `TraceResume.tla`'s
`HPrior` stages them before its first `Open`, and a chunk no line sends
takes that `Open`'s value as the offer's. A receive whose new stage took
over another offer's (`Adopt`) says so in its `Start`: only then may the
first pool leave chunks out (`TraceStripe.tla`'s `HAdopt`; fixture
`partial-start`).

### Reopen.tla

`Reopen.tla` models when a striped receive opens its next session and when
it gives up (`xfer/reopen.go`, `xfer/stripe.go` `stripe`); a chunk is only a
count. Its first session is one of them (`Init` has none open; a receive
that is given no session opens it itself, `firstSession`). The relay
between the two ends goes down and comes back at any time, for any length,
at most once a tick (`RelayDown`, `RelayUp`): every open session is cut
with it, and a dial that meets it down fails within `OpenB` ticks
(`OpenFail`), also when the relay is back meanwhile. A session that opened
and failed (`Notice`: cut by the relay, or by the sender, `Break`) reached
the sender: `Budget` of those in a row (`Receiving.K`) with no chunk
written between them end the receive, those cut together counted once. An
open that failed says nothing about the sender: it does not count, and the
receive ends only once no session was open for `Deadline` ticks
(`Receiving.Outage`). Before each dial after a failure it waits
(`Delay`: doubling up to `Cap`, jittered; the code: 250 ms to 2 s), and
while opens fail one dial is under way at a time. N = 2 chunks, K = 2,
Budget = 2, Cap = 2, Deadline = 6, OpenB = 1: 23976 states (15 s); K = 3
with Budget = 3 and N = 1, 126051 states, holds too (not in `check.sh`).

It assumes an opener that ends each open in bounded time or on its
context (`OpenB`), and a session that writes or fails (the transport's
stall bound): `Write` is fair. `Receiving.Outage` 0 (nfltr-send, which
receives again itself, and `serve --recv`, whose open waits for its
client) is not modelled: there each failed open counts. Nor is
`Receiving.Paused` (a phone that paused the app, relaycore
`spec/SharePark.tla`): the deadline's clock stands, no session is open and
none that a pause cut counts, so a pause is no step of this model
(`TestPauseIsNoOutage`). No trace: a dial
and a wait belong to no file's lines (Stripe.tla's recorder).

| invariant / property | meaning |
|---|---|
| `Patient` | a receive gives up only after `Budget` sessions in a row opened and failed with no chunk written between them, or once `Deadline` passed and the relay was not back for longer than `Cap` + `OpenB`: a relay that returns that long before the deadline is found |
| `Bounded` | no time passes without a session open past `Deadline` |
| `Paced` | at most K dials in a tick with no chunk written |
| `Ends` | every receive ends, whatever the relay does |

| witness (violated) | shows |
|---|---|
| `WitnessOutlasted` | every chunk in after an open failed |
| `WitnessBudgetSpent` | a give-up on sessions that opened and failed |
| `WitnessNeverBack` | a give-up at the deadline |
| `WitnessBackTooLate` | one with the relay back within the last wait |

| mutant | the failure it plants | caught by |
|---|---|---|
| `count-opens` | a failed open counts as a failed session: a relay down for longer than K quick refusals ends the receive (Go: `TestOutageOfTheRelayIsOutlasted`; code mutant `outage-counts-opens`) | `Patient` |
| `first-once` | one try at the first session: a relay that is away for a moment, or a handshake the path lost, ends a receive before its first byte (Go: `TestFirstSessionIsOpenedAgain`; code mutant `first-once`) | `Patient` |
| `no-backoff` | the next dial at once: a relay down is dialed without a pause (Go: the same; code mutant `reopen-no-backoff`) | `Paced` |
| `uncapped` | the wait doubles past `Cap`: a relay back long before the deadline is not found (Go: the same) | `Patient` |
| `unbounded-retry` | no deadline (Go: `TestOutageWithoutEndEndsTheReceive`; code mutant `outage-no-end`) | `Bounded` |
| `cut-counts-each` | each session cut together counts: a relay that resets all K spends the budget at once (Go: `TestOutageThatCutsEverySessionIsOneFailure`; code mutant `cut-counts-each`) | `Patient` |
| `open-hides-cut` | a session cut after an open failed counts as one failure with it: a relay that flaps never spends the budget (Go: `TestOutageThatFlapsEndsTheReceive`; code mutant `open-hides-cut`) | `Ends` |
| `budget-per-piece` | the budget counted in the sessions the transfer's pieces fill: a transfer of one piece (a share under 64 MiB) ends at its first failed session (Go: `TestOnePieceTransferResumesAfterAReset`, `TestReopenThatBreaksPartWayIsOpenedAgain`; code mutant `budget-per-piece`) | `Patient` |
| `no-reset` | a chunk another session wrote does not start the budget again (Go: `TestStripedReceiveGoesOnAfterBrokenOpensWithChunksBetween`; code mutant `cut-spends-budget`) | `Patient` |

### SwitchStatus.tla

`SwitchStatus.tla` models one anonymous-share stripe's terminal status
(the receiver's answer: OK, or a refusal such as "not enough space")
across the stripe's move to the direct path. The
receiver opens the stripe on the relay, writes its status and closes;
the sender accepts the stripe and moves it direct whenever its direct
path is up (pathswitch `Move`). The receiver's direct server finds the
stripe by its number: a known stripe is attached and pathswitch resends
every byte not acknowledged on the new stream; an unknown one is refused
with an ABORT, which resets the sender's stripe and loses whatever it had
not read. The stripe is known from before its OPEN goes out (pending: a
move that comes before OpenStripe returned waits for it) until the sender
acknowledged everything on it; the sender ends a stripe only on the
status. 45 states.

| invariant / property | meaning |
|---|---|
| `StatusKept` | the sender never ends a stripe without the receiver's status |
| `Done` | the sender ends the stripe with the status |

| witness (violated) | shows |
|---|---|
| `WitnessResent` | the status went on the relay, the stripe moved before the sender read it, and the status reached the sender on the direct path |
| `WitnessRefusedAfterStatus` | a move after the stripe ended clean is refused, harmlessly: the sender already has the status |
| `WitnessReadOnRelay` | the sender read the status on the relay, then the stripe moved |

| mutant | the failure it plants | caught by |
|---|---|---|
| `register-after-open` | the receiver knows a stripe only once OpenStripe returned: a move that beat that is refused (make ci test-clock-skew 2026-12-11, 1 in 300 loaded: "a record failed its integrity check"; Go: nfltr anoncli `TestStripeKnownFromItsOpen`) | `StatusKept` |
| `remove-before-acked` | the receiver drops the stripe from its live set when it wrote its status, before the sender acknowledged it (an earlier version bug: 1 in 40 idle, 12 in 150 loaded; Go: `TestStripeLiveUntilClosed`) | `StatusKept` |
| `sender-ends-early` | the sender ends a live stripe before it read the status | `StatusKept` |

### Delivered.tla

`Delivered.tla` models what the sender shows as progress. The bytes a
sender wrote to its session are not the receiver's yet: they sit in the
session's send buffer, its flow-control windows, a relay's buffer and a
chain's joints (the model's `Buf` chunks), so a count of bytes written
reaches 100% while the receiver is still writing (`WitnessAhead`). The
receiver therefore tells the sender, on the session's reverse direction
and inside its encryption (a relay cannot forge it), the count it has
verified and written to its files: a have frame carrying an absolute
count (prior art: a cumulative acknowledgement, RFC 9293 section 3.4; an
absolute flow-control offset, RFC 9000 section 4.1: a lost or late frame
is made good by the next, and a repeated one changes nothing). A writer
of its own sends it, one frame at a time; a count that comes while that
writer is busy, or sooner than the rate allows (1 MiB or 250 ms since the
last), is not sent. The sender reads the reverse direction while it
sends and shows the largest count it read; a resumed session starts from
the count in the receiver's want. Both ends are done on the receiver's
answer only (after its verify, sync and rename), never on a count
reaching the total. N = 3, Buf = 2, two cuts: 772 states.

| invariant / property | meaning |
|---|---|
| `Truth` | the sender never shows more than the receiver wrote, and the receiver never wrote more than the sender sent |
| `Repaired` | the count shown is at least what the last echo read said: a lost echo is made good by the next |
| `DoneOnAnswer` | the sender is done only once the receiver committed |
| `EndsEqual` | a done sender shows the whole file |
| `Monotone` | the count shown never goes back, across cuts and resumes |
| `Done` | the transfer ends at the sender, whatever echoes were lost |
| `Received` (`DeliveredSlow.cfg`: no fairness for the sender's reads of the reverse direction) | the receiver commits however slowly the sender reads: an echo never holds the receive |

| witness (violated) | shows |
|---|---|
| `WitnessAhead` | the sender wrote the whole file and waits while the receiver has `Buf` chunks less: the count of bytes written was ahead |
| `WitnessNoEcho` | a transfer done with no echo ever read |
| `WitnessLostEcho` | an echo read after a cut lost an earlier one |
| `WitnessResumed` | done after a cut, the count resumed from the receiver's want |

| mutant | the failure it plants | caught by |
|---|---|---|
| `blocking-echo` | the receive loop writes the echo itself: the next chunk waits until the last echo left, so a sender that does not read the reverse direction stops the receive, and with it the sender's own writes (a deadlock) | `Received` |
| `delta-echo` | the echo carries the bytes written since the session's last echo: a resumed session's first echo counts again what its want already told | `Truth` |
| `done-waits-for-echo` | the sender is done only once the echoes reached the total: the last echo is not sent (the rate, a busy writer) and it waits for ever | `Done` |
| `done-at-total` | the sender is done when its count reaches the total, before the receiver verified and committed | `DoneOnAnswer` |

### CopyEnd.tla

`CopyEnd.tla` models the end of one `nfltr cp` to a machine's inbox: what
`cp` says, and when the receiving machine lists the file, whatever happens
at any step: the inbox switched off (`Off`), the receiving process ended
(`Die`) and started again (`Back`), the connection cut (`Cut`), the sender
killed (`Gone`). Here the sender dials, so a session cut before the answer
is opened again by `cp` (`Reopen`): the process that ran its receive tells
it how that ended, another one refuses a name that exists. A machine that
is not online is waited for once, the open bound (`Offline`). `cp` cannot
know whether a session that was cut after its last byte landed its file, so
it says neither sent nor failed then: "unknown". The entry is written as
soon as the file is in place and before the answer (`List`), never after the
sender confirmed the end. One file, one session at a time (Stripe.tla has
the striping). Four faults: under 2,000 states. Not traced (two processes;
see "Traces").

| invariant / property | meaning |
|---|---|
| `SentIsThere`, `SentIsListed` | `cp` says sent only of a file that is there whole, and listed |
| `FailedIsNotThere` | `cp` says that nothing was delivered, or that it was refused, only when its file is not there |
| `OneWait` | a machine that is not online is waited for once |
| `OffIsSaid` | an open session that meets the switch is told so, not only cut |
| `Ends` | every `cp` ends |
| `Listed` | a file that landed is listed whatever the sender does, unless the process ended between the rename and the entry |

| witness (violated) | shows |
|---|---|
| `WitnessUnknownThere`, `WitnessUnknownNotThere` | "unknown" is needed: the file is there, or it is not |
| `WitnessSentAfterCut` | a cut lost the answer, and `cp` was told on its next session |
| `WitnessOffTooLate` | the inbox switched off after the commit: the answer still goes |
| `WitnessListedWithoutSender` | the entry is there though the sender was killed |

| mutant | the failure it plants | caught by |
|---|---|---|
| `list-after-close` | the entry written once the sender confirmed the session's end: 15 s late when the sender's process had gone (before) | `Listed` |
| `off-cuts` | the switch only cuts the session (before) | `OffIsSaid` |
| `ten-opens` | ten opens in a row, each waiting the open bound out: `cp` stood still for two minutes (before) | `OneWait` |
| `cut-is-failed` | "nothing was delivered" after a cut while `cp` waited for the answer (before) | `FailedIsNotThere` |
| `refusal-is-all` | a refusal by a process that started since taken for the whole answer: the file had landed before | `FailedIsNotThere` |
| `part-is-the-end` | a session opened while the bytes of the cut one were still being taken has nothing to send, and `cp` failed | `FailedIsNotThere` |

### InboxLink.tla

`InboxLink.tla` models the link an inbox makes for a transfer that asked for
one (`nfltr cp --link`): the files in place, the item kept (`Keep`) and
listed (`List`), the link's file written (`Link`), the relay serving it
(`Serve`), the answer (`Tell`); the receiving process ended and started again
at any step (`Die`), the link ended (`End`) or over (`Expire`), and the list
deleted by hand, so that its numbers start again (`Lose`). At the address of a
link that is over the process says so and has no file there (`Answer`, `Hear`),
so that its holder can tell it from a machine that is off. Two transfers: the
first asks for a link, the second does not. An item's number is its place in
the list, so a transfer whose process ended before it was listed leaves its
number, and its files on disk, to the next one. The link of the first may be
for one device (`once`): two devices look (`Look`) and accept (`Accept`), the
machine writes the claim before a byte goes or turns the device away
(`Admit`), a session ends anywhere (`Cut`), and a whole download ends the link
(`Finish`). Two ends of the process: 35,086 states. Not traced (two processes; see "Traces").

| invariant / property | meaning |
|---|---|
| `OnlyAsked` | no download gets the files of a transfer that asked for no link |
| `EndIsEnd` | no download starts once the link ended or is over, whatever restarted since |
| `OverIsTrue` | nobody is told that a good link is over |
| `OverIsSaid` | once a link ended, its address says so, or its number was given again |
| `OneDevice` | at most one device ever gets bytes of a link for one device |
| `WinnerGoesOn` | that device is never turned away while the link is not over: not after a restart, a lost answer or a reload |
| `LookIsFree` | a claim is by a device whose person accepted: opening the link claims nothing |
| `ToldWorks` | the sender is given a link only once the relay serves it |
| `Answered` | both senders get their answer, or their process ended |

| witness (violated) | shows |
|---|---|
| `WitnessServedAgain` | a link still serves after the process started again |
| `WitnessListedNoLink` | a process that ended between the list and the link leaves an item without one |
| `WitnessNumberAgain` | a number is given again |
| `WitnessSaidAfterRestart` | a process that started again says that a link is over |
| `WitnessGoesOnAfterRestart` | the device that claimed goes on after the process started again, though the other one accepted too |

| mutant | the failure it plants | caught by |
|---|---|---|
| `stale-link` | what an earlier item of the number left is not removed: the old link serves the new files | `OnlyAsked` |
| `links-all` | every transfer gets a link | `OnlyAsked` |
| `serves-ended` | a link that ended is served again after a restart | `EndIsEnd` |
| `open-unchecked` | a download does not read the link's file again: it starts after the end | `EndIsEnd` |
| `told-unserved` | the link is given as soon as it is written | `ToldWorks` |
| `word-unread` | the link's file is not read before its address says that it is over | `OverIsTrue` |
| `end-forgets` | the end removes the key: nobody answers at the address | `OverIsSaid` |
| `look-claims` | opening the link claims it: a messenger's preview uses it up | `LookIsFree` |
| `new-key` | a device makes a new key at each try: a lost answer locks it out | `WinnerGoesOn` |
| `claim-race` | two sessions read that there is no claim, then both write theirs | `OneDevice` |
| `claim-late` | the claim is written after the first bytes went | `OneDevice` |
| `claim-in-memory` | the claim is not on disk: after a restart the next device gets the files | `OneDevice` |

### InboxGrant.tla

`InboxGrant.tla` models a write-only grant into an inbox, for whoever has a
link or for one paired device: the
pairing (`Show`, `Answer`, `Enter`, `Refuse`), a transfer admitted and its
space set aside in one step (`Ask`), its bytes on either path (`Count`,
`Take`), cut and come back (`Cut`, `Resume`), put in place under the grant's
lock (`Land`, `Landed`), the grant ended by another process (`Revoke`) or by
the clock (`Expire`), a transfer of an ended grant refused (`Drop`), the
owner taking the files out (`Empty`), a session that offers nothing and asks
what the grant allows (`Look`), a new day, and the inbox's process
ended at any step (`Die`). Two configurations: `InboxGrant.cfg`, three
transfers under one link (358,766 states); `InboxGrantPair.cfg`, two
transfers, a link, the person's device and a thief's (260,508 states). The
key exchange is relay `spec/proverif/inbox_grant.pv`.

| invariant / property | meaning |
|---|---|
| `NoneAdmitted` | no transfer starts or goes on under a grant that is not there, was revoked or is over |
| `NoneLands` | once `Revoke` returned, no file of the grant is put in place |
| `NobodyReads` | no answer to a holder depends on another sender's files |
| `LooksTrue` | a grant that is over is never said to be good |
| `OnePair` | a QR makes one grant at most, and only the person's own device's |
| `SpaceHolds` | what the grant's folder holds and what its transfers may still add never passes its space |
| `ActiveHolds` | never more transfers at once than the grant says |
| `DayHolds` | never more relayed bytes in a day, over any restart |
| `RevokedEnds` | a transfer under way ends once its grant did |

| witness (violated) | shows |
|---|---|
| `WitnessTwoAtOnce` | two transfers of a grant run at once |
| `WitnessResumedLands` | a transfer lands after a restart |
| `WitnessRefusedFull` | one is refused because another took the space |
| `WitnessRevokedUnderWay` | a grant is revoked under a transfer with bytes on disk |
| `WitnessPhoneSends` | a paired device's files land |
| `WitnessPairedAgain` | a second QR pairs after the first did not |

| mutant | the failure it plants | caught by |
|---|---|---|
| `no-space-check` | the space is not looked at | `SpaceHolds` |
| `check-apart` | the limits are looked at in one step and the place taken in a later one | `ActiveHolds` |
| `note-late` | what is set aside is written down only when the files landed | `SpaceHolds` |
| `count-late` | relayed bytes are written down after they were taken: a restart forgets some | `DayHolds` |
| `resume-unchecked` | a cut transfer goes on without its grant read again | `NoneAdmitted` |
| `same-files` | a transfer is known by its files, not by its sender's own id | `NobodyReads` |
| `one-folder` | all transfers go into one folder: a name that is there refuses the next | `NobodyReads` |
| `land-unread` | the grant is not read again before the files are put in place | `NoneLands` |
| `revoke-unlocked` | `Revoke` does not wait for files that are being put in place | `NoneLands` |
| `any-key` | the key of a proof is not looked up | `NoneAdmitted` |
| `qr-again` | the QR stays good after a pairing | `OnePair` |
| `no-question` | the first device that answers is paired with no question | `OnePair` |
| `look-room` | a look is told how much room is left: what others sent shows in it | `NobodyReads` |
| `look-stale` | a look is answered from what the process read when it started | `LooksTrue` |
| `look-holds` | a look takes a transfer's place | `ActiveHolds` |

### InboxPair.tla

`InboxPair.tla` models two phones that were paired once and are an inbox to
each other. A grant by itself is
`InboxGrant.tla`'s; here is what joins the two. The pairing (`Show`, `Read`,
`ScanYes`, `ShowYes`, `Keep`, `Sure`, `GiveUp`): the side that scanned keeps it
on the last word and says done, and only then the side that showed the QR
keeps it. A question or a send (`Ask`) is answered by what the other keeps,
its files are put in place (`Land`) or refused (`Refused`), and a side that
reads that it may send no more ends its own half (`Hear`). A person ends a
pairing (`Remove`) with the other phone open or closed (`Close`, `Open`). Two
pairings, an app closed or opened twice: `InboxPair.cfg` 1,174 states;
`InboxPairOld.cfg`, where the side that scans knows one direction only, 920.
`InboxPairUp.cfg`, 24,719 states, begins with a phone and a computer that were
paired when a computer had no way back: the computer's answer names the key
that it sends with (`Offer`), the phone's person says yes, no, or yes later in
the list (`Let`, `LetNot`, `TurnOn`), and the phone gives its address (`Tell`).
A yes is switched off and on again there, twice (`TurnOff`, `TurnOn`): the grant
ends or is made (`Make`), then the list says so (`Say`), and an app that dies
between is put right as it opens. The computer reads "off", which ends nothing
(`HearOff`), and the phone takes its address back (`Tell`). The computer keeps
that one to ask with alone (`AskOff`): a removal after the switch still reaches it.
With three pairings and four changes all hold too (13,998, 9,360 and 522,776).

| invariant / property | meaning |
|---|---|
| `NoStranger` | who reads the QR and is not the person's phone is let in nowhere, before the QR's use or after it |
| `BothSaidYes` | nobody is let in at a phone whose person did not say yes |
| `NoneAfterRemove` | once a person ended a pairing nothing is put in place under it at their phone, and nothing that they were sending goes on |
| `OneEntry` | a phone lets in nobody who is not in its list, and a computer keeps no address of a phone that is not in its own |
| `OldIsOneWay` | an app that knows one direction lets nobody send, and is never asked to |
| `OwnKey` | a phone lets a computer send only by the key of the address it is paired with |
| `NoIsNo` | a computer whose sending the person refused sends nothing until they turn it on |
| `SaysTrue` | the list says that a computer may send exactly when it may, once the switch came to rest |
| `SwitchReaches` | at the next contact the computer knows whether it may send |
| `Stays` | a pairing that both keep ends by a person's word or a newer pairing, never by an answer about an older one |
| `EndsBoth` | a removal reaches the other phone at its next contact: in the end both keep a pairing or neither does. A computer that was given no way back never asks, and may list the phone on |
| `StillAsks` | a computer that was given an address keeps it to ask with for as long as it lists that phone, switched off or not |

| witness (violated) | shows |
|---|---|
| `WitnessBothWays` | both send at once |
| `WitnessLearnsLater` | a phone that was closed at the removal ends its half once it is open |
| `WitnessAgain` | the two are paired again after a removal |
| `WitnessUnsure` | the last word was lost: one side keeps a pairing the other does not |
| `WitnessOldSends` | an old app sends as before |
| `WitnessComputerSends` | a computer paired before sends after the yes |
| `WitnessNoStillSends` | after a no the phone sends to the computer as before |
| `WitnessOffStillSends` | after a switch-off too |
| `WitnessOnAgain` | switched on again the computer sends, with no new pairing |
| `WitnessCutSwitch` | the app died between the grant and the list |
| `WitnessOffThenRemoved` | a computer that was switched off, and then removed, reads that it was |

| mutant | the failure it plants | caught by |
|---|---|---|
| `no-question` | the first device that answers is paired with no question | `NoStranger` |
| `qr-again` | the QR is taken again after it was read | `NoStranger` |
| `scan-unasked` | the person who scanned is not asked whether the other may send | `BothSaidYes` |
| `done-early` | the side that scanned says done before it kept the pairing: a send in between is answered "not paired", and that answer ends the new pairing | `Stays` |
| `unsure-kept` | the side with the QR keeps a pairing whose last word it is not sure of | `Stays` |
| `late-word` | an answer about an older pairing ends the newer one | `Stays` |
| `hears-half` | who reads that the pairing ended stops sending and still lets the other in | `OneEntry` |
| `hears-not` | that answer changes nothing: the list keeps a phone that is gone | `EndsBoth` |
| `keeps-grant` | a removal takes the entry off the list and leaves the grant | `NoneAfterRemove` |
| `send-goes-on` | a removal does not end the remover's own send | `NoneAfterRemove` |
| `self-grant` | the computer's answer lets it send with no question to the person | `BothSaidYes` |
| `wrong-key` | the yes counts for whichever key the answer named | `OwnKey` |
| `no-is-yes` | a no makes the grant too | `NoIsNo` |
| `off-ignored` | a no after a yes is taken and changes nothing (as it was) | `NoIsNo` |
| `yes-wins` | a yes that a no overtook still makes its grant | `NoIsNo` |
| `no-settle` | a grant that the list does not say stays good after a crash | `NoIsNo` |
| `off-ends-all` | the computer reads a switch-off as a removal and ends the phone's sends | `Stays` |
| `off-untold` | the computer is never told, and offers to send to a phone that refuses it | `SwitchReaches` |
| `off-forgets` | the computer forgets the address at the switch-off, and lists the phone after it was removed there | `StillAsks` |
| `keeps-way` | a removal at the computer ends its grant and keeps the phone's address | `OneEntry` |

| assumption | why |
|---|---|
| an entry of the list, its grant and its address, is written whole or not at all | the app's store (`DeviceStore.Save`: a new file, `fsync`, rename; one Keychain item) |
| only the other phone's key can answer "revoked" or "not paired" at its address | TLS to the address's key, `cap_address.pv`; relay `inbox_grant.pv` |
| the relay can write the "done" of a pairing's session | `anonshare.ErrIncomplete`: the end of a session proves nothing. A forged one is `done-early`: the two then end up with no pairing, never with half of one (`EndsBoth`) |

### InboxStore.tla

`InboxStore.tla` models an inbox that keeps what it receives in object
storage: one file of two parts whole
here (`Arrive`), an upload begun behind a journal line (`Begin`, `Create`,
`NoteUpload`), its parts sent and noted once the store confirmed them
(`Send`, `Note`), the object made (`Place`, `Complete`, `See`), listed and
answered for (`List`, `Tell`); the sender that comes again after its answer
(`Again`) or never (`Leave`, `Sweep`), the store that drops an upload
(`Drop`, `Lost`), and the inbox's process ended at any step, with whatever
answer of the store was on its way (`Die`, `Clean`). Two ends, one drop:
1,612 states. Not traced (the store is no process of ours).

| invariant / property | meaning |
|---|---|
| `Whole` | no object appears without all its parts |
| `NotedIsThere` | the journal never says of a part what the store does not have, unless the store dropped the upload |
| `ToldIsThere` | a transfer is listed and answered for only with its object there |
| `One` | one object and one line in the list, however often the process ended and the sender came |
| `NoneLeft` | once a transfer is over, the store holds no part of it |
| `Ends` | every transfer is answered or swept |

| witness (violated) | shows |
|---|---|
| `WitnessCompletedUnseen` | the process ends between the object's appearance and its own knowing |
| `WitnessOrphan` | an upload is left that the journal has begun and cannot name |
| `WitnessSentAgain` | a dropped upload's file is sent again and lands |
| `WitnessTwiceTold` | a sender that comes again is answered |
| `WitnessSwept` | a transfer without its sender is aborted |

| mutant | the failure it plants | caught by |
|---|---|---|
| `begin-unnoted` | the store is asked for an upload before the journal says so: a process that ends in between leaves it for good | `NoneLeft` |
| `note-early` | a part is noted as it is sent | `NotedIsThere` |
| `lost-ignored` | an upload the store does not know is taken for a completed one | `ToldIsThere` |
| `list-twice` | the list is not asked whether it has the transfer | `One` |
| `stage-dropped` | the journal goes with the answer: a sender that did not hear it makes a second object | `One` |
| `sweep-local` | what is here is deleted and the upload forgotten | `NoneLeft` |

### OwnInbox.tla

`OwnInbox.tla` models a paired phone that sends to a computer with no account:
the desktop app or `nfltr up` serves the
inbox under a lock (`Serve`, `Yield`, `Start`, `Stop`), the phone opens a
direct path (`Direct`) or asks for a share (`Late`, `Asked`), claims it
(`Claim`, once; `Reopen`, `Forget`, `Again`), and the units go on either path into the one stage
(`Send`, `Land`, `Done`), over cuts (`Cut`), shares that end (`ShareEnds`), an app
that ends and opens again (`Killed`), a network that changes (`Moves`) and the grant's end (`Revoke`, `Swept`). A
session's own steps are `Stripe.tla`'s, the grant `InboxGrant.tla`'s, the
relay's limits relay-core's `ParkedAddr.tla`. 17,616 states.

| invariant / property | meaning |
|---|---|
| `OneServer` | the app and `nfltr up` never serve at once |
| `NothingTwice` | no unit that the computer holds is sent again, on whichever path |
| `NoneAfterRevoke` | once the grant ended, nothing of its phone lands |
| `ParkedCarriesNoFile` | no unit goes over the parked address |
| `OneShare` | a transfer has one live share at most |
| `NeverNoPath` | the phone never ends with "no direct path" |
| `DoneIsAll`, `LimitIsTrue` | the end it shows is true |
| `Ended` | it ends, unless nothing runs on the computer: neither end waits for the other to begin |
| `UpServes` | the app gives the inbox to `nfltr up` |

| witness (violated) | shows |
|---|---|
| `WitnessShareDone` | a transfer done by a share |
| `WitnessGoesOnByShare` | done after a cut, by a share that `nfltr up` opened |
| `WitnessBothPaths` | sessions on both paths at once |
| `WitnessUpGoesOn` | a transfer goes on after the app gave the inbox to `nfltr up` |
| `WitnessLimit` | the free shares are used up |
| `WitnessRefused` | a phone is revoked under way |
| `WitnessSameShare` | an answer was lost, and the same share is named again |
| `WitnessAnotherShare` | a phone that lost the share it had claimed gets another |

| mutant | the failure it plants | caught by |
|---|---|---|
| `no-lock` | a process serves without the lock | `OneServer` |
| `app-keeps` | the app does not give the inbox up | `UpServes` |
| `new-door` | `nfltr up` serves another address than the app did | `Ended` |
| `dead-end` | with no direct path the phone tells the person | `NeverNoPath` |
| `share-unasked` | a share's session asks for no proof | `NoneAfterRevoke` |
| `revoke-direct` | the end of a grant does not end its share's sessions | `NoneAfterRevoke` |
| `share-each` | each ask opens a share | `OneShare` |
| `message-carries` | a unit goes with the ask | `ParkedCarriesNoFile` |
| `both-open` | the phone opens a share too, and each waits for the other to claim | `Ended` |
| `code-again` | a claimed code, which works no more, is named again | `Ended` |
| `from-the-start` | a session on the other path sends the file again | `NothingTwice` |

### PeerMeet.tla

`PeerMeet.tla` models two programs of `send/peer` that paired once and meet
again with no code: `OwnInbox.tla`'s message and share, without its file. The
host waits at its parked address (`HostMeets`); a guest asks there and proves
its key (`GuestMeets`, `Ask`), gets the code of an ordinary app session, claims
it once (`Claim`, `Up`) or asks again (`AnswerLost`, `Again`), over programs
that end (`GuestEnds`, `HostEnds`), the session's hour (`Hour`, `HostLearns`,
`GuestLearns`) and a side that forgets (`HostForgets`, `GuestForgets`). The
guest's file is in use twice, and a stranger knows the address. Who reads a code
is relay-core's `AnonShare.tla`'s, the address's limits `ParkedAddr.tla`'s, the
session's place in the apps' part `AppPool.tla`'s. 17,864 states; with three
guests, run by hand, 187,810.

| invariant / property | meaning |
|---|---|
| `RemovedStaysOut` | no session comes up once a side forgot the pairing |
| `StrangerStaysOut` | nor with who has the address and no key of the pairing |
| `OneOffer` | the host has one box at a time |
| `OneSession`, `OneGuest` | a guest whose session lives has the host's, and only one has |
| `Meets` | while both keep the pairing the two meet, unless the behaviour's offers are used up |

| witness (violated) | shows |
|---|---|
| `WitnessMet`, `WitnessMetAgain` | a meeting; another one after the hour |
| `WitnessSameCode` | an answer was lost, and the two meet all the same with the same offer |
| `WitnessTwoAsk` | two guests have one code, and one of them the session |
| `WitnessForgotten` | a guest asks where nobody answers any more |
| `WitnessSessionOutlives` | a session that is up goes on after both forgot |

| mutant | the failure it plants | caught by |
|---|---|---|
| `no-proof` | who has the address is taken for the guest | `StrangerStaysOut` |
| `serves-on` | the address stays served after its side forgot the pairing | `RemovedStaysOut` |
| `stays-open` | the host takes guests while it has a session | `OneSession` |
| `offer-each` | each ask opens a session | `OneOffer` |
| `dead-code` | the code of a session that ended is named again | `Meets` |

The same failures in the code are `send/peer/testdata/mutants.txt`'s.

### PeerLife.tla

`PeerLife.tla` models how long a session of `send/peer` lasts. The relay holds a
box for it for `Life` ticks from the claim (`Over`) and carries it only with the
box (`Carry`). A session on a direct path (`Direct`) goes on when the box ends
or the relay restarts (`Restart`). When that path dies with no box
(`DirectDies`), the two open another through their pairing (`Rebox`), end by
name because the apps' part is full (`Full`, `Others`), or end because there is
no pairing (`NoPairing`). The app is told `Warn` ticks before a relayed session
ends (`Tell`). A side closes or removes the other (`Leaves`, `Hears`), dies
(`Dies`), or is given up after `Idle` ticks (`Gone`). How the two find each
other is `PeerMeet.tla`'s, the apps' part relay-core's `AppPool.tla`'s, the
streams over a change of path link's `DirectPath.tla`'s. 2,944 states;
`PeerLifeChanged.cfg` (a changed program that ignores the relay's word) 2,900
and `PeerLifeNoPairing.cfg` 1,688.

| invariant / property | meaning |
|---|---|
| `RelayWithinLife` | the relay carries nothing without a box, nor past its life, whatever the program does |
| `DirectNeverOver` | the relay's time ends no session that has a direct path |
| `ToldBefore` | a session that the relay's time ended was told of it |
| `RemovedIsOver` | no box opens for a side that was removed |
| `RemovalHeard` | a removal is heard where there is a path, not waited out |
| `SaidFull` | a full relay is said, not waited out |
| `EndsBoth` | when one side ends, the other does |
| `NoStall` | a session with no path gets one or ends |

| witness (violated) | shows |
|---|---|
| `WitnessPastTheHour` | a direct session goes on without a box |
| `WitnessNewBox` | one that lost its path later goes on in a second box |
| `WitnessOver`, `WitnessFull`, `WitnessNoPairing`, `WitnessGone` | each way a session ends |
| `WitnessRemovedDirect` | a removal ends a direct session that has no box |

| mutant | the failure it plants | caught by |
|---|---|---|
| `client-counts` | the relay leaves its hour to the program | `RelayWithinLife` |
| `free-leg` | the relay carries a session that has no box | `RelayWithinLife` |
| `box-is-session` | a direct session ends with its box | `DirectNeverOver` |
| `no-warning` | nobody is told | `ToldBefore` |
| `removal-waits` | the removed side goes on | `RemovalHeard` |
| `box-after-removal` | a removed side gets a box | `RemovedIsOver` |
| `full-silent` | the two wait at a full relay | `SaidFull` |
| `no-idle` | a silent side is waited for without end | `EndsBoth` |

Assumed, not modelled: both hosts' clocks run at about the same rate (the relay
counts the hour, each side its warning from the relay's word), and a dead path is
noticed (QUIC's idle timeout, the streams' keepalive). The same failures in the
code are `send/peer/testdata/mutants.txt`'s.

### PhoneBuffer.tla

`PhoneBuffer.tla` models a person's own computers that keep files for their
phone until its app opens: an item that comes in and is synced (`Put`, `Sync`,
`Drop`), its sender told (`Say`), the sender's authorisation ended (`End`), the
item deleted because the phone removed its sender (`Remove`), its time (`Late`, `Expire`), the phone's fetch, cut or whole, and its sync
(`Fetch`, `Whole`, `Land`, `Forget`), the receipt (`Sign`), the item deleted on
it or first turned into a readable copy (`Confirm`, `CopySync`, `Swap`), and a
crash of any machine at any step, which loses what was not synced
(`ComputerDies`, `PhoneDies`). A computer goes off and comes back (`Off`, `On`). A
sender leaves an item at one computer, and at the next when it heard no last
word: so an item can be whole at two, and its one receipt ends it at both.
Later the sender asks each computer what became of the item (`Answer`, `Hear`;
`Claim` is a computer that says "fetched" with no receipt): `row` is what it
reads, `may` the computers that may have the item for all it knows, and `word`
an answer on its way. A computer has the receipt (`held`) until the item's time
is over (`Shed`).
`Ask`, `Again`, `Yield` and `AskOther` are steps of mutants. Two computers, one item and two
crashes: with no readable copy 341,536 states, and with one at both
(`PhoneBufferCopies.cfg`) 462,656. Three computers and two items ran once by hand (705,560
states, no error), before the sender asked. Who can read
an item and who can sign is relay `spec/proverif/phone_buffer.pv`.

| invariant / property | meaning |
|---|---|
| `OnlyAddressee` | nobody but the phone is handed an item |
| `NoneAfterEnd` | no item comes in from a sender that was ended or whose time is over |
| `DeletedAsSaid` | an item goes on the receipt of a phone that has the whole file on its disk, when its time is over, or when the phone removed its sender, and for nothing else |
| `ConfirmedStays` | what the phone confirmed is on its disk, over any crash |
| `SaidStays` | what the sender was told is there, is there until it ends |
| `CopyAsTold` | a readable copy is made only of a released item whose sender was told so, and the sealed one goes once the copy is on disk |
| `Once` | however often it is fetched, and from however many computers, the person has one file |
| `DoneByPhone` | the sender reads "done" only when the phone has the whole file on its disk and signed that |
| `OverIsOver` | it reads "no longer waiting" only when the phone can fetch the item from no computer any more, or its sender was ended there |
| `ReceiptStays` | a computer that deleted an item on the receipt has the receipt until the item's time is over |
| `OwnOnly` | no sender hears of another one's item |
| `Ends` | an item that is there ends, also when the phone never comes |

| witness (violated) | shows |
|---|---|
| `WitnessCollected` | an item deleted on its receipt |
| `WitnessKept` | one whose readable copy stays |
| `WitnessNeverFetched` | one that ended unseen by the phone |
| `WitnessEndedUnderFetch` | the time is over in the middle of a fetch: the phone has a part and no file |
| `WitnessTimeBeatsReceipt` | the time is over before a signed receipt arrives: the phone has the file |
| `WitnessCopyAfterCrash` | a readable copy made after both crashes |
| `WitnessWaitsAfterEnd` | an item is fetched after its sender was ended |
| `WitnessBothEnd` | an item that two computers had, deleted at both on the one receipt |
| `WitnessOneIsOff` | a computer is off with the item, and the phone has it from the other |
| `WitnessRemoved` | an item whose sender was told of it, deleted because the phone removed that sender |
| `WitnessDone` | the sender reads "done" after the item went |
| `WitnessDoneOneIsOff` | it does so while the other computer is off and still has the item |
| `WitnessOver` | an item that waited is over before its time, and the sender reads that |

| mutant | the failure it plants | caught by |
|---|---|---|
| `any-holder` | another key that the computer knows gets the item | `OnlyAddressee` |
| `auth-unread` | the authorisation's end is not looked up | `NoneAfterEnd` |
| `land-unread` | it is not read again before the item is put in place | `NoneAfterEnd` |
| `delete-on-sent` | the item goes once its last byte was sent | `DeletedAsSaid` |
| `early-end` | a full computer deletes one whose time is not over | `DeletedAsSaid` |
| `remove-live` | an item goes as a removed sender's, and nobody removed it | `DeletedAsSaid` |
| `sign-part` | the phone confirms a part | `ConfirmedStays` |
| `sign-early` | it confirms before the file is synced | `ConfirmedStays` |
| `say-early` | the sender is told before the item is synced | `SaidStays` |
| `copy-late` | the sealed item goes before the copy is synced | `CopyAsTold` |
| `copy-untold` | a copy is kept of an item whose sender was told of none | `CopyAsTold` |
| `twice` | an item fetched again lands as another file | `Once` |
| `twice-other` | one that comes from another computer lands as another file | `Once` |
| `other-has-it` | a computer deletes its item because another one has it | `DeletedAsSaid` |
| `copy-at-locked` | an item whose sender was told "locked" goes to a computer that keeps a copy | `CopyAsTold` |
| `part-holds` | a fetch that began holds the item for ever | `Ends` |
| `done-unsigned` | "fetched" with no receipt is believed | `DoneByPhone` |
| `one-gone` | one computer that has nothing ends the waiting for all | `OverIsOver` |
| `stale-word` | an answer from before the item went there again counts | `OverIsOver` |
| `part-stays` | a part becomes whole after its computer said "gone" | `OverIsOver` |
| `receipt-early` | the receipt goes before the item's time is over | `ReceiptStays` |
| `other-answered` | whoever asks hears what became of an item | `OwnOnly` |

Trace recorder: nfltr's `cmd/nfltr/internal/inboxd/buffertrace_on.go` (`-tags
buffertrace`) writes the steps that the computers and a phone took on an item, one
file an item (`at` is the computer; the sender's `Done`, `Over` and `Lost`, a last
word that did not come, are in it too), and `TracePhoneBuffer.tla` checks each (`make spec-traces`). A crash
and `Late` are hidden steps, taken only towards the next line, so a trace does
not show an item that ended early: `TestAnItemsTimeEnds` does. Lines of what the
model leaves out: a copy that failed (`CopyLost`), and an item that ends by its
time with its copy on the disk (a crash between the two, and the phone never came
again). The fixtures `traces/mutant-*-phonebuffer.ndjson` are rejected; the planted
faults of the code are `cmd/nfltr/internal/inboxd/testdata/mutants.txt`.

## Environment assumptions

| assumption | source |
|---|---|
| the store confirms a part only once it holds it whole with the SHA-256 the request names; an object is made by complete at once, from the parts named, and is seen by every later request; an upload that was completed, aborted or dropped is refused as unknown (`NoSuchUpload`); a part sent again under its number replaces the first | Amazon S3 User Guide, "Uploading and copying objects using multipart upload" and "Amazon S3 data consistency model"; API reference, `UploadPart`, `CompleteMultipartUpload` |
| a session's Close writes every byte written before it, then its end, before its nf1 data connection ends; the relay passes a session's bytes and its end on in order (End.tla `Close`) | github.com/nfltr/nfltr/relay `client/nfnet` `dropMux` since client v0.23.6 (link `Mux.Drain`: the connection closes with every frame written), `TestNF1CloseKeepsWhatWasWritten`; `cmd/nfltr-send` `TestOnceRelayedSenderReadsTheAnswer` through relay-core |
| the session delivers the sender's bytes in order, unaltered, or ends (it never delivers other bytes) | TLS 1.3 records: AEAD with a per-record sequence nonce (RFC 8446 section 5.3), end to end inside the nf1 session (github.com/nfltr/nfltr/relay `client/nf1`) |
| a session's end can look clean (EOF) at any record boundary | crypto/tls returns io.EOF on a close without close_notify at a record boundary (Go `crypto/tls` conn.go); RFC 8446 section 6.1 truncation |
| the sender's file may change at any time (`Change`); the offer does not: the manifest carries each file's BLAKE3 root from when it was offered and the receiver verifies against that root only (the tree the session carries is checked against it, never trusted on its own). The sender also ends a session (`ErrChanged`) when the size or mtime changed | `xfer/send.go` `NewSource`, `sendFile`, `unchanged`; `xfer/receive.go` `read`, `verify` |
| a receiver crash keeps some prefix of what it wrote, possibly with a torn last chunk | POSIX write(2): no ordering or atomicity of unsynced writes across a crash |
| a page's received files leave as they are written and cannot be read back (`Streamer`: a browser's download): what one process's receives verified and handed on of a file, in order, stays what it was for as long as the process lives, and no other program writes it before it is saved. So a later receive in that process counts those chunks as `fresh`; a crash (`Crash`) takes the file and the count together, never one of them (`fresh-across-runs` needs a count that outlives the disk) | the web app (not in this repository: counted per file in the page's memory, gone once a write or its destination fails); Streams Standard, WritableStream: chunks reach the sink in order, each once |
| BLAKE3 is collision resistant and its tree binds every chunk and its position to the root, so a chunk that verifies at an offset is the offered file's chunk there (the model compares the chunks themselves); the tree's length is the manifest's size | the BLAKE3 paper (2020), section 7 (security); the Bao spec (verified streaming, outboard encoding); `xfer/verified` over `github.com/nfltr/blake3/bao` (lukechampine.com/blake3 with arm64 NEON) |
| two entries of an offer have two places on the receiver's disk (Commit.tla's entries are distinct names, Resume.tla's file is one file). A disk that ignores case, or takes a name's NFC and NFD forms for one, breaks this for the offered names, so the receiver asks it which are one, in the stage under its lock, and gives the later of them a free name; the same offer gets the same names on the same disk, and a commit's intent record carries them for whoever finishes it. A name that the disk takes for one of the stage's own files or for a stage, at any depth, or cannot hold, is refused before the want: the model's `intent` and stage are the receiver's alone | mkdir(2) EEXIST on that disk; `xfer/apart.go` `apart`, `xfer/names.go` `askDisk`, `namesHere`, `TestNamesTheDiskTakesForOursAreRefused`, `TestSentStageIsNeverFinished`, `TestNamesTheDiskTakesForOneAllArrive`, `TestNamesTheDiskTakesForOneResume`, `TestNamesTheDiskTakesForOneStoppedCommit` |
| SHA-256 is collision resistant (the manifest's digest names the stage and the intent record) | FIPS 180-4 |
| a rename is atomic across a crash; a synced file and its directory entry survive one. The received files are synced before the intent record: an fsync(2) of each of the offer's files, up to 32 at once, and of nothing else (Linux; a failed writeback fails the file's next fsync(2), errseq, as below), an fsync(2) per file then the intent's F_FULLFSYNC, which flushes the drive's whole cache (macOS), FlushFileBuffers or fsync per file (elsewhere) | rename(2), fsync(2), fcntl(2) F_FULLFSYNC; `xfer/sync_*.go` |
| an exclusive lock on the stage's lock file excludes every other holder, in this or another process, until it is released or its holder dies (the kernel releases it); it is advisory: only receivers take it | flock(2) LOCK_EX (Linux, macOS, BSDs: per open file description), LockFileEx LOCKFILE_EXCLUSIVE_LOCK (Windows); `xfer/lock_*.go` |
| a rename can refuse an existing destination atomically: renameat2 RENAME_NOREPLACE (Linux 3.15+), renamex_np RENAME_EXCL (macOS 10.12+), MoveFileEx without MOVEFILE_REPLACE_EXISTING (Windows). Where a file system refuses the flag (Linux EINVAL, EOPNOTSUPP or ENOSYS; macOS ENOTSUP or EINVAL), and on other platforms, a file is linked (link(2) fails on an existing name) then unlinked, and a directory commit is refused (`ErrNoAtomicRename`): the model's Rename holds only where a primitive exists | rename(2) of Linux and macOS, link(2), MoveFileExW; `xfer/rename_*.go` |
| a write the receiver makes stores the bytes it was given at its offset, or returns an error (pwrite(2); a failed writeback fails the file's fsync(2), Linux errseq since 4.13; on Linux a whole chunk is written with O_DIRECT, open(2): the device's write, its error returned by that pwrite, the file's metadata durable by its fsync(2) before the commit as every buffered write's): the final check no longer reads back a file every chunk of which this receive verified and wrote (Stripe.tla `Trusted`, Resume.tla `Finish`); that read came from the page cache anyway, so it never saw the media. Between a file's first write by a receive and its last, only that receive writes it: the stage is a 0700 directory named by the manifest's digest, held under the receive's lock; a write by another program after the last is caught by the mtime recheck (Stripe.tla `Touch`, Offer.tla `Touch`) | pwrite(2), fsync(2), O_DIRECT; `xfer/receive.go` `read` (`keep`, `fresh`), `open`, `writeChunk`; `xfer/direct_linux.go`; `xfer/stripe.go` `final` |
| a write to a file changes its size or its mtime (both checks of a file, the per-file ones and the rechecks before the done frame and the commit, compare size and mtime, not the bytes); a write that restores both is caught only while the file is sent (the receiver verifies each chunk) | stat(2) st_mtim (POSIX: a write marks it for update); `xfer/send.go` `unchanged`, `recheck`; `xfer/receive.go` `verify`, `recheck` |
| Stripe.tla: the K sessions of one receive are independent byte streams (one QUIC connection each, or streams of one connection: the model does not care which); a session delivers its sender's bytes in order or ends; an end before its set is read, clean or not, is a death (`Die`: the receiver counts a set done only once it read every chunk of it, as Resume.tla's `commit-cut`); a session holds at most its stream window unread | RFC 9000 sections 2.2 (a stream's bytes in order), 4.1 (stream flow control); TLS 1.3 records as above; `xfer/receive.go` `read` (a short file is `io.ErrUnexpectedEOF`) |
| Delivered.tla: a session carries bytes both ways independently (a write in one direction does not wait for a read in the other) and holds a bounded number of bytes between its ends; a cut loses what it held, in both directions. While a sender serves an offer the receiver's stage is not lost (a stage removed or rotted between sessions makes the receiver's count smaller than one it told before: the sender then keeps showing its largest count until the receiver passes it; `Monotone` wins over `Truth` there). With K sessions every session's echo carries the receive's one count, and the sender shows the largest: the model's one session with echoes lost | RFC 9000 sections 2.2, 4.1 (streams are bidirectional, each direction with its own flow control); `xfer/send.go` `ServeContext`; `xfer/receive.go` `read`, `wrote` |
| SwitchStatus.tla: a pathswitch session that Attaches a move resends every byte the peer has not acknowledged on the new stream, and an ABORT answers a move for a session the server does not know (Refuse), resetting the client's session | link `pathswitch/conn.go` `Move`, `Attach`, `Refuse`; link `spec/DirectPath.tla` |

## Code map

| spec | code |
|---|---|
| `Open` (the part verified with its kept tree, the chunks asked for) | `xfer/receive.go` `parts`, `handedOn` (`xfer/port.go` `Streamer`), `runs`, `keptTree`, `open`; `xfer/xfer.go` `need`, `validRuns`; `xfer/send.go` `sendFile`; `xfer/verified` `Good` |
| `Send`, `Bad` (a chunk verified on arrival, written in order, or refused) | `xfer/send.go` `sendFile`; `xfer/receive.go` `read` (frameTree, frameData, `keep`, `inFlight`, `ErrUnverified`); `xfer/verified` `Chunk` |
| `Finish` (a file this receive verified and wrote whole trusted, Stripe.tla `Trusted`; of any other the chunks it did not write verified on disk, kept on mismatch) | `xfer/receive.go` `wroteChunk`, `handedOn`, `trusted`, `verify`, `commit`; `xfer/verified/verified.go` `VerifyExcept`; `xfer/stripe.go` `final`; `xfer/verified` `Verify` |
| `Cut`, `Crash` | `xfer/receive.go` `Receive` (a cut leaves the stage); `cmd/nfltr-send` `receiveCmd` (the next session); `Crash` to an empty part is also the stage's removal: an abandoned one's (`sweep`, `StageLife`) |
| `Rot` | the disk; `xfer/receive.go` `verify` (in a session), `parts` (between sessions) |
| `Change` | the sender's disk; `xfer/send.go` `unchanged`; the stage is named by the manifest's digest, its frames' (`newReceiver`, `xfer/manifest.go` `manifest`; docs/manifest.md) |
| `Commit.tla` `Open` (the stage's lock, busy; with the intent, the recovery) | `xfer/receive.go` `newReceiver`, `lockStage`, `Receive`; `xfer/apart.go` (where each entry lands); `xfer/lock_*.go` |
| `Commit.tla` `Begin` (the taken check, the intent with the manifest) | `xfer/receive.go` `commit`, `taken`, `writeIntent`; `xfer/sync_*.go` (the files synced before it) |
| `Commit.tla` `Rename`, `Stop`, `Finish` | `xfer/receive.go` `commit` (one pass in manifest order: a moved entry compared with the manifest, `placed`; a staged one renamed, `move`; the sync, the stage removed), `xfer/rename_*.go` `renameNoReplace`; `Receive`, `end` and `Answer.keep` (the stage kept) |
| `Resume.tla` `Adopt`; for the offer whose stage is emptied, `Commit.tla` `Expire` (its lock taken, no intent) | `xfer/receive.go` `adopt` |
| `Commit.tla` `Expire` (and `Open` by the sweep) | `xfer/receive.go` `sweep`, `finishStage` (with its intent: `commit`, as a recovery) |
| `End.tla` `Answer`, `Close`, `Exit`, `Fail`, `Retell`, `Unserved`, `GiveUp` | `xfer/receive.go` `Receive` (the answer: a commit stands when it does not go, `answer`), `Retell`; `cmd/nfltr-send` `receiveTo`, `receiveOnce`, `retellOnce` (the close, the dials again, the exit status); `Read`: `xfer/send.go` `Serve` (an answer in place of the want); github.com/nfltr/nfltr/relay `client/nfnet` `Conn.Close`, `dropMux` |
| `End.tla` `Read` | `xfer/send.go` `Serve` (the answer read); `cmd/nfltr-send` `serve` (`--once` ends on it) |
| `Offer.tla` `SendFile`, `Done` (the sender's checks), `Commit` (the receiver's recheck) | `xfer/send.go` `Serve`, `sendFile`, `unchanged`, `recheck`; `xfer/receive.go` `read`, `verify`, `recheck`, `commit` |
| `Delivered.tla` `Write` (the echo: absolute, rate limited, never waited for), `ReadEcho`, `ReadAnswer`, `Reopen` (the want's count) | `xfer/receive.go` `read` (`keep`), `xfer/stripe.go` `wrote`; `xfer/send.go` `ServeContext`, `Serving` |
| `Stripe.tla` | `cmd/nfltr-send` `receiveOnce`, `dialers` (K sessions of one receive, a Dialer each); `xfer/stripe.go` (`ReceiveFrom`, `stripe`: the pool, the sets, a session's rest, the slow tail, the one commit), `xfer/beside.go` (`Split`: when a receive crawls, `split`, `takes`); `xfer/receive.go` `read` (a session's set, written in order), `need`; `xfer/send.go` `Serve`, `sendFile` (a want's set, sent in index order) |
| `Reopen.tla` | `xfer/reopen.go` (`reopens`: `failed`, `cut`, `missed`, the budget, `Receiving.Outage`; `firstSession`), `xfer/stripe.go` `stripe` (`open`, `moved`), `reopenWait`; nfltr `cmd/nfltr/internal/anoncli/share.go` (`receiveOutage`, `answered`) |
| `CopyEnd.tla` `Commit`, `List`, `Answer`, `Off` | `xfer/stripe.go` `ReceiveFrom` (`Receiving.Committed`), `stripe` (`Refusal`); nfltr `cmd/nfltr/internal/inboxd/recv.go` (`serve`, `stop`), `cmd/nfltr/internal/catcli/inbox.go` `ended` |
| `CopyEnd.tla` `Last`, `Read`, `Cut`, `Reopen`, `Offline` | `xfer/send.go` `ServeContext` (`Serving.Asked`); `push/push.go` (`Stripe`); nfltr `cmd/nfltr/internal/connectcli/cp.go` (`runCp`) |
| `InboxLink.tla` `Keep`, `List`, `Link`, `Tell` | `xfer/stripe.go` `ReceiveFrom` (`Receiving.Committed` puts `Answer.Link`); nfltr `cmd/nfltr/internal/catcli/inbox.go` (`ended`, `add`), `items.go` (`keep`, `clear`, `make`, `served`), `links.go` `give`; what was chosen from several items is kept and listed by `inbox_choose.go` `keepChoice`, then the same |
| `InboxLink.tla` `Serve`, `Answer`, `Hear`, `Get`, `End`, `Expire`, `Scan`, `Die` | nfltr `cmd/nfltr/internal/catcli/links.go` (`linkServer`; `Answer`: `say`), `items.go` (`link`, `end`), `inbox_send.go` `inboxRevoke` |
| `InboxLink.tla` `Look`, `Accept`, `Admit`, `Cut`, `Finish` | `xfer/send.go` `ServeContext` (`Serving.Asking` gets the want's claim before a byte goes), `xfer/stripe.go` `Receiving.Claim`; nfltr `cmd/nfltr/internal/catcli/items.go` `claim`, `links.go` (`linkServer`) |
| `InboxGrant.tla` `Look` | `push/look.go` (`Grant.Look`, `Transfer.Look`); nfltr `cmd/nfltr/internal/inboxd/grantserve.go` `look` |
| `InboxGrant.tla` `Ask`, `Land`, `Count`, `Revoke`, `Expire`, `Die` | nfltr `cmd/nfltr/internal/inboxd/grantserve.go` (`ask`, `landing`, `landed`, `take`, `over` read at each session and at the landing), `grants.go` (`make`, `revoke`, `state`); `xfer/stripe.go` (`Receiving.Check`, `Landing`, `Committed`) |
| `InboxPair.tla` `ScanYes`, `ShowYes`, `Keep`, `Sure`, `GiveUp` | `push/pair.go` (`Reading.Read`: `Keep` before the close, `Show`: its last wait); the phone's app (not in this repository) |
| `InboxPair.tla` `Ask`, `Land`, `Refused`, `Hear`, `Remove`, `Open`, `Close` | the phone's app (not in this repository); of a computer `cmd/nfltr/internal/catcli/todevice.go` (`SendToDevice`, `AskDevices`), `cmd/nfltr/internal/inboxd/grants.go` (`Revoke`), `grantserve.go` |
| `InboxPair.tla` `AskOff` | `cmd/nfltr/internal/inboxd/grants.go` (`ToAsk`), `grantserve.go` `about`, `cmd/nfltr/internal/catcli/todevice.go` `AskDevices` |
| `InboxPair.tla` `TurnOff`, `TurnOn`, `Make`, `Say`, `HearOff`, and the settling in `Open` | the phone's app (not in this repository); of a computer `cmd/nfltr/internal/inboxd/grants.go` (`SwitchOff`, `Removed`), `cmd/nfltr/internal/catcli/todevice.go` `SendToDevice` |
| `InboxPair.tla` `Offer`, `Let`, `LetNot`, `Tell` | `push/look.go` (`About.Device`, `Grant.GiveBack`, `ReadBack`); nfltr `cmd/nfltr/internal/inboxd/grantserve.go` `about` |
| `InboxStore.tla` | `xfer/objects.go`; nfltr `cmd/nfltr/internal/catcli/place_bucket.go`, `inbox.go` (`add`: `List`) |
| `OwnInbox.tla` `Asked`, `Swept`, `Serve`, `Yield`, `Land` | nfltr `cmd/nfltr/internal/inboxd/parked.go` (`shareFor`, `runShare`, `endShares`), `grantserve.go`, `ownapp.go` (`serveGrants`: `Serve`, `Yield`), `links.go`; `cmd/nfltr/internal/anoncli/inboxshare.go` |
| `OwnInbox.tla` `Direct`, `Late`, `Claim`, `Reopen`, `Forget`, `Again`, `Send` | nfltr `cmd/nfltr/internal/anoncli/inboxway.go` (`find`, `share`, `known`, `letGo`), `inbox.go` |
| `PeerMeet.tla` `HostMeets`, `Ask`, `Up`, `HostForgets` | `peer/meet.go` (`host`, `proved`, `answer`) |
| `PeerMeet.tla` `GuestMeets`, `Claim`, `Again` | `peer/meet.go` (`guest`, `ask`); `peer/peer.go` (`Offer`, `Join`) |
| `PeerLife.tla` `Over`, `Carry` | relay-core `core/anonshare/apps.go` (`appLife`), `rendezvous.go` (`claim`, `timeout`, `Rendezvous.OnBind`) |
| `PeerLife.tla` `Tell`, `Direct`, `DirectDies`, `Rebox`, `Full`, `NoPairing` | `peer/life.go` (`warn`, `outlives`, `unboxed`, `offerBox`, `joinBox`) |
| `PeerLife.tla` `Leaves`, `Hears`, `Gone` | `peer/life.go` (`Remove`, `say`, `hear`), `peer/peer.go` (`Close`, `lost`) |
| `SwitchStatus.tla` `Open`, `Register`, `Remove` | nfltr `cmd/nfltr/internal/anoncli/stripes.go` `open` (`opening`: pending before the OPEN goes out), `add`, `idleSession.Close` (removed after Stripe.Close) |
| `SwitchStatus.tla` `Attach` | nfltr `internal/paths/direct.go` (the direct server: `stripes.wait`, `Stripe.Attach`, `pathswitch.Refuse`); link `pathswitch/conn.go` `Attach` (the resend) |
| `SwitchStatus.tla` `Move`, `Read`, `Ack`, `End` | nfltr `internal/paths/direct.go` (the sender's moves), `stripes.go` `serve`; link `pathswitch/conn.go` `Move`, `Close` |
| `TraceCommit.tla`, `TraceResume.tla`, `TraceStripe.tla`, `TraceLog.tla`, `traces.sh`, `traces/` | `xfer/trace_on.go` (the recorder), `xfer/trace_off.go`; the call sites in `xfer/receive.go` (behind `traceOn`) |
| `PhoneBuffer.tla` `Put`, `Sync`, `Drop`, `Say`, `End`, `Remove`, `Expire`, `Confirm`, `CopySync`, `Swap`, `Answer`, `Shed` | nfltr `cmd/nfltr/internal/inboxd/waiting.go` (`take`, `land`, `known`, `end`, `Sweep`, `confirm`, `Asked`), `waitserve.go` |
| `PhoneBuffer.tla` `Fetch`, `Whole`, `Land`, `Sign`, `Forget`, `Once` | nfltr `cmd/nfltr/internal/inboxd/collect.go`, `waitserve.go` `landItem`, `grantserve.go` `twice` |
| `PhoneBuffer.tla` `Hear` | nfltr `cmd/nfltr/internal/inboxd/asked.go` (`AskLeft`, `hears`), `leave.go` (`goes`) |
| `TracePhoneBuffer.tla` | nfltr `cmd/nfltr/internal/inboxd/buffertrace_on.go` (the recorder), `buffertrace_off.go` |

## Traces

`make spec-traces` (`spec/traces.sh`) runs the xfer tests with
`-tags sendtrace`: `xfer/trace_on.go` writes one NDJSON line per model step
a receiver takes, per generation of a stage (from its creation to its
removal), one file for Commit.tla and one per non-empty file for
Resume.tla. Each is checked with TLC (`TraceCommit.tla`, `TraceResume.tla`,
`-coverage 1`): accepted when a behaviour of the model takes every line
(`TraceNotDone` violated); a line that maps to no action rejects it. The
actions no accepted behaviour takes are listed as test gaps (none now; the
tests `TestPartWhoseTailWasLostResumes`,
`TestNameTakenDuringTheTransferRefusesTheCommit` and
`TestStaleStageOfACutTransferIsRemoved` closed Crash, Begin's refusal and
Expire; `TestUnverifiedChunkIsRefused` and
`TestSenderRefusesAFileRewrittenWhileSent` take Bad and Change). Without
the tag the recorder is `xfer/trace_off.go`, every call site behind the
constant `traceOn`: no code in a release binary. A TLC run over
`TRACE_LIMIT` seconds (120) is stopped and the job fails with the trace's
name.

| line (code) | action |
|---|---|
| Commit `Init` {n} (`newReceiver` makes the stage) | the model's constants: N tops; P the receivers named |
| `Open` {p, rec} / `Busy` / `Taken` (`newReceiver`, the lock taken or not, under the recorder's mutex) | `Open(p)`; Busy and Taken a stutter step whose model reason holds (the lock held or the stage just finished; a name taken) |
| `Write` {t}, `Verify` {t} (`read`: a top's first file started; its last file verified; at `commit`, a top holding no file) | `Write`, `Verify` |
| `Begin`, `BeginRefused` (`commit`: the intent synced; a name taken) | `Begin` |
| `Rename` {t}, `RenameRefused` {t}, `Stop` (`commit`, per top in order; a receiver that died in its commit: `end`) | `Rename`, `Stop` |
| `Gone` {t} (`commit`: an entry neither staged nor in place), `Settle` (the stage removed after a commit that found one) | `Rename` past a name taken away, `Settle` |
| `Finish` (before the stage's removal under its lock), `Cut` (`end`: the lock released before the commit) | `Finish`, `Cut` |
| `Expire` (`finishStage`: a stale stage without its intent) | `Expire`; of a stage holding nothing, a stutter |
| Resume `Init` {n} | N: the file's length in chunks of `maxData` bytes |
| `Open` {part, off} (`read`, a start frame: the part on disk before the cut to the offset, as chunk digests; the offset in chunks; a chunk handed on (`Streamer`), which cannot be read back, as the value it was verified with) | `Open`; once verified, `Served` |
| `Send` {i, v} (a chunk verified and complete on disk), `Bad` {i, v} (a chunk that did not verify), `Finish` {ok} (`verify` when it fails; when it verifies, at the commit's `recheck`, failed for the file it refuses: Resume's Finish commits, the offer only after its recheck, Offer.tla), `Cut` (the session ended inside the file, or after a file it verified and before the recheck) | `Send`, `Bad`, `Finish` (a refused recheck after a hidden `Rot`), `Cut` |
| `Take` {t} (written by the test that moves its own file out of the way) | `Take` of a foreign name |
| hidden | Commit `Foreign`, `Replace` (someone else's names), `Take` of a name the commit put in place; Resume `Rot`, `Crash`, `Change` (taken only towards the next line); the offer one whose chunk at each position was taken there, the sender's file `src` one whose chunk at each position was taken or refused there |

Abstractions and limits: the tests run receivers and senders as goroutines
of one process, and receivers meet only through the stage's lock, whose
acquire and release the recorder writes atomically with their lines, so one
file in write order is a linearization (no vector clock); receivers in
separate processes are not traced. Senders are not recorded. A chunk is
`maxData` bytes; a part not cut at a chunk boundary (a sender that frames
otherwise, then a resume) is logged with offset -1 and rejected. Empty
files are not in Resume (its committed `<<>>` is "not committed").

| mutant trace (`spec/traces/`) | the failure | invariant it protects |
|---|---|---|
| `mutant-commit-cut-resume` | a file finished after a clean end mid-file | Resume `Safe` |
| `mutant-resume-unverified-resume` | a resume after a chunk that does not verify | Resume `Resumed` |
| `mutant-kept-replaced-resume` | a 20-chunk file resumed keeping five chunks another program replaced (long enough that a step trying every subset of its chunks runs into `TRACE_LIMIT`) | Resume `Resumed` |
| `mutant-accept-unverified-resume` | a chunk refused, then the same chunk written | Resume `Kept` |
| `mutant-sweep-deletes-intent-commit` | the sweep removes a stage holding its intent | `Kept` |
| `mutant-no-lock-commit` | a second receiver opens a held stage | `Intact` |
| `mutant-finish-part-way-commit` | a commit finished with a top not in place | `Committed` |
| `mutant-no-intent-commit` | a recovery without an intent record | `AllOrNone` |
| `mutant-replace-commit` | a rename onto a name someone else took | `NoReplace` |
| `mutant-unknown-step-commit` | a step that is no action of the model | (rule: every line maps to an action) |

`Done` (both models) is a liveness property: no finite trace violates it,
so it has no mutant trace.

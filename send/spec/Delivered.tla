---------------------------- MODULE Delivered ----------------------------
\* The sender's progress is what the receiver has (README "Delivered.tla").
\* One file of N chunks goes over a session that holds up to Buf chunks
\* between the ends (the session's send buffer, its flow-control windows,
\* a relay's buffer, a chain's joints): what the sender wrote runs ahead
\* of what the receiver wrote by up to Buf. The receiver tells the sender,
\* on the session's reverse direction, the count it has written: an
\* absolute count, sent by a writer of its own that holds one frame at a
\* time; a count that comes while the writer is busy, or sooner than the
\* rate allows, is not sent (the next one says more). The sender reads
\* the reverse direction while it sends and shows the largest count it
\* read. The session may be cut and opened again (a resume: the want
\* carries the receiver's count); the transfer is done, at both ends, on
\* the receiver's answer only.
EXTENDS Naturals

CONSTANTS
    N,      \* the file's chunks
    Buf,    \* chunks the session holds between the ends
    MaxCuts,\* cuts of the session
    Mutant  \* "none" | "blocking-echo" | "delta-echo" | "done-waits-for-echo" | "done-at-total"

None == N + 1 \* no frame on the reverse direction

VARIABLES
    pos,       \* sender: chunks it wrote to its sessions (the old Sent)
    fwd,       \* chunks in the session, written by the sender, not yet by the receiver
    written,   \* receiver: chunks verified and written to its file (kept across cuts: its stage)
    echoed,    \* receiver: the count its session's last echo carried (0: none yet)
    rev,       \* the echo on the reverse direction: its value on the wire, or None
    revAbs,    \* ghost: the receiver's count when that echo was written
    seen,      \* ghost: revAbs of the last echo the sender read
    delivered, \* sender: the count it shows
    sstate,    \* sender: "sending" | "waiting" (its done frame is out) | "done"
    rstate,    \* receiver: "open" | "committed"
    ans,       \* the receiver's answer: "none" | "inflight" | "read"
    up,        \* the session is open
    cuts

vars == <<pos, fwd, written, echoed, rev, revAbs, seen, delivered, sstate, rstate, ans, up, cuts>>

Max(a, b) == IF a > b THEN a ELSE b

TypeOK ==
    /\ pos \in 0..N /\ fwd \in 0..Buf /\ written \in 0..N /\ echoed \in 0..N
    /\ rev \in 0..None /\ revAbs \in 0..N /\ seen \in 0..N
    /\ delivered \in 0..(2 * N)
    /\ sstate \in {"sending", "waiting", "done"}
    /\ rstate \in {"open", "committed"}
    /\ ans \in {"none", "inflight", "read"}
    /\ up \in BOOLEAN /\ cuts \in 0..MaxCuts

Init ==
    /\ pos = 0 /\ fwd = 0 /\ written = 0 /\ echoed = 0
    /\ rev = None /\ revAbs = 0 /\ seen = 0 /\ delivered = 0
    /\ sstate = "sending" /\ rstate = "open" /\ ans = "none"
    /\ up = TRUE /\ cuts = 0

\* Send: the sender writes the next chunk to the session (it has room).
Send ==
    /\ up /\ sstate = "sending" /\ pos < N /\ fwd < Buf
    /\ pos' = pos + 1 /\ fwd' = fwd + 1
    /\ UNCHANGED <<written, echoed, rev, revAbs, seen, delivered, sstate, rstate, ans, up, cuts>>

\* SendDone: every chunk is out; the sender writes its done frame and
\* waits for the answer.
SendDone ==
    /\ up /\ sstate = "sending" /\ pos = N
    /\ sstate' = "waiting"
    /\ UNCHANGED <<pos, fwd, written, echoed, rev, revAbs, seen, delivered, rstate, ans, up, cuts>>

\* Write: the receiver verifies the session's next chunk and writes it to
\* its file. Then it may echo its count: only when its echo writer is
\* free (rev = None), and only when the rate allows (either branch: the
\* model does not count bytes or time). blocking-echo: the receive loop
\* writes the echo itself, so the next chunk waits for the last echo to
\* leave. delta-echo: the echo carries the chunks written since the
\* session's last echo, so a resumed session's first echo counts again
\* what the want already told.
Write ==
    /\ up /\ fwd > 0 /\ rstate = "open"
    /\ Mutant = "blocking-echo" => rev = None
    /\ fwd' = fwd - 1 /\ written' = written + 1
    /\ \/ /\ rev = None
          /\ rev' = IF Mutant = "delta-echo" THEN written' - echoed ELSE written'
          /\ revAbs' = written' /\ echoed' = written'
       \/ /\ Mutant /= "blocking-echo"
          /\ UNCHANGED <<rev, revAbs, echoed>>
    /\ UNCHANGED <<pos, seen, delivered, sstate, rstate, ans, up, cuts>>

\* ReadEcho: the sender reads an echo off the reverse direction (while it
\* sends: this action never waits for Send) and shows the largest count.
ReadEcho ==
    /\ up /\ rev /= None
    /\ delivered' = IF Mutant = "delta-echo" THEN delivered + rev ELSE Max(delivered, rev)
    /\ seen' = revAbs /\ rev' = None
    /\ UNCHANGED <<pos, fwd, written, echoed, revAbs, sstate, rstate, ans, up, cuts>>

\* Commit: the receiver read the done frame after every chunk, verified,
\* synced and renamed. No echo is needed for it.
Commit ==
    /\ up /\ rstate = "open" /\ sstate = "waiting" /\ fwd = 0 /\ written = N
    /\ rstate' = "committed"
    /\ UNCHANGED <<pos, fwd, written, echoed, rev, revAbs, seen, delivered, sstate, ans, up, cuts>>

\* Answer: the committed receiver writes its answer, after its echo
\* writer's last frame left (one writer at a time on the session); also
\* on a session opened after the commit (End.tla Retell).
Answer ==
    /\ up /\ rstate = "committed" /\ ans = "none" /\ rev = None
    /\ ans' = "inflight"
    /\ UNCHANGED <<pos, fwd, written, echoed, rev, revAbs, seen, delivered, sstate, rstate, up, cuts>>

\* ReadAnswer: the sender reads the answer: done, and everything is
\* delivered. done-waits-for-echo: it is done only once the echoes said so.
ReadAnswer ==
    /\ up /\ ans = "inflight" /\ sstate /= "done"
    /\ Mutant = "done-waits-for-echo" => delivered = N
    /\ ans' = "read" /\ sstate' = "done" /\ delivered' = N
    /\ UNCHANGED <<pos, fwd, written, echoed, rev, revAbs, seen, rstate, up, cuts>>

\* DoneAtTotal (mutant done-at-total only): the sender calls the transfer
\* done when its count reaches the total.
DoneAtTotal ==
    /\ Mutant = "done-at-total" /\ sstate /= "done" /\ delivered = N
    /\ sstate' = "done"
    /\ UNCHANGED <<pos, fwd, written, echoed, rev, revAbs, seen, delivered, rstate, ans, up, cuts>>

\* Cut: the session ends; what it held in either direction is lost.
Cut ==
    /\ up /\ cuts < MaxCuts /\ sstate /= "done"
    /\ up' = FALSE /\ cuts' = cuts + 1
    /\ fwd' = 0 /\ rev' = None
    /\ ans' = IF ans = "inflight" THEN "none" ELSE ans
    /\ UNCHANGED <<pos, written, echoed, revAbs, seen, delivered, sstate, rstate>>

\* Reopen: a new session. The receiver's want carries its count: the
\* sender sends from there and shows at least that (a resume).
Reopen ==
    /\ ~up /\ sstate /= "done"
    /\ up' = TRUE
    /\ IF rstate = "committed"
         THEN UNCHANGED <<pos, echoed, delivered, sstate>>
         ELSE /\ pos' = written /\ echoed' = 0 /\ sstate' = "sending"
              /\ delivered' = Max(delivered, written)
    /\ UNCHANGED <<fwd, written, rev, revAbs, seen, rstate, ans, cuts>>

\* Over: the sender is done; nothing else matters.
Over == sstate = "done" /\ UNCHANGED vars

\* Forward: every step but the sender's reads of the reverse direction.
Forward == Send \/ SendDone \/ Write \/ Commit \/ Answer \/ DoneAtTotal \/ Cut \/ Reopen \/ Over

Next == Forward \/ ReadEcho \/ ReadAnswer

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* SpecSlow: the sender may stop reading the reverse direction for ever
\* (a slow reader: no fairness for its reads).
SpecSlow == Init /\ [][Next]_vars /\ WF_vars(Forward)

\* Truth: the sender never shows more than the receiver wrote, which is
\* never more than the sender sent.
Truth == delivered <= written /\ (up => written <= pos)

\* Repaired: the count shown is at least what the last echo read said: an
\* echo lost (a cut, a busy writer, the rate) is made good by the next.
Repaired == delivered >= seen

\* DoneOnAnswer: the sender is done only once the receiver committed.
DoneOnAnswer == sstate = "done" => rstate = "committed"

\* EndsEqual: a done sender shows the whole file.
EndsEqual == sstate = "done" => delivered = N

\* Monotone: the count shown never goes back, across cuts and resumes.
Monotone == [][delivered' >= delivered]_vars

\* Done: the transfer ends at the sender (the echoes may all be lost).
Done == <>(sstate = "done")

\* Received (under SpecSlow): the receiver commits however slowly the
\* sender reads the reverse direction: an echo never holds the receive.
Received == <>(rstate = "committed")

\* Witnesses (TLC must violate each: the model reaches the interesting case).
\* The sender wrote the whole file (the old Sent: 100%) while the receiver
\* has Buf chunks less.
WitnessAhead == ~(pos = N /\ sstate = "waiting" /\ written = N - Buf)
\* Done with no echo ever read.
WitnessNoEcho == ~(sstate = "done" /\ seen = 0)
\* An echo read after a cut lost an earlier one.
WitnessLostEcho == ~(cuts > 0 /\ seen > 0 /\ seen = written /\ echoed = written /\ pos = N)
\* Done after a resume that started from the receiver's count.
WitnessResumed == ~(sstate = "done" /\ cuts > 0 /\ seen > 0)
=============================================================================

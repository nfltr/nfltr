------------------------------ MODULE Reopen ------------------------------
\* Copyright 2026 nfltr
\* SPDX-License-Identifier: Apache-2.0
\*
\* When a receive opens its next session, its first one too (Init: none is
\* open), and when it gives up (Stripe.tla
\* Dial, OpenBreak, Notice and GiveUp say what those do to the chunks; here
\* a chunk is only a count). The relay between the two ends goes down and
\* comes back at any time, any number of times, for any length (RelayDown,
\* RelayUp). Two failures differ: a session that opened and then failed
\* (the sender was reached: Notice), of which Budget in a row with no chunk
\* written between them end the receive, and an open that failed (nothing
\* was reached: OpenFail), which says nothing about the sender: those end
\* it only once no session was open for Deadline ticks. Sessions cut together
\* (the relay took all K down) are one failure: one counts only when it was
\* dialed after the last that did (a failed open between them hides none: a
\* relay that flaps still spends the budget). After a failure the next dial
\* waits (Delay: 1 tick doubling up to Cap, jittered; failures during a wait
\* do not lengthen it), and while opens fail one dial is under way at a time. Time is a tick; a
\* step the receiver can take is taken before the next (Tick).

EXTENDS Naturals, FiniteSets

CONSTANTS N,        \* chunks to fetch
          K,        \* sessions at once
          Budget,   \* sessions that opened and failed in a row that end a receive
          Cap,      \* the longest wait before a dial, in ticks
          Deadline, \* ticks with no session open that end a receive
          OpenB,    \* ticks a dial that nothing answers takes to fail
          Mutant    \* "none", or the planted failure (README "Reopen")

Conns == 1..K
MaxTries == 4 \* tries is counted up to here (Delay is Cap from 2 on)

VARIABLES left,   \* chunks to fetch
          up,     \* the relay is there
          flip,   \* it came or went in this tick (at most once in each)
          stable, \* ticks since it came back (counted up to Cap + OpenB + 1)
          st,     \* st[k]: "idle" | "opening" | "open" | "dead" (cut, not yet noticed)
          hung,   \* hung[k]: k's dial met a relay that was down: it fails, OpenB ticks at most after
          age,    \* age[k]: ticks k's dial has taken
          new,    \* new[k]: k was dialed after the last session failure that counted
          fails,  \* the receiver's count of failed sessions in a row
          tries,  \* failures in a row, opens too (the wait's exponent)
          wait,   \* ticks until the next dial
          down,   \* the last open failed: one dial at a time
          quiet,  \* ticks with no session open
          row,    \* ghost: sessions in a row that opened and failed, those cut together once
          dials,  \* ghost: dials in this tick since its last chunk
          lost,   \* ghost: an open failed in this receive
          phase   \* "run" | "done" (every chunk in) | "ended" (gave up)

vars == <<left, up, flip, stable, st, hung, age, new, fails, tries, wait, down, quiet, row, dials, lost, phase>>

Min(a, b) == IF a < b THEN a ELSE b
Margin == Cap + OpenB

TypeOK ==
    /\ left \in 0..N /\ up \in BOOLEAN /\ flip \in BOOLEAN /\ stable \in 0..(Margin + 1)
    /\ st \in [Conns -> {"idle", "opening", "open", "dead"}]
    /\ hung \in [Conns -> BOOLEAN] /\ age \in [Conns -> 0..OpenB] /\ new \in [Conns -> BOOLEAN]
    /\ fails \in 0..(Budget + K) /\ tries \in 0..MaxTries /\ wait \in 0..8
    /\ down \in BOOLEAN /\ quiet \in 0..(Deadline + 1)
    /\ row \in 0..(Budget + K) /\ dials \in 0..(K + 1) /\ lost \in BOOLEAN
    /\ phase \in {"run", "done", "ended"}

Init ==
    /\ left = N /\ up = TRUE /\ flip = FALSE /\ stable = Margin + 1
    /\ st = [k \in Conns |-> "idle"] /\ hung = [k \in Conns |-> FALSE]
    /\ age = [k \in Conns |-> 0] /\ new = [k \in Conns |-> TRUE]
    /\ fails = 0 /\ tries = 0 /\ wait = 0 /\ down = FALSE /\ quiet = 0
    /\ row = 0 /\ dials = 0 /\ lost = FALSE /\ phase = "run"

Opening == Cardinality({k \in Conns : st[k] = "opening"})
Active == {k \in Conns : st[k] \in {"open", "dead"}}
Bud == IF Mutant = "budget-per-piece" THEN 1 ELSE Budget

\* Delay: the waits a t-th failure in a row allows (half the full wait at
\* least: the jitter). Mutants: "no-backoff" (none), "uncapped" (doubling
\* on past Cap).
Delay(t) ==
    LET full == CASE t = 1 -> 1 [] t = 2 -> 2 [] t = 3 -> 4 [] OTHER -> 8
        d == IF Mutant = "uncapped" THEN full ELSE Min(full, Cap)
    IN IF Mutant = "no-backoff" THEN {0} ELSE ((d + 1) \div 2)..d

\* Overdue: no session was open for Deadline ticks. Mutant
\* "unbounded-retry": no deadline.
Overdue == quiet >= Deadline /\ Mutant /= "unbounded-retry"

CanDial(k) ==
    /\ phase = "run" /\ st[k] = "idle" /\ wait = 0
    /\ fails + Opening < Bud
    /\ ~down \/ Opening = 0
    /\ ~(Overdue /\ Active = {})
Dial(k) ==
    /\ CanDial(k)
    /\ st' = [st EXCEPT ![k] = "opening"]
    /\ hung' = [hung EXCEPT ![k] = ~up]
    /\ age' = [age EXCEPT ![k] = 0]
    /\ new' = [new EXCEPT ![k] = TRUE]
    /\ dials' = Min(dials + 1, K + 1)
    /\ UNCHANGED <<left, up, flip, stable, fails, tries, wait, down, quiet, row, lost, phase>>

\* OpenOK: the sender was reached: the clock without a session stops.
OpenOK(k) ==
    /\ phase = "run" /\ st[k] = "opening" /\ up /\ ~hung[k]
    /\ st' = [st EXCEPT ![k] = "open"]
    /\ down' = FALSE /\ quiet' = 0
    /\ UNCHANGED <<left, up, flip, stable, hung, age, new, fails, tries, wait, row, dials, lost, phase>>

\* Failed: k ended without its chunks: the next dial waits, unless a wait
\* runs already (those cut together start one).
Failed(k) ==
    /\ st' = [st EXCEPT ![k] = "idle"]
    /\ IF wait = 0
       THEN tries' = Min(tries + 1, MaxTries) /\ wait' \in Delay(tries + 1)
       ELSE UNCHANGED <<tries, wait>>

\* OpenFail: a dial that a relay down refused, or that nothing answered.
\* Mutants: "count-opens" (it counts as a failed session), "open-hides-cut"
\* (it is a failure sessions cut with it are one with: a relay that flaps
\* never spends the budget), "first-once" (the receive has one try at its
\* first session: with nothing written yet, a failed open ends it).
OpenFail(k) ==
    /\ phase = "run" /\ st[k] = "opening" /\ hung[k]
    /\ Failed(k)
    /\ down' = TRUE /\ lost' = TRUE
    /\ fails' = IF Mutant = "count-opens" THEN fails + 1 ELSE fails
    /\ new' = IF Mutant = "open-hides-cut" THEN [j \in Conns |-> FALSE] ELSE new
    /\ phase' = IF Mutant = "first-once" /\ left = N THEN "ended" ELSE phase
    /\ UNCHANGED <<left, up, flip, stable, hung, age, quiet, row, dials>>

\* Notice: a session that opened is cut. Mutant "cut-counts-each": each of
\* those cut together counts.
Notice(k) ==
    /\ phase = "run" /\ st[k] = "dead"
    /\ Failed(k)
    /\ fails' = IF new[k] \/ Mutant = "cut-counts-each" THEN fails + 1 ELSE fails
    /\ row' = IF new[k] THEN row + 1 ELSE row
    /\ new' = IF new[k] THEN [j \in Conns |-> FALSE] ELSE new
    /\ UNCHANGED <<left, up, flip, stable, hung, age, down, quiet, dials, lost, phase>>

\* Write: a chunk written starts everything again, whichever session wrote
\* it. Mutant "no-reset": not the budget.
Write(k) ==
    /\ phase = "run" /\ st[k] = "open" /\ up
    /\ left' = left - 1
    /\ phase' = IF left = 1 THEN "done" ELSE phase
    /\ fails' = IF Mutant = "no-reset" THEN fails ELSE 0
    /\ row' = 0 /\ tries' = 0 /\ wait' = 0 /\ dials' = 0
    /\ UNCHANGED <<up, flip, stable, st, hung, age, new, down, quiet, lost>>

\* Break: the sender fails an open session (it stopped, its file changed).
Break(k) ==
    /\ phase = "run" /\ st[k] = "open"
    /\ st' = [st EXCEPT ![k] = "dead"]
    /\ UNCHANGED <<left, up, flip, stable, hung, age, new, fails, tries, wait, down, quiet, row, dials, lost, phase>>

RelayDown ==
    /\ phase = "run" /\ up /\ ~flip
    /\ up' = FALSE /\ flip' = TRUE /\ stable' = 0
    /\ st' = [k \in Conns |-> IF st[k] = "open" THEN "dead" ELSE st[k]]
    /\ hung' = [k \in Conns |-> hung[k] \/ st[k] = "opening"]
    /\ UNCHANGED <<left, age, new, fails, tries, wait, down, quiet, row, dials, lost, phase>>
RelayUp ==
    /\ phase = "run" /\ ~up /\ ~flip
    /\ up' = TRUE /\ flip' = TRUE
    /\ UNCHANGED <<left, stable, st, hung, age, new, fails, tries, wait, down, quiet, row, dials, lost, phase>>

\* GiveUp: no session is open, and the budget is spent or none was for
\* Deadline ticks (a dial under way is cancelled).
GiveUp ==
    /\ phase = "run" /\ Active = {}
    /\ (fails >= Bud /\ Opening = 0) \/ Overdue
    /\ phase' = "ended"
    /\ st' = [k \in Conns |-> "idle"]
    /\ UNCHANGED <<left, up, flip, stable, hung, age, new, fails, tries, wait, down, quiet, row, dials, lost>>

\* Tick: a tick passes once the receiver has nothing to do: no cut to
\* notice, no dial to make, no open to finish (one a relay down hung may
\* still hang), no giving up. An open session may be slow (Write waits).
Tick ==
    /\ phase = "run"
    /\ \A k \in Conns : st[k] /= "dead" /\ ~CanDial(k)
    /\ \A k \in Conns : st[k] = "opening" => hung[k] /\ age[k] < OpenB
    /\ ~ENABLED GiveUp
    /\ flip' = FALSE /\ dials' = 0
    /\ stable' = IF up THEN Min(stable + 1, Margin + 1) ELSE 0
    /\ age' = [k \in Conns |-> IF st[k] = "opening" THEN age[k] + 1 ELSE age[k]]
    /\ wait' = IF wait > 0 THEN wait - 1 ELSE 0
    /\ quiet' = IF Active = {} THEN Min(quiet + 1, Deadline + 1) ELSE 0
    /\ UNCHANGED <<left, up, st, hung, new, fails, tries, down, row, lost, phase>>

Over == phase /= "run" /\ UNCHANGED vars

Next ==
    \/ \E k \in Conns : Dial(k) \/ OpenOK(k) \/ OpenFail(k) \/ Notice(k) \/ Write(k) \/ Break(k)
    \/ RelayDown \/ RelayUp \/ GiveUp \/ Tick \/ Over

Spec ==
    /\ Init /\ [][Next]_vars
    /\ \A k \in Conns : WF_vars(Dial(k)) /\ WF_vars(OpenOK(k)) /\ WF_vars(OpenFail(k) /\ age[k] = OpenB)
    /\ \A k \in Conns : WF_vars(Notice(k)) /\ WF_vars(Write(k))
    /\ WF_vars(GiveUp) /\ WF_vars(Tick)

\* --- properties ---

\* Patient: a receive gives up only after Budget sessions in a row opened
\* and failed with no chunk written between them, or when the relay was not
\* back for longer than the longest wait and one hung dial: a relay that
\* comes back within the deadline, that margin before its end, is found.
Patient == phase = "ended" => row >= Budget \/ (quiet >= Deadline /\ stable <= Margin)

\* Bounded: no time passes without a session open past Deadline ticks: the
\* receive ends then.
Bounded == [][Tick => Active /= {} \/ quiet < Deadline]_vars

\* Paced: at most K dials in a tick without a chunk.
Paced == dials <= K

\* Ends: every receive ends, whatever the relay does.
Ends == <>(phase /= "run")

\* --- witnesses (each must be violated: the behaviour is reachable) ---

\* every chunk in after opens failed for longer than the longest wait
WitnessOutlasted == ~(phase = "done" /\ lost)
WitnessBudgetSpent == ~(phase = "ended" /\ row >= Budget)
WitnessNeverBack == ~(phase = "ended" /\ quiet >= Deadline /\ row < Budget)
WitnessBackTooLate == ~(phase = "ended" /\ quiet >= Deadline /\ up)
=============================================================================

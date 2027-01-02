------------------------- MODULE SessionEnd -------------------------
\* When an admitted session ends (spec/enrol/README.md "SessionEnd.tla").
\* An admission holds until an end on the wall clock (a certificate's or a
\* grant's end, a list's or the rules' life). The machine ends the session
\* by a timer, and timers run on the monotonic clock, which stands still
\* while the machine sleeps. So one timer of the whole time left would end
\* the session late by all the time slept. The machine instead sleeps in
\* naps of at most Nap and reads the wall clock at each: a session is over
\* at most one nap after the machine woke, and at its end to the tick on a
\* machine that never slept.
\*
\* A change (a list, the log, the rules) has the admission checked again at
\* once: refused, the session ends; admitted, its end may have moved.
EXTENDS Integers, TLC

CONSTANTS
    Nap,        \* the longest one timer (a minute)
    MaxEnd,     \* ends an admission may have
    MaxTime,    \* clock bound
    Mutant

VARIABLES
    wall, mono, \* the machine's two clocks
    until,      \* the admission's end, by the wall clock
    timer,      \* when the timer fires, by the monotonic clock
    known,      \* the end the holder waits for
    open,
    why,        \* how the session ended: "", "expiry", "change"
    slept,      \* ghost: the machine slept in this session
    late        \* ghost: ticks awake at or past this end, the session open

vars == <<wall, mono, until, timer, known, open, why, slept, late>>

Min(a, b) == IF a < b THEN a ELSE b

\* The next timer for an end u, set now. Mutants: one-timer (the code
\* before): for all the time left; mono-clock: the time left by the
\* monotonic clock, which both clock readings of a Go time.Time carry
\* unless it is stripped.
Left(u) == u - (IF Mutant = "mono-clock" THEN mono ELSE wall)
Next1(u) == IF Mutant = "one-timer" THEN Left(u) ELSE Min(Left(u), Nap)

TypeOK ==
    /\ wall \in 0..MaxTime /\ mono \in 0..wall
    /\ until \in 1..MaxEnd /\ known \in 1..MaxEnd
    /\ open \in BOOLEAN /\ why \in {"", "expiry", "change"}
    /\ late \in 0..MaxTime

Init ==
    /\ wall = 0 /\ mono = 0
    /\ until \in 1..MaxEnd
    /\ known = until
    /\ timer = Next1(until)
    /\ open = TRUE /\ why = ""
    /\ slept = FALSE
    /\ late = 0

\* The timer fires: over, or another nap. Mutant nap-is-the-end: it ends
\* the session without a look at the clock.
Due == open /\ mono >= timer
Fire ==
    /\ Due
    /\ IF Left(known) <= 0 \/ Mutant \in {"one-timer", "nap-is-the-end"}
       THEN open' = FALSE /\ why' = "expiry" /\ UNCHANGED timer
       ELSE timer' = mono + Next1(known) /\ UNCHANGED <<open, why>>
    /\ UNCHANGED <<wall, mono, until, known, slept, late>>

\* A tick awake: what is due was done.
Tick ==
    /\ wall < MaxTime /\ ~Due
    /\ wall' = wall + 1 /\ mono' = mono + 1
    /\ late' = IF open /\ wall >= until THEN late + 1 ELSE late
    /\ UNCHANGED <<until, timer, known, open, why, slept>>

\* A tick asleep: no byte moves, no timer runs.
Sleep ==
    /\ wall < MaxTime /\ ~Due
    /\ wall' = wall + 1
    /\ slept' = (slept \/ open)
    /\ UNCHANGED <<mono, until, timer, known, open, why, late>>

\* A change after which the check still admits, until u (more or less than
\* before). Mutant change-keeps-end: the holder waits for the old one.
Admitted(u) ==
    /\ open /\ u > wall
    /\ until' = u
    /\ known' = IF Mutant = "change-keeps-end" THEN known ELSE u
    /\ timer' = mono + Next1(known')
    /\ late' = 0
    /\ UNCHANGED <<wall, mono, open, why, slept>>

\* A change after which it refuses.
Refused ==
    /\ open
    /\ open' = FALSE /\ why' = "change"
    /\ UNCHANGED <<wall, mono, until, timer, known, slept, late>>

Next == Fire \/ Tick \/ Sleep \/ Refused \/ \E u \in 1..MaxEnd : Admitted(u)

Spec == Init /\ [][Next]_vars

---------------------------------------------------------------------------
\* At most a nap past its end while the machine runs, however long it slept.
EndsSoon == late <= Nap
\* To the tick on a machine that never slept.
EndsAtItsEnd == ~slept => late = 0
\* The timer ends no session before its end.
NotEarly == why = "expiry" => wall >= until

WitnessLateAfterSleep == late = 0
WitnessSeveralNaps == ~(why = "expiry" /\ ~slept /\ mono > Nap)
WitnessMovedLater == ~(why = "expiry" /\ until = MaxEnd /\ timer < MaxEnd /\ slept)
WitnessCutByChange == why # "change"
=============================================================================

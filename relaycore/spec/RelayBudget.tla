----------------------------- MODULE RelayBudget -----------------------------
(***************************************************************************)
(* Can a relay's monthly relayed-byte budget forget bytes or admit a share *)
(* past it? (nf1.anon.month_relay_bytes.) And does the free relay pause at *)
(* its own, lower threshold of the same count, and only the free relay?    *)
(* (nf1.anon.month_free_relay_bytes.)                                      *)
(* One relay process; shares open (Open) and forward relayed bytes        *)
(* (Forward); the process restarts and loses its memory (Restart); the    *)
(* calendar month (UTC) turns (Clock, Roll), and the clock may step back.  *)
(*                                                                         *)
(* The real design (core/anonshare month.go, rendezvous.go):              *)
(* - the count is in memory (used); before it passes what the file holds  *)
(*   (held) the relay appends and fsyncs a new held = used + a chunk       *)
(*   (Reserve: the write starts; Reserved: fsynced, then applied), so the  *)
(*   file is never behind the bytes forwarded; the write starts ahead,     *)
(*   while used is still under held, one at a time and with no lock held,  *)
(*   so bytes within held go on beside it; a restart reads the file's last line back as the count     *)
(*   (fail closed: it may count up to a chunk the relay never forwarded);  *)
(* - a failed write (ReserveFail) refuses the frame that needs it and ends *)
(*   its share: no byte goes past the file; one that was ahead ends none;  *)
(* - an open at or over the budget is refused (notice 19) before anything *)
(*   is spent; a share already flowing is never cut by the budget;         *)
(* - at or over Free, a free share opens for signalling only: its files go *)
(*   direct, and the relay carries at most SigBytes for it (a share that   *)
(*   opened before goes on as it was); a share with a Plus pass opens as   *)
(*   ever. The code refills a signalling share's allowance with time, so   *)
(*   its bound grows with the share's age; the model has no time;          *)
(* - the month is the clock's UTC month; only a later month starts a new  *)
(*   count (Roll); a clock stepped back keeps the month it counted.        *)
(* Units: one unit of bytes is one relayed frame.                          *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    Budget,    \* the month's budget, in units (> 0: on)
    Free,      \* the free relay's threshold of the same count (> 0: on)
    SigBytes,  \* units a signalling share may carry (SignalBytes)
    Chunk,     \* units one reservation adds (monthChunk)
    MaxBytes,  \* bytes forwarded in a behaviour
    MaxOpens,  \* opens in a behaviour
    MaxLives,  \* restarts in a behaviour
    Mutant     \* "none", or a bug put back (spec/README.md)

Months == 0..1
Max(a, b) == IF a > b THEN a ELSE b
None == <<>>

VARIABLES
    month,  \* the month the relay counts (memory)
    used,   \* bytes counted this month (memory)
    held,   \* the count the file holds for month (memory's copy)
    wr,     \* the write under way: <<month, held>>, or None
    disk,   \* the file's last line: <<month, held>>
    clock,  \* the clock's month
    flows,  \* shares flowing
    sig,    \* units the open signalling shares may still carry
    sigs,   \* ghost: signalling shares opened so far
    sreal,  \* ghost: units carried for signalling shares
    broke,  \* ghost: a free share was admitted to the relay when real[month] >= Free
    barred, \* ghost: a Plus share under the budget opened for signalling only
    opens,  \* ghost: opens so far
    real,   \* ghost: m -> bytes really forwarded while the relay counted m
    over,   \* ghost: a share was admitted when real[month] >= Budget
    lives,  \* ghost: restarts so far
    act     \* the last step, for the witnesses

vars == <<month, used, held, wr, disk, clock, flows, sig, sigs, sreal, broke, barred, opens, real, over, lives, act>>
svars == <<sig, sigs, sreal, broke, barred>>

TypeOK ==
    /\ month \in Months /\ clock \in Months
    /\ used \in Nat /\ held \in Nat
    /\ disk \in Months \X Nat
    /\ wr = None \/ wr \in Months \X Nat
    /\ flows \in 0..MaxOpens /\ opens \in 0..MaxOpens
    /\ real \in [Months -> 0..MaxBytes]
    /\ over \in BOOLEAN /\ broke \in BOOLEAN /\ barred \in BOOLEAN
    /\ sigs \in 0..MaxOpens /\ sig \in 0..(MaxOpens * SigBytes) /\ sreal \in Nat
    /\ lives \in 0..MaxLives

Init ==
    /\ month = 0 /\ used = 0 /\ held = 0 /\ disk = <<0, 0>> /\ wr = None
    /\ clock = 0 /\ flows = 0 /\ opens = 0
    /\ real = [m \in Months |-> 0]
    /\ sig = 0 /\ sigs = 0 /\ sreal = 0 /\ broke = FALSE /\ barred = FALSE
    /\ over = FALSE /\ lives = 0 /\ act = "init"

\* Every call reads the clock and rolls first (Month.roll): no step counts
\* in a month older than the clock's.
Rolled == ~(clock > month)

\* Month.admit, from Rendezvous.OpenWire before the pass is spent; then, for
\* a share without one (plus: with), Month.freeOver in Rendezvous.openFree.
Open(plus) ==
    /\ Rolled /\ opens < MaxOpens
    /\ opens' = opens + 1
    /\ IF used < Budget \/ Mutant = "no-budget"
       THEN /\ over' = (over \/ real[month] >= Budget)
            /\ IF used >= Free /\ (~plus \/ Mutant = "pause-plus") /\ Mutant # "no-pause"
               THEN /\ sig' = sig + SigBytes /\ sigs' = sigs + 1
                    /\ barred' = (barred \/ plus)
                    /\ act' = "signal"
                    /\ UNCHANGED <<flows, sreal, broke>>
               ELSE /\ flows' = flows + 1
                    /\ broke' = (broke \/ (~plus /\ real[month] >= Free))
                    /\ act' = IF plus THEN "plus" ELSE "free"
                    /\ UNCHANGED <<sig, sigs, sreal, barred>>
       ELSE /\ act' = "refused"
            /\ UNCHANGED <<flows, over, svars>>
    /\ UNCHANGED <<month, used, held, wr, disk, clock, real, lives>>

\* Month.take for a signalling share's frame or leg, within its allowance
\* (Rendezvous.signalling); past it the share ends, which carries nothing.
SignalForward ==
    /\ Rolled /\ sigs > 0
    /\ sig > 0 \/ Mutant = "signal-unbounded"
    /\ real[month] < MaxBytes /\ used < held
    /\ used' = used + 1
    /\ real' = [real EXCEPT ![month] = @ + 1]
    /\ sig' = IF sig > 0 THEN sig - 1 ELSE 0
    /\ sreal' = sreal + 1
    /\ act' = "signalled"
    /\ UNCHANGED <<month, held, wr, disk, clock, flows, sigs, broke, barred, opens, over, lives>>

\* Month.count, from Rendezvous.check: a frame within what the file holds.
Forward ==
    /\ Rolled /\ flows > 0
    /\ real[month] < MaxBytes
    /\ used < held \/ Mutant = "apply-first"
    /\ used' = used + 1
    /\ real' = [real EXCEPT ![month] = @ + 1]
    /\ act' = "forward"
    /\ UNCHANGED <<month, held, wr, disk, clock, flows, svars, opens, over, lives>>

\* Month.reserve: the next chunk's write starts, ahead or because the bytes
\* need it; one at a time.
Reserve ==
    /\ Rolled /\ flows + sig > 0 /\ wr = None /\ used + Chunk > held
    /\ wr' = <<month, used + Chunk>>
    /\ act' = "reserve"
    /\ UNCHANGED <<month, used, held, disk, clock, flows, svars, opens, real, over, lives>>

\* The write is appended and fsynced, then applied, if the month did not
\* turn meanwhile (stale-apply: whatever the month).
Reserved ==
    /\ wr # None
    /\ disk' = wr /\ wr' = None
    /\ held' = IF wr[1] = month \/ Mutant = "stale-apply" THEN wr[2] ELSE held
    /\ act' = "reserved"
    /\ UNCHANGED <<month, used, clock, flows, svars, opens, real, over, lives>>

\* The append or its fsync failed: the frame that needs it is refused and
\* its share ends (fail-open: forwarded anyway); ahead, nothing ends.
ReserveFail ==
    /\ Rolled /\ flows > 0 /\ wr # None /\ wr' = None
    /\ IF used < held THEN UNCHANGED <<used, real, flows>> ELSE
       IF Mutant = "fail-open"
       THEN /\ real[month] < MaxBytes
            /\ used' = used + 1
            /\ real' = [real EXCEPT ![month] = @ + 1]
            /\ UNCHANGED flows
       ELSE /\ flows' = flows - 1
            /\ UNCHANGED <<used, real>>
    /\ act' = IF used < held THEN "failahead" ELSE "failcut"
    /\ UNCHANGED <<month, held, disk, clock, svars, opens, over, lives>>

\* OpenMonth at start: the file's last line, unless the clock's month is
\* later (a new month: 0); a clock behind the file keeps the file's month.
Restart ==
    /\ lives < MaxLives
    /\ lives' = lives + 1
    /\ month' = IF Mutant = "roll-back" THEN clock ELSE Max(clock, disk[1])
    /\ used' = IF disk[1] = month' /\ Mutant # "restart-zero" THEN disk[2] ELSE 0
    /\ held' = used'
    /\ wr' = None \* on the disk or not: Reserved before this step, or never
    /\ flows' = 0 /\ sig' = 0
    /\ act' = "restart"
    /\ UNCHANGED <<disk, clock, sigs, sreal, broke, barred, opens, real, over>>

\* The host's clock: a month on, or stepped back (NTP, a wrong RTC).
Clock ==
    /\ clock' \in Months \ {clock}
    /\ act' = "clock"
    /\ UNCHANGED <<month, used, held, wr, disk, flows, svars, opens, real, over, lives>>

\* Month.roll: a later month starts a count of 0 (roll-back: any other).
Roll ==
    /\ IF Mutant = "roll-back" THEN clock # month ELSE clock > month
    /\ month' = clock /\ used' = 0 /\ held' = 0
    /\ act' = "roll"
    /\ UNCHANGED <<wr, disk, clock, flows, svars, opens, real, over, lives>>

Next == (\E plus \in BOOLEAN : Open(plus)) \/ Forward \/ SignalForward \/ Reserve \/ Reserved \/ ReserveFail \/ Restart \/ Clock \/ Roll

Spec == Init /\ [][Next]_vars

\* The count is never below the bytes forwarded in its month, also after
\* a restart (no restart forgets the month's bytes).
CountNeverBehind == used >= real[month]

\* The file is never behind the bytes forwarded in its month.
FileNeverBehind == disk[2] >= real[disk[1]]

\* No share is admitted when its month's bytes are at or over the budget.
NoAdmitPastBudget == ~over

\* No free share is admitted to the relay once its month's bytes are at or
\* over the free relay's threshold, whatever restarted and whichever way the
\* clock stepped.
NoFreePastThreshold == ~broke

\* The threshold never makes a Plus share a signalling one.
PlusNeverPaused == ~barred

\* The relay carries no more for the signalling shares than their allowance.
SignalBounded == sreal <= sigs * SigBytes

\* Witnesses (each must be violated: the behaviour exists).
WitnessRefused == act # "refused"
WitnessRestartKept == ~(act = "restart" /\ used > 0)
WitnessRolledAfterFull == ~(act \in {"free", "plus"} /\ month = 1 /\ real[0] >= Budget)
WitnessFailCut == act # "failcut"
WitnessClockBack == ~(clock < month /\ act \in {"free", "plus"})
WitnessForwardDuringWrite == ~(act = "forward" /\ wr # None)
WitnessTurnedDuringWrite == ~(act = "roll" /\ wr # None)
WitnessPaused == ~(act = "signal" /\ flows > 0)
WitnessPlusWhilePaused == ~(act = "plus" /\ used >= Free)
WitnessFlowsPastFree == ~(act = "forward" /\ sigs > 0)
WitnessSignalled == act # "signalled"
WitnessReopened == ~(act = "free" /\ month = 1 /\ real[0] >= Free)
WitnessPausedAfterRestart == ~(act = "signal" /\ lives > 0)
WitnessFlowsPastBudget == ~(real[month] > Budget)
=============================================================================

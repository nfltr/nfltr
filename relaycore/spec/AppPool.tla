------------------------------ MODULE AppPool ------------------------------
(***************************************************************************)
(* Can the boxes that apps open without an account (send/peer) take more   *)
(* of a relay than their part, or take anything from the other shares?     *)
(* (nf1.anon.app_sessions, nf1.anon.app_day_bytes.)                        *)
(* One relay process. A box is named (its open said "app") or plain. Both  *)
(* live in the relay's one table of sessions; named ones are held to a     *)
(* part of it and to a total of relayed bytes a day.                       *)
(*                                                                         *)
(* The real design (core/anonshare apps.go, rendezvous.go):                *)
(* - a named open is refused, before anything is spent, while the named    *)
(*   boxes are at their part or the day's bytes are at the total;          *)
(* - a named box counts from its open until it is freed, claimed or not;   *)
(* - bytes a named box relays count before they go; those that would pass  *)
(*   the total are not carried, end the box and close the day, so no       *)
(*   later open is let in only to be cut at its first bytes;               *)
(* - the day is the clock's UTC day; only a later day starts a count of 0  *)
(*   (Roll), a clock stepped back keeps the day it counted;                *)
(* - a total of 0 is none: only the part holds;                            *)
(* - a plain box meets none of it.                                         *)
(* The count is in memory: a restart begins the day again, as it does each *)
(* source's day (Limits.DayBytes), and is not modelled.                    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Boxes,     \* box names
    Sessions,  \* sessions the relay holds at once
    Part,      \* of them, the most that named boxes hold
    Total,     \* named boxes' bytes a day; 0: no total
    Sizes,     \* the sizes of what is relayed at once
    MaxBytes,  \* bytes a day in a behaviour (named and plain apart)
    Mutant     \* "none", or a bug put back (spec/README.md)

Days == 0..1
Symmetry == Permutations(Boxes)

VARIABLES
    st,       \* box -> "none", "open", "claimed", "freed"
    named,    \* box -> its open said "app"
    n,        \* named boxes, as the relay counts them
    day,      \* the day the relay counts
    used,     \* named bytes it counted this day (Total: closed)
    clock,    \* the clock's day
    carried,  \* ghost: day -> named bytes really carried
    plain,    \* ghost: day -> plain bytes carried
    wronged,  \* ghost: a plain box was refused or ended by the pool
    late,     \* ghost: a named box opened after its day was closed
    act       \* the last step, for the witnesses

vars == <<st, named, n, day, used, clock, carried, plain, wronged, late, act>>

Live(b) == st[b] \in {"open", "claimed"}
LiveNow == {b \in Boxes : Live(b)}
Apps == {b \in LiveNow : named[b]}
Rolled == ~(clock > day)   \* every call reads the clock and rolls first
Closed == Total > 0 /\ used >= Total

TypeOK ==
    /\ st \in [Boxes -> {"none", "open", "claimed", "freed"}]
    /\ named \in [Boxes -> BOOLEAN]
    /\ n \in 0..Cardinality(Boxes)
    /\ day \in Days /\ clock \in Days
    /\ used \in Nat
    /\ carried \in [Days -> Nat] /\ plain \in [Days -> Nat]
    /\ wronged \in BOOLEAN /\ late \in BOOLEAN

Init ==
    /\ st = [b \in Boxes |-> "none"]
    /\ named = [b \in Boxes |-> FALSE]
    /\ n = 0 /\ day = 0 /\ used = 0 /\ clock = 0
    /\ carried = [d \in Days |-> 0] /\ plain = [d \in Days |-> 0]
    /\ wronged = FALSE /\ late = FALSE /\ act = "init"

PartFull == n >= Part /\ Mutant # "no-part"
DayFull == (Closed \/ (Mutant = "zero-is-none" /\ Total = 0)) /\ Mutant # "open-past-total"

\* Rendezvous.OpenApp: the pool's part, its day, then the relay's sessions.
\* meets: the box is for two apps that paired before and meet again
\* (send/peer Meet, send/spec/PeerMeet.tla), which the relay counts and refuses
\* as any app's (meeting-free: it does not count it).
OpenApp(b, meets) ==
    /\ Rolled /\ st[b] = "none"
    /\ IF PartFull \/ DayFull
       THEN /\ act' = IF PartFull THEN "part-full" ELSE "day-full"
            /\ UNCHANGED <<st, named, n, late>>
       ELSE IF Cardinality(LiveNow) >= Sessions
       THEN /\ act' = "busy"
            /\ UNCHANGED <<st, named, n, late>>
       ELSE /\ st' = [st EXCEPT ![b] = "open"]
            /\ named' = [named EXCEPT ![b] = TRUE]
            /\ n' = IF Mutant = "meeting-free" /\ meets THEN n ELSE n + 1
            /\ late' = (late \/ Closed)
            /\ act' = IF meets THEN "open-meeting" ELSE "open-app"
    /\ UNCHANGED <<day, used, clock, carried, plain, wronged>>

\* Rendezvous.OpenWire: an open that names nothing meets the relay's own
\* sessions only.
OpenPlain(b) ==
    /\ Rolled /\ st[b] = "none"
    /\ IF Mutant = "plain-in-pool" /\ PartFull
       THEN /\ wronged' = TRUE /\ act' = "part-full"
            /\ UNCHANGED <<st, named, n>>
       ELSE IF Cardinality(LiveNow) >= Sessions
       THEN /\ act' = "busy"
            /\ UNCHANGED <<st, named, n, wronged>>
       ELSE /\ st' = [st EXCEPT ![b] = "open"]
            /\ act' = "open-plain"
            /\ UNCHANGED <<named, n, wronged>>
    /\ UNCHANGED <<day, used, clock, carried, plain, late>>

\* Rendezvous.claim: a named box counts on (claim-frees: as a sender that
\* waits is counted, until its receiver came).
Claim(b) ==
    /\ Rolled /\ st[b] = "open"
    /\ st' = [st EXCEPT ![b] = "claimed"]
    /\ n' = IF Mutant = "claim-frees" /\ named[b] THEN n - 1 ELSE n
    /\ act' = "claim"
    /\ UNCHANGED <<named, day, used, clock, carried, plain, wronged, late>>

\* Rendezvous.free: any end of a box.
Free(b) ==
    /\ Rolled /\ Live(b)
    /\ st' = [st EXCEPT ![b] = "freed"]
    /\ n' = IF named[b] /\ Mutant # "never-given-back"
                         /\ ~(Mutant = "claim-frees" /\ st[b] = "claimed")
            THEN n - 1 ELSE n
    /\ act' = "free"
    /\ UNCHANGED <<named, day, used, clock, carried, plain, wronged, late>>

\* Rendezvous.charge for a named box: the bytes fit and are counted, then
\* carried.
Carry(b, k) ==
    /\ Rolled /\ st[b] = "claimed" /\ named[b]
    /\ carried[day] + k <= MaxBytes
    /\ \/ Total = 0 \/ used + k <= Total
       \/ Mutant = "check-after" /\ used < Total
    /\ used' = IF Total = 0 THEN used ELSE used + k
    /\ carried' = [carried EXCEPT ![day] = @ + k]
    /\ act' = "carry"
    /\ UNCHANGED <<st, named, n, day, clock, plain, wronged, late>>

\* ... they do not fit: nothing is carried, the box ends, the day closes
\* (stay-open: it does not, and the next box is cut in its turn).
Cut(b, k) ==
    /\ Rolled /\ st[b] = "claimed" /\ named[b]
    /\ Total > 0 /\ used + k > Total
    /\ Mutant # "check-after"
    /\ st' = [st EXCEPT ![b] = "freed"]
    /\ n' = n - 1
    /\ used' = IF Mutant = "stay-open" THEN used ELSE Total
    /\ act' = "cut"
    /\ UNCHANGED <<named, day, clock, carried, plain, wronged, late>>

\* A plain box's bytes (counts-plain: they use up the pool's day).
CarryPlain(b, k) ==
    /\ Rolled /\ st[b] = "claimed" /\ ~named[b]
    /\ plain[day] + k <= MaxBytes
    /\ plain' = [plain EXCEPT ![day] = @ + k]
    /\ used' = IF Mutant = "counts-plain" /\ Total > 0 THEN used + k ELSE used
    /\ act' = "carry-plain"
    /\ UNCHANGED <<st, named, n, day, clock, carried, wronged, late>>

\* The host's clock: a day on, or stepped back (NTP, a wrong RTC).
Clock ==
    /\ clock' \in Days \ {clock}
    /\ act' = "clock"
    /\ UNCHANGED <<st, named, n, day, used, carried, plain, wronged, late>>

\* A later day starts a count of 0 (roll-back: any other day).
Roll ==
    /\ IF Mutant = "roll-back" THEN clock # day ELSE clock > day
    /\ day' = clock /\ used' = 0
    /\ act' = "roll"
    /\ UNCHANGED <<st, named, n, clock, carried, plain, wronged, late>>

Next ==
    \/ \E b \in Boxes : (\E meets \in BOOLEAN : OpenApp(b, meets)) \/ OpenPlain(b) \/ Claim(b) \/ Free(b)
    \/ \E b \in Boxes, k \in Sizes : Carry(b, k) \/ Cut(b, k) \/ CarryPlain(b, k)
    \/ Clock \/ Roll

Spec == Init /\ [][Next]_vars

\* Named boxes hold at most their part of the relay's sessions.
AppsWithinPart == Cardinality(Apps) <= Part

\* The relay's count is the named boxes there are: none is lost, so the
\* pool never shrinks, and none is counted twice.
CountIsApps == n = Cardinality(Apps)

\* Named boxes carry at most the total in any day.
BytesWithinTotal == Total > 0 => \A d \in Days : carried[d] <= Total

\* A named box's bytes alone use up the day.
OnlyAppsUseTheDay == Total > 0 /\ used > 0 /\ act # "cut" /\ ~Closed => used = carried[day]

\* Once a box was cut for the day, the day is closed.
CutClosesDay == act = "cut" => Closed

\* No named box opens on a closed day.
NoneLate == ~late

\* The pool refuses and ends named boxes only.
PlainUntouched == ~wronged

\* With no total no open is refused for the day's bytes.
OffIsOff == Total = 0 => act # "day-full"

\* Witnesses (each must be violated: the behaviour exists).
WitnessPartFull == act # "part-full"
WitnessPlainBesideFull == ~(act = "open-plain" /\ Cardinality(Apps) = Part)
WitnessDayFull == act # "day-full"
WitnessCut == act # "cut"
WitnessNewDay == ~(act = "open-app" /\ day = 1 /\ carried[0] = Total)
WitnessClockBack == ~(clock < day /\ act = "open-app")
WitnessPlainOnClosedDay == ~(act = "carry-plain" /\ Closed)
WitnessMeeting == ~(act = "open-meeting" /\ n = Part)
WitnessNoTotal == ~(carried[0] = MaxBytes)
=============================================================================

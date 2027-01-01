---------------------------- MODULE ParkedAddr ----------------------------
(* An nf1 address served with no account that stays (spec/README.md         *)
(* "ParkedAddr.tla"): a person's computer keeps   *)
(* its key and registers it for as long as it runs. The relay holds such    *)
(* addresses in a class of their own beside the anonymous registrations of  *)
(* shares (NF1Anon.tla). This spec checks what the class may cost others:   *)
(* its places, a source's places, the bytes it may carry (small messages    *)
(* and a direct path's signalling, never a file: the relay cannot tell, so  *)
(* it counts), what a new key costs, and that every registration ends. Who  *)
(* holds a key is NF1Claim.tla's; the holders are arbitrary here.           *)
(* A key's connection can die unseen (Die): the relay holds its place until *)
(* it notices, and the key's next connection must not be refused for it.    *)
EXTENDS Naturals, FiniteSets

CONSTANTS Keys,      \* the keys of a behaviour
          Sources,   \* networks (IPv4 address, IPv6 /64)
          Max,       \* parked addresses on the relay
          SourceMax, \* parked addresses of one source
          ShareMax,  \* the shares' class: registrations open at once
          Budget,    \* units a key's bucket holds
          IdleMax,   \* ticks a key stays with nobody reaching it
          NewMax,    \* keys the relay does not know one source may bring
          MaxTime,   \* ticks in a behaviour
          Mutant     \* "none", or a bug put back

None == "none"

VARIABLES
    on,     \* k -> the source its registration is counted at, None
    alive,  \* k -> its connection lives (FALSE while on: a ghost)
    since,  \* k -> ticks since it was first parked or last reached
    known,  \* the keys the relay remembers
    fresh,  \* s -> new keys the source brought
    used,   \* k -> units taken from its bucket (no refill here)
    barred, \* the keys a report ended
    off,    \* the operator turned the class off
    shares, \* share registrations open
    time,
    ghost   \* what went wrong, for the invariants; the last step's names

vars == <<on, alive, since, known, fresh, used, barred, off, shares, time, ghost>>

NoGhost == [share |-> FALSE, own |-> FALSE, step |-> "", carried |-> [k \in Keys |-> 0]]

TypeOK ==
    /\ on \in [Keys -> Sources \cup {None}]
    /\ alive \in [Keys -> BOOLEAN]
    /\ since \in [Keys -> 0..IdleMax + 1]
    /\ known \subseteq Keys /\ barred \subseteq Keys
    /\ fresh \in [Sources -> 0..Cardinality(Keys)]
    /\ used \in [Keys -> 0..Budget]
    /\ off \in BOOLEAN /\ shares \in 0..ShareMax /\ time \in 0..MaxTime

Init ==
    /\ on = [k \in Keys |-> None] /\ alive = [k \in Keys |-> FALSE]
    /\ since = [k \in Keys |-> 0] /\ known = {} /\ fresh = [s \in Sources |-> 0]
    /\ used = [k \in Keys |-> 0] /\ barred = {} /\ off = FALSE
    /\ shares = 0 /\ time = 0 /\ ghost = NoGhost

Parked == {k \in Keys : on[k] # None}
At(s) == {k \in Parked : on[k] = s}
Step(n) == [ghost EXCEPT !.step = n]

\* The places k would take beside: its own registration, ghost or not, is
\* replaced by the new one ("ghost-counts": it still counts).
Beside(k, S) == IF Mutant = "ghost-counts" THEN Cardinality(S) ELSE Cardinality(S \ {k})
Room(k, s) == /\ Mutant = "no-source-max" \/ Beside(k, At(s)) < SourceMax
              /\ Beside(k, Parked) < (IF Mutant = "shared-class" THEN Max - shares ELSE Max)
IsNew(k) == k \notin known

\* k's holder connects from s and declares it parked, with its proof.
Park(k, s) ==
    /\ ~alive[k] \/ on[k] # s          \* a computer that moved comes from elsewhere
    /\ ~off
    /\ k \notin barred \/ Mutant = "report-forgotten"
    /\ IF Room(k, s) /\ (~IsNew(k) \/ fresh[s] < NewMax \/ Mutant = "new-key-free")
       THEN /\ on' = [on EXCEPT ![k] = s] /\ alive' = [alive EXCEPT ![k] = TRUE]
            /\ fresh' = IF IsNew(k) THEN [fresh EXCEPT ![s] = @ + 1] ELSE fresh
            /\ known' = known \cup {k}
            /\ since' = [since EXCEPT ![k] = IF IsNew(k) THEN 0 ELSE @]
            /\ used' = IF Mutant = "refill" THEN [used EXCEPT ![k] = 0] ELSE used
            /\ ghost' = Step(IF on[k] = s THEN "TakesOver" ELSE "")
       ELSE \* refused: never for its own old connection alone
            /\ ghost' = [ghost EXCEPT !.step = "Full",
                 !.own = @ \/ (/\ on[k] = s /\ ~IsNew(k)
                               /\ Cardinality(At(s) \ {k}) < SourceMax /\ Cardinality(Parked \ {k}) < Max)]
            /\ UNCHANGED <<on, alive, since, known, fresh, used>>
    /\ UNCHANGED <<barred, off, shares, time>>

Gone(k) == /\ on' = [on EXCEPT ![k] = None] /\ alive' = [alive EXCEPT ![k] = FALSE]

\* The computer's connection dies unseen; the relay notices later (Notice),
\* or the computer leaves (Leave).
Die(k) == /\ alive[k] /\ alive' = [alive EXCEPT ![k] = FALSE] /\ ghost' = Step("")
          /\ UNCHANGED <<on, since, known, fresh, used, barred, off, shares, time>>
Notice(k) == /\ on[k] # None /\ ~alive[k] /\ Gone(k) /\ ghost' = Step("")
             /\ UNCHANGED <<since, known, fresh, used, barred, off, shares, time>>
Leave(k) == /\ alive[k] /\ Gone(k) /\ ghost' = Step("")
            /\ UNCHANGED <<since, known, fresh, used, barred, off, shares, time>>

\* Somebody opens k (a phone's message, or a direct path's signalling), and
\* the relay carries a unit of it, or cuts it at the key's bucket.
Carry(k) ==
    /\ alive[k]
    /\ IF used[k] < Budget \/ Mutant = "uncounted"
       THEN /\ used' = [used EXCEPT ![k] = IF @ < Budget THEN @ + 1 ELSE @]
            /\ since' = [since EXCEPT ![k] = 0]
            /\ ghost' = [ghost EXCEPT !.step = "", !.carried[k] = IF @ <= Budget THEN @ + 1 ELSE @]
       ELSE /\ ghost' = Step("Cut") /\ UNCHANGED <<used, since>>
    /\ UNCHANGED <<on, alive, known, fresh, barred, off, shares, time>>

\* Time: a key nobody reached for IdleMax ends, and is a new one if it ever
\* comes again. The relay looks at it at each registration, which ends
\* within its lifetime (one tick).
Tick ==
    /\ time < MaxTime /\ time' = time + 1
    /\ LET late(k) == since[k] >= IdleMax /\ k \in known /\ Mutant # "idle-stays"
       IN /\ since' = [k \in Keys |-> IF late(k) THEN 0 ELSE IF k \in known /\ since[k] <= IdleMax THEN since[k] + 1 ELSE since[k]]
          /\ on' = [k \in Keys |-> IF late(k) THEN None ELSE on[k]]
          /\ alive' = [k \in Keys |-> alive[k] /\ ~late(k)]
          /\ known' = {k \in known : ~late(k)}
          /\ ghost' = Step(IF \E k \in Parked : late(k) THEN "Idle" ELSE "")
    /\ UNCHANGED <<fresh, used, barred, off, shares>>

\* A report: the operator ends k, now and for good.
Report(k) ==
    /\ k \notin barred /\ barred' = barred \cup {k} /\ ghost' = Step("")
    /\ IF Mutant = "report-later" THEN UNCHANGED <<on, alive>> ELSE Gone(k)
    /\ UNCHANGED <<since, known, fresh, used, off, shares, time>>

\* The operator turns the class off: every parked address ends.
Off ==
    /\ ~off /\ off' = TRUE /\ ghost' = Step("")
    /\ IF Mutant = "off-keeps" THEN UNCHANGED <<on, alive>>
       ELSE on' = [k \in Keys |-> None] /\ alive' = [k \in Keys |-> FALSE]
    /\ UNCHANGED <<since, known, fresh, used, barred, shares, time>>

\* A share's registration: refused only when the shares' own class is full.
Share ==
    LET mine == shares < ShareMax
        room == IF Mutant = "shared-class" THEN shares + Cardinality(Parked) < Max ELSE mine
    IN /\ mine
       /\ shares' = IF room THEN shares + 1 ELSE shares
       /\ ghost' = [ghost EXCEPT !.step = "", !.share = @ \/ ~room]
       /\ UNCHANGED <<on, alive, since, known, fresh, used, barred, off, time>>
ShareEnds == /\ shares > 0 /\ shares' = shares - 1 /\ ghost' = Step("")
             /\ UNCHANGED <<on, alive, since, known, fresh, used, barred, off, time>>

Next == \/ \E k \in Keys : \/ \E s \in Sources : Park(k, s)
                           \/ Die(k) \/ Notice(k) \/ Leave(k) \/ Carry(k) \/ Report(k)
        \/ Tick \/ Off \/ Share \/ ShareEnds

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
ClassBounded == Cardinality(Parked) <= Max
SourceBounded == \A s \in Sources : Cardinality(At(s)) <= SourceMax
ShareKeepsItsPlace == ~ghost.share
OwnGhostNeverRefuses == ~ghost.own
\* What a key's sessions carried in all: no bulk, by no number of sessions
\* or registrations.
BudgetHolds == \A k \in Keys : ghost.carried[k] <= Budget
IdleEnds == \A k \in Parked : since[k] <= IdleMax
ReportEnds == Parked \cap barred = {}
OffEnds == off => Parked = {}
NewKeysCost == \A s \in Sources : fresh[s] <= NewMax

WitnessSourceFull == ghost.step # "Full"
WitnessCut == ghost.step # "Cut"
WitnessIdle == ghost.step # "Idle"
WitnessTakesOver == ghost.step # "TakesOver"
WitnessBothFull == ~(shares = ShareMax /\ Cardinality(Parked) = Max)
WitnessMoved == ~(\E k \in Keys : on[k] # None /\ fresh[on[k]] = 0)
=============================================================================

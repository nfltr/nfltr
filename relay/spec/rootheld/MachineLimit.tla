---------------------------- MODULE MachineLimit ----------------------------
(***************************************************************************)
(* How many machines a member may have (nfltr people limit): a number the  *)
(* root signs with the access rules, which the issuer reads as it appends  *)
(* the entry that adds a machine of a person. The issuer is the log's only *)
(* sequencer, so its count and its append are one step. No other holder    *)
(* reads the number: a machine the log holds is a member whatever it says. *)
(* So a release that does not know the number admits no more than one that *)
(* does, and none refuses an entry another takes.                          *)
(*                                                                         *)
(* It limits the adding of a machine by a code or a pair act, and nothing  *)
(* else: a renewal is no adding, a lower number removes nobody, and the    *)
(* owner and the admins have none.                                         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Members,    \* persons with the member's role
    Admins,     \* persons with the admin's
    Names,      \* machines' names, each used once
    Limits,     \* the numbers the root signs; 0: none
    Mutant

VARIABLES
    limit,      \* the number in the rules the issuer holds
    own,        \* own[p]: the machines the log admits for p
    codes,      \* the codes open: [p, m]
    gone,       \* the names removed: never again
    lapsed,     \* the machines whose certificate ended: they renew no more
    denied,     \* the codes the issuer refused at least once
    last        \* the last step, for the properties: [act, p]

vars == <<limit, own, codes, gone, lapsed, denied, last>>
Persons == Members \cup Admins
Held == UNION {own[p] : p \in Persons}
\* A machine whose certificate ended long ago is not counted: a lost one
\* does not take a place for ever.
Count(p) == Cardinality(IF Mutant = "count-lapsed" THEN own[p] ELSE own[p] \ lapsed)
Room(p) == limit = 0 \/ (p \in Admins /\ Mutant # "limit-admins") \/ Count(p) < limit

SetLimit(k) ==
    /\ k # limit /\ limit' = k /\ last' = [act |-> "limit", p |-> "none"]
    /\ own' = IF Mutant = "lower-removes" /\ k # 0
              THEN [p \in Persons |-> IF Cardinality(own[p]) > k THEN {} ELSE own[p]] ELSE own
    /\ UNCHANGED <<codes, gone, lapsed, denied>>
\* A code is made with no count: it may be for later. nfltr machines add
\* says so when the person has no room, which is a courtesy and no rule.
MakeCode(p, m) ==
    /\ own[p] # {} /\ m \notin Held \cup gone /\ \A c \in codes : c.m # m
    /\ Mutant = "check-at-code" => Room(p)
    /\ codes' = codes \cup {[p |-> p, m |-> m]} /\ last' = [act |-> "code", p |-> p]
    /\ UNCHANGED <<limit, own, gone, lapsed, denied>>
Add(c) ==
    /\ c \in codes /\ (Room(c.p) \/ Mutant \in {"check-at-code", "no-check"})
    /\ own' = [own EXCEPT ![c.p] = @ \cup {c.m}] /\ codes' = codes \ {c}
    /\ last' = [act |-> "add", p |-> c.p] /\ UNCHANGED <<limit, gone, lapsed, denied>>
\* Refused: nothing is appended, and the code works once there is room.
Refuse(c) ==
    /\ c \in codes /\ ~Room(c.p) /\ Mutant \notin {"check-at-code", "no-check"}
    /\ codes' = IF Mutant = "refusal-spends" THEN codes \ {c} ELSE codes
    /\ denied' = denied \cup {c} /\ last' = [act |-> "refuse", p |-> c.p]
    /\ UNCHANGED <<limit, own, gone, lapsed>>
Remove(p, m) ==
    /\ m \in own[p] /\ Cardinality(own[p]) > 1
    /\ own' = [own EXCEPT ![p] = @ \ {m}] /\ gone' = gone \cup {m} /\ lapsed' = lapsed \ {m}
    /\ last' = [act |-> "remove", p |-> p] /\ UNCHANGED <<limit, codes, denied>>
Lapse(m) ==
    /\ m \in Held \ lapsed /\ lapsed' = lapsed \cup {m} /\ last' = [act |-> "lapse", p |-> "none"]
    /\ UNCHANGED <<limit, own, codes, gone, denied>>

First(p) == CHOOSE m \in Names : m = p
Init ==
    /\ limit = 0 /\ own = [p \in Persons |-> {First(p)}] /\ codes = {} /\ gone = {}
    /\ lapsed = {} /\ denied = {} /\ last = [act |-> "limit", p |-> "none"]
Next ==
    \/ \E k \in Limits : SetLimit(k)
    \/ \E p \in Persons, m \in Names : MakeCode(p, m) \/ Remove(p, m)
    \/ \E c \in codes : Add(c) \/ Refuse(c)
    \/ \E m \in Names : Lapse(m)
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ limit \in Limits /\ own \in [Persons -> SUBSET Names]
    /\ codes \subseteq [p : Persons, m : Names] /\ gone \subseteq Names /\ lapsed \subseteq Held
    /\ denied \subseteq [p : Persons, m : Names]
\* No machine is added to a member who has the number already.
NeverAddedPast == (last.act = "add" /\ last.p \in Members /\ limit # 0) => Cardinality(own[last.p] \ lapsed) <= limit
\* A machine leaves the log by its removal only, never by a number.
OnlyRemovalRemoves == [][\A p \in Persons : ~(own[p] \subseteq own'[p]) => last'.act = "remove"]_vars
\* A refusal costs nothing: the code is there, for when there is room.
RefusedCodeStays == last.act = "refuse" => \E c \in codes \cap denied : c.p = last.p
\* The owner and the admins are never refused.
AdminsUnlimited == last.act = "refuse" => last.p \in Members
\* Who has room by the machines that still renew is not refused.
RoomIsTaken == last.act = "refuse" => Cardinality(own[last.p] \ lapsed) >= limit

W_Refused == last.act # "refuse"
W_RefusedThenAdded == ~(last.act = "add" /\ \E c \in denied : c.m \in own[c.p] /\ c.p = last.p)
W_OverAfterLowering == ~(\E p \in Members : limit # 0 /\ Cardinality(own[p]) > limit)
W_LapsedMadeRoom == ~(last.act = "add" /\ last.p \in Members /\ limit # 0 /\ Cardinality(own[last.p]) > limit)
=============================================================================

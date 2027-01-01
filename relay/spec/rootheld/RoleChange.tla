----------------------------- MODULE RoleChange -----------------------------
(***************************************************************************)
(* A person's role change or removal, on the root's machine: one act over  *)
(* two stores, the issuer's roster (the role, the certificates) and the    *)
(* member log (the admin keys, the person). nfltr people set|remove and a  *)
(* request approved from the dashboard run the same steps (nfltr orgcli    *)
(* ownerAct). A run stops between any two steps (a crash, the relay or the *)
(* issuer gone); the next run of the same act finishes it.                 *)
(*                                                                         *)
(* The root reads the member log the relay holds, which may be behind the  *)
(* issuer's: an entry signed on an old head is refused and signed again on *)
(* the new one, but a copy that shows nothing to do proves nothing. So a   *)
(* run says "done" only on a copy that reached the head the issuer named   *)
(* in its answer to the act.                                               *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Machines,   \* the person's
    Crashes,    \* how many runs may stop part way
    Mutant

Acts == {"demote", "promote", "remove"}

VARIABLES
    act,        \* what is asked, the same at each run
    role,       \* the roster's: "admin", "member" or "gone"
    keys,       \* the machines with an admin key in the member log
    held,       \* the member log holds the person
    pub,        \* the relay's copy of the log: [keys, held]
    pc,         \* where the run is: "idle", "log", "issuer", "check"
    seen,       \* the copy the run read
    said,       \* the last run's word: "none" (it stopped), "failed" or "done"
    crashes

vars == <<act, role, keys, held, pub, pc, seen, said, crashes>>
Log == [keys |-> keys, held |-> held]
Want == CASE act = "demote" -> "member" [] act = "promote" -> "admin" [] act = "remove" -> "gone"

\* What the act still has to write into the member log, by the copy l.
Todo(l) ==
    CASE act = "demote" -> l.keys # {}
      [] act = "promote" -> l.keys # Machines
      [] act = "remove" -> l.keys # {} \/ l.held
\* Authority taken away starts in the log, authority given at the issuer.
First == IF act = "promote" THEN "issuer" ELSE "log"

\* One entry: a key taken or given, or, once no key is left and the issuer
\* removed them, the person. The sequencer refuses one signed on an older
\* copy; the run takes the newer entries and signs on them.
Entry ==
    CASE act = "promote" -> \E m \in Machines \ keys : keys' = keys \cup {m} /\ UNCHANGED held
      [] act = "demote" -> \E m \in keys : keys' = keys \ {m} /\ UNCHANGED held
      [] act = "remove" -> IF keys # {} THEN \E m \in keys : keys' = keys \ {m} /\ UNCHANGED held
                           ELSE held' = FALSE /\ UNCHANGED keys

Start ==
    /\ pc = "idle" /\ said # "done"
    /\ pc' = IF Mutant = "issuer-only" THEN "issuer" ELSE First
    /\ seen' = pub /\ said' = "none"
    /\ UNCHANGED <<act, role, keys, held, pub, crashes>>
\* Before the issuer's act: a removal takes the keys and leaves the person,
\* whose removal follows the issuer's.
LogStep ==
    /\ pc = "log"
    /\ IF seen.keys # {} /\ keys # {} THEN Entry /\ seen' = Log' /\ UNCHANGED pc
       ELSE pc' = "issuer" /\ UNCHANGED <<keys, held, seen>>
    /\ UNCHANGED <<act, role, pub, said, crashes>>
\* The issuer's act. One it holds already is refused as such, and the run
\* goes on to the log's half.
IssuerStep ==
    /\ pc = "issuer"
    /\ \/ /\ role # Want /\ role' = Want
          /\ said' = IF Mutant = "issuer-only" THEN "done" ELSE said
          /\ pc' = IF Mutant = "issuer-only" THEN "idle" ELSE "check"
       \/ /\ role = Want /\ UNCHANGED role
          /\ pc' = IF Mutant \in {"refusal-ends", "issuer-only"} THEN "idle" ELSE "check"
          /\ said' = IF Mutant \in {"refusal-ends", "issuer-only"} THEN "failed" ELSE said
    /\ UNCHANGED <<act, keys, held, pub, seen, crashes>>
\* The rest of the log, on a copy as new as the issuer's answer.
Check ==
    /\ pc = "check"
    /\ Mutant = "any-copy" \/ pub = Log \/ seen = Log
    /\ LET l == IF seen = Log THEN seen ELSE pub IN
       IF Todo(l) /\ Todo(Log) THEN Entry /\ seen' = Log' /\ UNCHANGED <<pc, said>>
       ELSE pc' = "idle" /\ said' = "done" /\ UNCHANGED <<keys, held, seen>>
    /\ UNCHANGED <<act, role, pub, crashes>>
Stop ==
    /\ pc # "idle" /\ crashes < Crashes
    /\ pc' = "idle" /\ said' = "none" /\ crashes' = crashes + 1
    /\ UNCHANGED <<act, role, keys, held, pub, seen>>
Publish == pub # Log /\ pub' = Log /\ UNCHANGED <<act, role, keys, held, pc, seen, said, crashes>>

\* A leftover of an earlier release: a member with an admin key, a person
\* the issuer removed and the log holds. The relay's copy is any older one.
Init ==
    /\ act \in Acts /\ role \in {"admin", "member", "gone"} /\ keys \in SUBSET Machines /\ held = TRUE
    /\ role = "gone" => act = "remove"
    /\ pub \in {Log, [keys |-> {}, held |-> TRUE]}
    /\ pc = "idle" /\ seen = pub /\ said = "none" /\ crashes = 0
Next == Start \/ LogStep \/ IssuerStep \/ Check \/ Stop \/ Publish
Spec == Init /\ [][Next]_vars
LiveSpec == Spec /\ WF_vars(Start) /\ WF_vars(LogStep) /\ WF_vars(IssuerStep) /\ WF_vars(Check) /\ WF_vars(Publish)

TypeOK ==
    /\ act \in Acts /\ role \in {"admin", "member", "gone"} /\ keys \subseteq Machines /\ held \in BOOLEAN
    /\ pc \in {"idle", "log", "issuer", "check"} /\ said \in {"none", "failed", "done"} /\ crashes \in 0..Crashes
\* "done" is said only when both stores hold the change.
DoneMeansBoth == said = "done" => role = Want /\ ~Todo(Log)
\* The log refuses the removal of a person who holds an admin key.
RemovedHoldsNoKey == ~held => keys = {}
\* An act, run again, ends done whatever stopped before.
RetryFinishes == <>(said = "done")

W_Resumed == ~(crashes = Crashes /\ said = "done")
W_LeftoverTaken == ~(act = "demote" /\ said = "done" /\ crashes = 0 /\ seen # pub)
=============================================================================

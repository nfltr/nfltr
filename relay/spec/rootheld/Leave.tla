------------------------------- MODULE Leave -------------------------------
(***************************************************************************)
(* A person leaves an organisation by themselves (nfltr people leave), on  *)
(* one of their machines, "me": it removes each other machine of theirs    *)
(* from the member log, itself last, and then forgets its membership. Each *)
(* removal is the entry every release takes (OpMachineRemove): a leave has *)
(* no entry of its own, which an older holder would refuse with all that   *)
(* follows.                                                                *)
(*                                                                         *)
(* A machine of theirs may add one more at any time, by a code it made     *)
(* before. The sequencer refuses an entry signed on another head than the  *)
(* log's; the run then takes the newer entries, looks again at what is     *)
(* left, and signs on the new head.                                        *)
(*                                                                         *)
(* A code somebody else made for them ("owner") does not die with their    *)
(* machines: it would bring one back. The run refuses on a head that holds *)
(* one, until it is used or cancelled ("void").                            *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Others,     \* the person's other machines at the start
    Later,      \* machines a code of theirs may still add
    Crashes,
    Leaver,     \* "me"
    Mutant

VARIABLES
    live,       \* the person's machines the log admits
    made,       \* made[l]: the machine whose open code adds l, or "owner" ("none": no code yet)
    n,          \* the log's length: its head
    seen,       \* the run's copy: [live, n]
    pc,         \* "idle", "others", "self", "forget"
    kept,       \* me still holds its membership files
    said,       \* the last run's word: "none" (it stopped) or "done"
    crashes

vars == <<live, made, n, seen, pc, kept, said, crashes>>
All == {Leaver} \cup Others \cup Later
Log == [live |-> live, n |-> n]

\* A machine makes a code for l; the code dies with the machine that made it.
MakeCode(m, l) ==
    /\ m \in live /\ made[l] = "none" /\ made' = [made EXCEPT ![l] = m] /\ n' = n + 1
    /\ UNCHANGED <<live, seen, pc, kept, said, crashes>>
MakeOwner(l) ==
    /\ live # {} /\ made[l] = "none" /\ made' = [made EXCEPT ![l] = "owner"] /\ n' = n + 1
    /\ UNCHANGED <<live, seen, pc, kept, said, crashes>>
Cancel(l) ==
    /\ made[l] = "owner" /\ made' = [made EXCEPT ![l] = "void"] /\ n' = n + 1
    /\ UNCHANGED <<live, seen, pc, kept, said, crashes>>
Join(l) ==
    /\ made[l] \notin {"none", "used", "void"}
    /\ made[l] \in live \cup {"owner"} \/ Mutant = "code-outlives-maker"
    /\ live' = live \cup {l} /\ made' = [made EXCEPT ![l] = "used"] /\ n' = n + 1
    /\ UNCHANGED <<seen, pc, kept, said, crashes>>

\* A run reads the log. One that finds itself removed (its answer was lost)
\* has only the files left.
Start ==
    /\ pc = "idle" /\ kept
    /\ seen' = Log /\ said' = "none"
    /\ pc' = IF Leaver \notin live THEN "forget" ELSE IF Mutant = "self-first" THEN "self" ELSE "others"
    /\ UNCHANGED <<live, made, n, kept, crashes>>
Remove(m) ==
    /\ live' = live \ {m} /\ n' = n + 1
    /\ seen' = [live |-> live \ {m}, n |-> n + 1]
RemoveOther ==
    /\ pc = "others" /\ seen.live # {Leaver}
    /\ IF seen.n = n THEN \E m \in seen.live \ {Leaver} : Remove(m)
       ELSE seen' = Log /\ UNCHANGED <<live, n>>
    /\ UNCHANGED <<made, pc, kept, said, crashes>>
OthersGone ==
    /\ pc = "others" /\ seen.live = {Leaver} /\ pc' = "self"
    /\ UNCHANGED <<live, made, n, seen, kept, said, crashes>>
\* Itself, only on a head at which nothing of theirs is left. Mutant
\* resign-blind signs the same entry on the newer head. With an owner's code
\* open there it stops, not out; mutant owner-code-unseen looked at the start only.
RemoveSelf ==
    /\ pc = "self"
    /\ IF seen.n = n \/ Mutant = "resign-blind" THEN
            IF (\E l \in Later : made[l] = "owner") /\ Mutant # "owner-code-unseen"
            THEN pc' = "idle" /\ UNCHANGED <<live, n, seen>>
            ELSE Remove(Leaver) /\ pc' = "forget"
       ELSE seen' = Log /\ pc' = "others" /\ UNCHANGED <<live, n>>
    /\ UNCHANGED <<made, kept, said, crashes>>
Forget ==
    /\ pc = "forget" /\ kept' = FALSE /\ said' = "done" /\ pc' = "idle"
    /\ UNCHANGED <<live, made, n, seen, crashes>>
Stop ==
    /\ pc # "idle" /\ crashes < Crashes
    /\ IF Mutant = "forget-first" /\ pc = "others" THEN kept' = FALSE ELSE UNCHANGED kept
    /\ pc' = "idle" /\ said' = "none" /\ crashes' = crashes + 1
    /\ UNCHANGED <<live, made, n, seen>>

Init ==
    /\ live = {Leaver} \cup Others /\ made = [l \in Later |-> "none"] /\ n = 0
    /\ seen = Log /\ pc = "idle" /\ kept = TRUE /\ said = "none" /\ crashes = 0
Next == Start \/ RemoveOther \/ OthersGone \/ RemoveSelf \/ Forget \/ Stop
        \/ (\E l \in Later : Join(l) \/ MakeOwner(l) \/ Cancel(l) \/ \E m \in All : MakeCode(m, l))
Spec == Init /\ [][Next]_vars
LiveSpec == Spec /\ WF_vars(Start) /\ WF_vars(RemoveOther) /\ WF_vars(OthersGone) /\ WF_vars(RemoveSelf) /\ WF_vars(Forget)
            /\ (\A l \in Later : WF_vars(Cancel(l)))

TypeOK ==
    /\ live \subseteq All /\ made \in [Later -> All \cup {"none", "used", "owner", "void"}] /\ n \in Nat
    /\ seen.live \subseteq All /\ pc \in {"idle", "others", "self", "forget"}
    /\ kept \in BOOLEAN /\ said \in {"none", "done"} /\ crashes \in 0..Crashes
\* "done" is said only when the log admits no machine of theirs, and none
\* comes back: the codes they made are dead, and no other is open.
DoneMeansGone == said = "done" => live = {}
\* While any machine of theirs is admitted, the one they leave from is, and
\* holds its files: it can always finish.
CanFinish == live # {} => Leaver \in live /\ kept
\* Run again after any stop, it ends done, once an owner's code is used or cancelled.
LeaveFinishes == <>(said = "done")

W_LeftAfterStops == ~(said = "done" /\ crashes = Crashes)
W_LateJoinRemoved == ~(said = "done" /\ \E l \in Later : made[l] = "used")
W_CodeDied == ~(said = "done" /\ \E l \in Later : made[l] \in All)
W_OwnerCodeStops == ~(pc = "idle" /\ live = {Leaver} /\ \E l \in Later : made[l] = "owner" /\ seen.n = n)
=============================================================================

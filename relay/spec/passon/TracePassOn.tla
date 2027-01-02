---------------------------- MODULE TracePassOn ----------------------------
(* Trace check (spec/passon/README.md "Traces"): the serving machine's     *)
(* decisions on a pass (client/orgid pass.go, pass.admit) that the tests    *)
(* write with -tags enroltrace (PASSTRACE=<dir>), one JSON line each:       *)
(*   open  at t the machine self, for a session of the services svcs whose  *)
(*         key is holder, with a chain of steps, each signed by the key by  *)
(*         for the key key of who, on where, for svc, from nb to until (0:  *)
(*         no end written), more to follow, revoked by the keys rev; the    *)
(*         giver has the service itself (giver) until guntil and may pass   *)
(*         it on for gsteps; the members' keys, whom each is and until when *)
(*         the machine may go by that; the admins' keys; when its list of   *)
(*         revoked access lapses (list), the root's longest time (most, 0:  *)
(*         none): ok, and the session's end u. A step's run: its key is one *)
(*         command's, known: the organisation knew that key once; vorg: the *)
(*         other organisation whose key it is, outside: the giver may pass  *)
(*         it on out of the organisation, away: refused before anything was *)
(*         asked of the other organisation (PassVendor.tla).                *)
(* Times are Unix seconds, 0 for none. Each decision must be the one        *)
(* PassOn.tla's Admits makes on those facts, both ways: a session let in    *)
(* wrongly is reported by the property of the model mutant that names it;   *)
(* one refused although nothing is wrong by OnlyWithSay when a revoke of a  *)
(* key without a say is there, else by Conforms. TraceDone is violated      *)
(* when every line was read: accepted.                                      *)
EXTENDS Integers, Sequences, TLC, Json

CONSTANT TraceFile

Log == ndJsonDeserialize(TraceFile)

NoEndWritten == 2 * 3600 \* orgid passLife

VARIABLES l, bad

vars == <<l, bad>>

Init == l = 1 /\ bad = {}

E == Log[l]
Set(sq) == {sq[i] : i \in DOMAIN sq}
N == Len(E.steps)
St(i) == E.steps[i]
I == 1..N
Min(a, b) == IF a < b THEN a ELSE b

\* When step i ends: as written, two hours when nothing is, and never later
\* than the root's longest time.
End(i) ==
    LET written == IF St(i).until = 0 THEN St(i).nb + NoEndWritten ELSE St(i).until
    IN IF E.most = 0 THEN written ELSE Min(written, St(i).nb + E.most)

\* Until when key k has its place as who; 0: it has none.
Place(k, who) ==
    LET m == {x \in Set(E.members) : x.key = k /\ x.who = who}
    IN IF m = {} THEN 0 ELSE (CHOOSE x \in m : TRUE).until
\* The other organisation whose key step i names; "": this one's.
VOrg(i) == IF "vorg" \in DOMAIN St(i) THEN St(i).vorg ELSE ""
Outside == "outside" \in DOMAIN E /\ E.outside
\* Step i's key is one nothing is known of: its organisation was not asked.
Away(i) == VOrg(i) # "" /\ "away" \in DOMAIN E /\ E.away
\* A run's key has no place and needs none.
IsRun(i) == "run" \in DOMAIN St(i) /\ St(i).run
\* The giver is named by no step.
GiverPlace ==
    LET m == {x \in Set(E.members) : x.key = St(1).by}
    IN IF m = {} THEN 0 ELSE (CHOOSE x \in m : TRUE).until

Say(k, i) == k \in Set(E.admins) \/ \E j \in 1..i : St(j).by = k
Revoked == {i \in I : \E k \in Set(St(i).rev) : Say(k, i)}
Strangers == \E i \in I : \E k \in Set(St(i).rev) : ~Say(k, i)

\* What is wrong with the session, by the model mutant that lets it in.
Faults ==
    (IF E.holder = St(N).key THEN {} ELSE {"any-holder"})
    \cup (IF \A i \in 2..N : St(i).by = St(i - 1).key THEN {} ELSE {"link-unchecked"})
    \cup (IF E.giver THEN {} ELSE {"stranger-starts"})
    \cup (IF \A i \in I : St(i).nb <= E.t THEN {} ELSE {"early"})
    \cup (IF E.t < End(N) THEN {} ELSE {"no-end-check"})
    \cup (IF \A i \in 1..(N - 1) : E.t < End(i) THEN {} ELSE {"last-end-only"})
    \cup (IF E.t < E.guntil THEN {} ELSE {"giver-end-ignored"})
    \cup (IF \A i \in I : /\ St(i).svc \in Set(E.svcs) /\ St(i).svc = St(N).svc
                          /\ St(i).where = "machine:" \o E.self THEN {} ELSE {"last-service-only"})
    \cup (IF \A i \in I : N - i <= St(i).more THEN {} ELSE {"steps-unchecked"})
    \cup (IF N <= E.gsteps THEN {} ELSE {"rule-steps-ignored"})
    \cup (IF Revoked = {} THEN {} ELSE {"revoke-of-last-only"})
    \cup (IF E.t < GiverPlace THEN {} ELSE {"giver-loss-ignored"})
    \cup (IF \A i \in 1..(N - 1) : IsRun(i) \/ Away(i) \/ E.t < Place(St(i).key, St(i).who) THEN {} ELSE {"middle-loss-ignored"})
    \cup (IF IsRun(N) \/ Away(N) \/ E.t < Place(St(N).key, St(N).who) THEN {} ELSE {"holder-loss-ignored"})
    \cup (IF \A i \in 1..(N - 1) : ~IsRun(i) THEN {} ELSE {"run-passes-on"})
    \cup (IF \A i \in I : IsRun(i) => ~St(i).known THEN {} ELSE {"run-unchecked"})
    \cup (IF \A i \in I : VOrg(i) = "" \/ Outside THEN {} ELSE {"outside-by-colleagues-rule"})
    \cup (IF \A i \in 2..N : VOrg(i - 1) \in {"", VOrg(i)} THEN {} ELSE {"leaves-again"})
    \cup (IF \A i \in I : VOrg(i) # "" => ~St(i).known THEN {} ELSE {"own-key-as-outsider"})
    \cup (IF E.t < E.list THEN {} ELSE {"no-lapse"})

\* The session's end is none later than any limit.
Late ==
    \/ E.u > E.guntil \/ E.u > E.list \/ E.u > GiverPlace
    \/ \E i \in I : E.u > End(i) \/ (~IsRun(i) /\ E.u > Place(St(i).key, St(i).who))

OpenBad ==
    IF E.ok THEN Faults \cup (IF Faults = {} /\ Late THEN {"end-refuses-only"} ELSE {})
    ELSE IF Faults # {} THEN {}
    ELSE IF Strangers THEN {"anyone-revokes"} ELSE {"diverged"}

Next ==
    /\ l <= Len(Log) /\ l' = l + 1
    /\ bad' = bad \cup {<<b, l>> : b \in IF E.ev = "open" /\ N > 0 THEN OpenBad ELSE {"diverged"}}

None(names) == \A b \in bad : b[1] \notin names
Conforms == None({"diverged"})
EndHeld == None({"early", "no-end-check", "last-end-only", "giver-end-ignored", "end-refuses-only"})
ServiceHeld == None({"last-service-only"})
StepsHeld == None({"steps-unchecked", "rule-steps-ignored"})
ChainHeld == None({"any-holder", "link-unchecked", "stranger-starts"})
RunHeld == None({"run-passes-on"})
RevokedEnds == None({"revoke-of-last-only"})
LossEnds == None({"giver-loss-ignored", "middle-loss-ignored", "holder-loss-ignored", "run-unchecked"})
BlindEnds == None({"no-lapse"})
OutsideHeld == None({"outside-by-colleagues-rule"})
StaysOut == None({"leaves-again"})
RemovedStays == None({"own-key-as-outsider"})
OnlyWithSay == None({"anyone-revokes"})
TraceDone == l <= Len(Log)
=============================================================================

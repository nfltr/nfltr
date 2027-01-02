---------------------------- MODULE StatusCopy ----------------------------
(* The issuer's answer and the relay's copy of its status
   (spec/README.md "StatusCopy.tla").
   Prior art: read-your-writes (Terry et al., "Session Guarantees for
   Weakly Consistent Replicated Data", PDIS 1994): a write is acknowledged
   only once the replica the writer reads next holds it.

   The issuer takes one request at a time (its serve loop): a request that
   changes its state (access rules, a grant, a people act, an order, an
   enrolment) raises the status version. The relay keeps a copy of the
   signed status; the next request's client reads that copy (nfltr access
   signs the rules after the copy's number). The issuer puts its status on
   the copy at each round (Reput) and, since this fix, after it decides a
   request and before it posts the answer (PutFor).

   What this module checks:
   - an answered request's change is on the relay's copy, unless a put
     failed or the relay lost its copy since (AnsweredInCopy): the client's
     next request, sent at once, reads it;
   - the copy never goes back (CopyMonotone), outside a relay restart.

   Abstracted: the request's content (one version step each), the
   signature, time (statusEvery: Reput any time). A failed put still
   answers (the change is in the issuer's log; the client then waits for
   the copy itself and says so).

   Code: relay org/orgenrol/issuer.go (service.answer, putStatus, Run).
   Mutant answer-before-put: the code before the fix (the copy was put
   only at the next round). *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    R,          \* the requests
    MaxFault,   \* failed puts and relay restarts
    Mutant

VARIABLES ver, copy, phase, took, faults

vars == <<ver, copy, phase, took, faults>>

Phases == {"sent", "taken", "put", "answered"}

TypeOK ==
    /\ ver \in 0..Cardinality(R)
    /\ copy \in 0..Cardinality(R)
    /\ phase \in [R -> Phases]
    /\ took \in [R -> 0..Cardinality(R)]
    /\ faults \in 0..MaxFault

Init ==
    /\ ver = 0
    /\ copy = 0
    /\ phase = [r \in R |-> "sent"]
    /\ took = [r \in R |-> 0]
    /\ faults = 0

Busy == \E r \in R : phase[r] \in {"taken", "put"}

\* The serve loop decides one request (under the directory's lock).
Take(r) ==
    /\ ~Busy
    /\ phase[r] = "sent"
    /\ ver' = ver + 1
    /\ phase' = [phase EXCEPT ![r] = "taken"]
    /\ took' = [took EXCEPT ![r] = ver + 1]
    /\ UNCHANGED <<copy, faults>>

\* answer: the status put after the decision, before the answer.
PutFor(r) ==
    /\ phase[r] = "taken"
    /\ phase' = [phase EXCEPT ![r] = "put"]
    /\ copy' = ver
    /\ UNCHANGED <<ver, took, faults>>

\* The same put, failed (logged; tried again at a round).
PutFails(r) ==
    /\ phase[r] = "taken"
    /\ faults < MaxFault
    /\ phase' = [phase EXCEPT ![r] = "put"]
    /\ faults' = faults + 1
    /\ UNCHANGED <<ver, copy, took>>

Answer(r) ==
    /\ phase[r] = IF Mutant = "answer-before-put" THEN "taken" ELSE "put"
    /\ phase' = [phase EXCEPT ![r] = "answered"]
    /\ UNCHANGED <<ver, copy, took, faults>>

\* maintain's putStatus at a round (and at once after the relay was lost).
Reput ==
    /\ ~Busy
    /\ copy # ver
    /\ copy' = ver
    /\ UNCHANGED <<ver, phase, took, faults>>

\* The relay keeps the copy in process memory.
RelayRestart ==
    /\ faults < MaxFault
    /\ copy # 0
    /\ copy' = 0
    /\ faults' = faults + 1
    /\ UNCHANGED <<ver, phase, took>>

Next ==
    \/ \E r \in R : Take(r) \/ PutFor(r) \/ PutFails(r) \/ Answer(r)
    \/ Reput
    \/ RelayRestart

Spec == Init /\ [][Next]_vars

AnsweredInCopy ==
    faults = 0 => \A r \in R : phase[r] = "answered" => copy >= took[r]

CopyMonotone == [][faults' = faults => copy' >= copy]_vars

\* Witnesses (each must be violated: the state is reachable).
W_TwoAnswered == Cardinality({r \in R : phase[r] = "answered"}) < 2
W_AnsweredAfterFault == ~(faults > 0 /\ \A r \in R : phase[r] = "answered")
=============================================================================

----------------------------- MODULE TraceCodeJoin -----------------------------
(* Trace validation of CodeJoin.tla (spec/README.md "CodeJoin traces"): the *)
(* opens and joins one relay process records in the core/anonshare tests   *)
(* (-tags relaytrace, codejoin_trace_on.go) must be a behaviour of         *)
(* CodeJoin. The relay does not know its own id: it holds each share at    *)
(* the placement its open named, so an open naming relay id r is the       *)
(* model's Open at proc r (the lab process for the all-nines id), and a    *)
(* join of channel c is JoinAt at the proc holding c (a relay's channels   *)
(* are its own: at most one proc holds c). The relay sees the split, not   *)
(* the code number, so its step is JoinAt, not Join (which the receiver's  *)
(* code drives). A join that spent nothing where no share is open (spent,  *)
(* gone, or opened without a placement) changes nothing. Accepted when TLC *)
(* reaches the trace's end: TraceNotDone is then violated.                 *)
EXTENDS TraceCodeJoinLog, CodeJoin, TLC

VARIABLE l   \* the next line

E == Log[l]

ProcFor(r, d) == IF r = Nines(d) THEN Lab ELSE r

TraceListed == {ProcFor(Log[i].r, Log[i].d) : i \in Opens} \ {Lab}

Holder(c) == IF \E p \in Procs : sh[p][c] # None THEN CHOOSE p \in Procs : sh[p][c] # None ELSE Lab

Step ==
    CASE E.ev = "Open" -> Open(ProcFor(E.r, E.d), E.d, E.c)
      [] E.ev = "Join" /\ E.spent ->
            /\ sh[Holder(E.c)][E.c].st = "open"
            /\ JoinAt(E.c, E.r, E.d, Holder(E.c))
            /\ sh'[Holder(E.c)][E.c].st = "spent"
      [] E.ev = "Join" ->
            \/ JoinAt(E.c, E.r, E.d, Holder(E.c)) /\ sh' = sh
            \/ sh[Holder(E.c)][E.c].st # "open" /\ UNCHANGED vars
      [] OTHER -> Print(<<"unknown event", E>>, FALSE)

TraceInit == Init /\ l = 1

TraceNext == l <= Len(Log) /\ Step /\ l' = l + 1

\* Violated once every line was taken: the trace is a behaviour.
TraceNotDone == l <= Len(Log)
=============================================================================

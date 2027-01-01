---------------------------- MODULE TraceIdentity ----------------------------
(* Trace check (spec/identity/README.md "Traces"): the identity steps the  *)
(* code recorded (-tags identitytrace: cmd/nfltr/internal/machinecli/       *)
(* trace_on.go), one JSON line per step, per config directory c, in order.  *)
(* An enrolment replays Identity.tla's Enrol/Replace guard (a good          *)
(* certificate is enrolled over only after --replace let it through:        *)
(* Conforms); a refusal happens only over a good certificate; a verdict     *)
(* (Run's) has a problem exactly when the config's certificate does not     *)
(* work at its relay or is a copy (OkIsTheConfigsIdentity, CopyIsNoticed,  *)
(* Conforms), and every problem                                            *)
(* names its fix (RefusalNamesTheFix). A logout (Logout's) revokes only   *)
(* an operator's own config with another operator beside it, is refused   *)
(* for the last one, and on a copy only forgets (LogoutLeavesTheOriginal). *)
(* A line no rule takes diverges.                                           *)
(* TraceDone is violated when every line was read: the accepting outcome.   *)
EXTENDS Naturals, Sequences, Json

CONSTANT TraceFile

Log == ndJsonDeserialize(TraceFile)
Cs == {Log[i].c : i \in DOMAIN Log}

VARIABLES l, armed, ok

vars == <<l, armed, ok>>

Init == l = 1 /\ armed = [c \in Cs |-> FALSE] /\ ok = TRUE

E == Log[l]
Works == E.has /\ E.same /\ ~E.expired
\* Fine: works, and as this machine's own certificate (not a copy).
Fine == Works /\ ~E.copied

\* The rules for this line: TRUE when some action of Identity.tla takes it.
Takes ==
    CASE E.ev = "enrol"   -> ~E.good \/ armed[E.c]          \* Enrol, or Replace after --replace
      [] E.ev = "replace" -> E.good                          \* Replace's guard
      [] E.ev = "refuse"  -> E.good                          \* Enrol disabled: a good certificate
      [] E.ev = "verdict" -> Fine = (E.problems = 0)         \* Run's verdict
      [] E.ev = "logout"  -> IF E.op /\ ~E.copied            \* Logout: revoke itself, or the last operator refused
                             THEN /\ E.revoked = (E.other \/ E.kept) \* kept: SignOut.tla's End, the last one too
                                  /\ E.forgot = (E.other \/ E.kept)
                             ELSE ~E.revoked /\ E.forgot     \* a copy or a non-operator only forgets
      [] OTHER            -> FALSE

Step ==
    /\ l <= Len(Log)
    /\ ok' = (ok /\ Takes)
    /\ armed' = CASE E.ev = "replace" -> [armed EXCEPT ![E.c] = TRUE]
                  [] E.ev = "enrol"   -> [armed EXCEPT ![E.c] = FALSE]
                  [] OTHER            -> armed
    /\ l' = l + 1

Next == Step \/ (l > Len(Log) /\ UNCHANGED vars)

Conforms == ok

OkIsTheConfigsIdentity ==
    l <= Len(Log) /\ E.ev = "verdict" /\ E.problems = 0 => Works

CopyIsNoticed ==
    l <= Len(Log) /\ E.ev = "verdict" /\ E.problems = 0 => ~E.copied

RefusalNamesTheFix ==
    l <= Len(Log) /\ E.ev = "verdict" /\ E.problems > 0 => E.fixed

LogoutLeavesTheOriginal ==
    l <= Len(Log) /\ E.ev = "logout" /\ E.copied => ~E.revoked

TraceDone == l <= Len(Log)
=============================================================================

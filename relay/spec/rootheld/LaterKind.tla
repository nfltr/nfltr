------------------------------ MODULE LaterKind ------------------------------
(***************************************************************************)
(* Two releases read one member log       *)
(* ("Later kinds of entries"). The old one does not know the kinds "note"   *)
(* (not critical) and "must" (critical). It passes over the first and      *)
(* stops at the second. Passing over never changes who is let in: on the   *)
(* same lines both have the same chain and the same machines, up to the    *)
(* old one's stop.                                                         *)
(*                                                                         *)
(* The lines come from anybody: the relay and the issuer are the           *)
(* attacker's, who holds the member's key m and a removed admin's, and may *)
(* change a mark in a line it carries. A reader takes, at each place, the  *)
(* first line on the head it can take (orglog.Log's order of arrival).     *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS MaxLines, Mutant

Signers == {"root", "admin", "member"}
Machines == {"m1", "m2"}
\* good: a note's own rules find nothing wrong in it. mark: what the line
\* says of being critical; signed: what its signer said.
Lines ==
    [kind : {"add", "remove"}, key : Machines, by : Signers, on : 0..MaxLines, good : {TRUE}, mark : {TRUE}, signed : {TRUE}]
    \cup [kind : {"undelegate"}, key : {"admin"}, by : {"root"}, on : 0..MaxLines, good : {TRUE}, mark : {TRUE}, signed : {TRUE}]
    \cup [kind : {"note"}, key : Machines, by : Signers, on : 0..MaxLines, good : BOOLEAN, mark : {FALSE}, signed : {FALSE}]
    \cup [kind : {"must"}, key : Machines, by : {"root", "member"}, on : 0..MaxLines, good : {TRUE}, mark : BOOLEAN, signed : {TRUE}]

VARIABLES lines   \* the lines handed over, in order; on: the line each follows (0: the genesis)
vars == <<lines>>

\* A reader's state on its chain.
S0 == [in |-> {}, gone |-> {}, bound |-> {}, admins |-> {"root", "admin"}, head |-> 0, stop |-> FALSE, taken |-> <<>>]
Known(r, l) == r = "new" \/ l.kind \notin {"note", "must"}
Take(st, i, in, gone, bound, admins) ==
    [st EXCEPT !.in = in, !.gone = gone, !.bound = bound, !.admins = admins, !.head = i, !.taken = Append(@, i)]
Read(r, st, i) ==
    LET l == lines[i] IN
    IF st.stop \/ l.on # st.head THEN st
    ELSE IF l.mark # l.signed /\ Mutant # "mark-not-signed" THEN st   \* the signature is over the mark
    ELSE IF ~Known(r, l)
    THEN IF l.mark /\ Mutant = "critical-skips-the-line" THEN st      \* and takes another line beside it
         ELSE IF l.mark /\ Mutant # "critical-passed-over"
         THEN IF l.by \in st.admins \/ Mutant = "anybody-stops" THEN [st EXCEPT !.stop = TRUE] ELSE st
         ELSE IF l.by \in st.admins \/ Mutant = "anybody-notes"
         THEN Take(st, i, st.in, st.gone, st.bound, st.admins) ELSE st
    ELSE IF l.kind = "note"
    THEN IF l.by \in st.admins /\ (l.good \/ Mutant # "bad-note-refused")
         THEN Take(st, i, IF Mutant = "note-admits" THEN st.in \cup {l.key} ELSE st.in, st.gone,
                   IF Mutant = "note-binds-a-key" THEN st.bound \cup {l.key} ELSE st.bound, st.admins)
         ELSE st
    ELSE IF l.kind = "must"      \* what a later release makes of it: a removal
    THEN IF l.by \in st.admins THEN Take(st, i, st.in \ {l.key}, st.gone \cup {l.key}, st.bound, st.admins) ELSE st
    ELSE IF l.by \notin st.admins THEN st
    ELSE IF l.kind = "add"
    THEN IF l.key \in st.bound \cup st.gone THEN st ELSE Take(st, i, st.in \cup {l.key}, st.gone, st.bound \cup {l.key}, st.admins)
    ELSE IF l.kind = "remove"
    THEN IF l.key \in st.in THEN Take(st, i, st.in \ {l.key}, st.gone \cup {l.key}, st.bound, st.admins) ELSE st
    ELSE IF l.key \in st.admins THEN Take(st, i, st.in, st.gone, st.bound, st.admins \ {l.key}) ELSE st
RECURSIVE Fold(_, _, _)
Fold(r, st, i) == IF i > Len(lines) THEN st ELSE Fold(r, Read(r, st, i), i + 1)
Reader(r) == Fold(r, S0, 1)

Init == lines = <<>>
Hand(l) == Len(lines) < MaxLines /\ l.on <= Len(lines) /\ lines' = Append(lines, l)
Next == \E l \in Lines : Hand(l)
Spec == Init /\ [][Next]_vars

\* ---- Invariants ----
TypeOK == Len(lines) <= MaxLines /\ \A i \in DOMAIN lines : lines[i] \in Lines /\ lines[i].on < i
Critical == \E i \in DOMAIN lines : lines[i].kind = "must"
\* With no critical entry of a later kind, both releases let in the same
\* machines and stand at the same head.
SameAdmitted == ~Critical => Reader("old").in = Reader("new").in /\ Reader("old").head = Reader("new").head
\* The old one's chain is always the new one's, or its beginning.
OldIsAPrefix ==
    LET o == Reader("old").taken  n == Reader("new").taken IN
    Len(o) <= Len(n) /\ SubSeq(n, 1, Len(o)) = o
\* It goes past no critical entry the new one takes.
StopsAtCritical == \A k \in DOMAIN Reader("old").taken : lines[Reader("old").taken[k]].kind # "must"
\* Nobody but the root or an admin stops it.
OnlySignersStop == Reader("old").stop => \E i \in DOMAIN lines : lines[i].kind = "must" /\ lines[i].by = "root"
\* What it passed over is in its chain.
NoteKept == \A k \in DOMAIN Reader("new").taken : (~Reader("old").stop /\ ~Critical) => Reader("new").taken[k] \in {Reader("old").taken[j] : j \in DOMAIN Reader("old").taken}

\* ---- Witnesses: each must be violated ----
W_PassedOver == ~\E k \in DOMAIN Reader("old").taken : lines[Reader("old").taken[k]].kind = "note" /\ Reader("old").in # {}
W_BadNote == ~\E k \in DOMAIN Reader("new").taken : ~lines[Reader("new").taken[k]].good
W_Stopped == ~(Reader("old").stop /\ Reader("old").in # Reader("new").in)
W_RemovedAdminsNote == ~\E i \in DOMAIN lines : /\ lines[i].kind = "note" /\ lines[i].by = "admin" /\ "admin" \notin Reader("old").admins
                                                /\ i > 1 /\ lines[i].on = Reader("old").head
=============================================================================

------------------------------ MODULE AdminOut ------------------------------
(***************************************************************************)
(* Two admins, and what each of them removed once one is removed           *)
(* (client/orglog Log.contested). An admin may remove any machine, another *)
(* admin's too, and a revocation counts on every branch: a holder refuses  *)
(* what its subject signed that is not before it on its chain              *)
(* (MemberLog.tla NotRevoked). So a removed admin could sign, on an old    *)
(* head, the removal of the other one. A holder refused that entry, and    *)
(* with it what the other admin signed since: a machine they had removed   *)
(* was in again.                                                           *)
(*                                                                         *)
(* A refused revocation can also be one that is due: an honest admin       *)
(* removed a stolen one, the relay and the issuer kept that from the root, *)
(* and the root then removed the first admin on the head it was shown. A   *)
(* holder cannot tell the two apart. So an entry refused for refused       *)
(* revocations alone (Contested) takes away what it removes and adds       *)
(* nothing, which is right in both.                                        *)
(*                                                                         *)
(* The attacker carries and orders everything, hands a holder any chain,   *)
(* and signs with the stolen keys on any head. Abstracted: which branch a  *)
(* holder takes (an addition on any valid one admits here: more than the   *)
(* code admits), persons, members, checkpoints and key changes             *)
(* (MemberLog.tla, RecoveryKeys.tla).                                      *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    MaxLen,     \* the longest chain
    MaxHonest,  \* entries the root and the honest admins sign
    MaxForge,   \* entries the stolen keys sign
    Mutant

Root == "root"
Admins == {"a", "b"}
K == "k"        \* a machine an admin removes
X == "x"        \* the attacker's, which a stolen admin key adds

VARIABLES
    stolen,     \* the admin keys the attacker holds
    log,        \* the chain the sequencer holds
    signed,     \* every entry anyone signed
    honest,     \* how many the honest ones signed
    seen        \* what a holder holds, each entry with its prefix

vars == <<stolen, log, signed, honest, seen>>

Item(o, s, b) == [op |-> o, subj |-> s, by |-> b]
Items == {Item("rm", s, b) : s \in Admins \cup {K, X}, b \in Admins \cup {Root}} \cup {Item("add", X, b) : b \in Admins}
Entry(p, i) == [log |-> p, it |-> i]
IsPrefix(p, s) == Len(p) <= Len(s) /\ SubSeq(s, 1, Len(p)) = p
EntriesOf(c) == {Entry(SubSeq(c, 1, i - 1), c[i]) : i \in 1..Len(c)}
Chain(e) == Append(e.log, e.it)
Has(p, o, s) == \E i \in DOMAIN p : p[i].op = o /\ p[i].subj = s
Before(e, u) == IsPrefix(Chain(e), u.log)

\* Who may sign i after p. Skip stands for an entry passed over.
Skip == Item("skip", "none", "none")
Authorised(p, i) ==
    /\ i.by = Root \/ ~Has(p, "rm", i.by)
    /\ ~Has(p, "rm", i.subj)
    /\ (i.op = "add") => ~Has(p, "add", X)
    /\ (i.op = "rm" /\ i.subj = X) => Has(p, "add", X)

\* The holder's rule. S holds each entry with its prefix, and only entries
\* authorised where they stand are signed (Sign, Forge).
Revokes(u, s) == u.it.op = "rm" /\ u.it.subj = s
Blockers(S, e) == {u \in S : Revokes(u, e.it.by) /\ ~Before(e, u)}
RECURSIVE Refused(_, _), Says(_, _)
\* Mutants: refused-revokes-nobody, the rule that a refused revocation is
\* none; named-by-the-root, that what a removed admin signs off the chain the
\* root's removal of them names (with a checkpoint, signed in one act) is
\* none.
Counts(S, u) ==
    CASE Mutant = "refused-revokes-nobody" ->
            \A w \in S : Revokes(w, u.it.by) /\ w.it.by = Root => Before(u, w)
      [] Mutant = "named-by-the-root" ->
            LET R == {w \in signed : Revokes(w, u.it.by) /\ w.it.by = Root}
            IN ~(Cardinality(R) = 1 /\ R \subseteq S /\ \A w \in R : ~Before(u, w))
      [] OTHER -> TRUE
Refused(S, e) == \E u \in Blockers(S, e) : Counts(S, u)
Says(S, c) ==
    IF c = <<>> THEN c
    ELSE LET p == SubSeq(c, 1, Len(c) - 1)
             q == Says(S, p)
             i == c[Len(c)]
         IN Append(q, IF ~Refused(S, Entry(p, i)) /\ Authorised(q, i) THEN i ELSE Skip)
Valid(S, e) == ~Refused(S, e) /\ Authorised(Says(S, e.log), e.it)
Contested(S, e) ==
    /\ Refused(S, e) /\ Authorised(Says(S, e.log), e.it)
    /\ \/ \A u \in Blockers(S, e) : ~Valid(S, u)
       \/ Mutant = "refused-removes" \* any refused removal counts
    /\ Mutant \notin {"refused-undoes", "refused-revokes-nobody", "named-by-the-root"} \* the first: the rule before
Out(S, s) == \E e \in S : Revokes(e, s) /\ (Valid(S, e) \/ Contested(S, e))
In(S, s) ==
    /\ ~Out(S, s)
    /\ s = X => \E e \in S : e.it.op = "add" /\ (Valid(S, e) \/ (Mutant = "contested-adds" /\ Contested(S, e)))

Init ==
    /\ stolen \in SUBSET Admins
    /\ log = <<>> /\ signed = {} /\ honest = 0 /\ seen = {}

\* An honest admin, and the root, sign on the head they are shown: the
\* sequencer's, or an older one (the entry is then in no sequencer's chain,
\* or the relay and the issuer show it as if it were). None adds X or
\* removes itself.
Sign(p, i) ==
    /\ honest < MaxHonest /\ Len(p) < MaxLen
    /\ i.by \notin stolen /\ i.op = "rm" /\ i.subj # i.by /\ Authorised(p, i)
    /\ Entry(p, i) \notin signed
    /\ p = log \/ i.by = Root \* an honest admin's own copy is the sequencer's
    /\ log' = IF p = log THEN Append(p, i) ELSE log
    /\ signed' = signed \cup {Entry(p, i)} /\ honest' = honest + 1
    /\ UNCHANGED <<stolen, seen>>
Forge(p, i) ==
    /\ Cardinality(signed) - honest < MaxForge /\ Len(p) < MaxLen
    /\ i.by \in stolen /\ Authorised(p, i) /\ Entry(p, i) \notin signed
    /\ signed' = signed \cup {Entry(p, i)}
    /\ log' \in (IF p = log THEN {log, Append(p, i)} ELSE {log})
    /\ UNCHANGED <<stolen, honest, seen>>
Hand(e) ==
    /\ ~(e \in seen)
    /\ seen' = seen \cup EntriesOf(Chain(e))
    /\ UNCHANGED <<stolen, log, signed, honest>>

Heads == {<<>>} \cup {Chain(e) : e \in signed}
Next ==
    \/ \E p \in Heads, i \in Items : Sign(p, i) \/ Forge(p, i)
    \/ \E e \in signed : Hand(e)
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ stolen \subseteq Admins /\ Len(log) <= MaxLen /\ honest \in 0..MaxHonest
    /\ seen \subseteq signed /\ EntriesOf(log) \subseteq signed

Honest(e) == e.it.by \notin stolen
\* What an honest admin removed stays out, whatever an admin whose removal the
\* holder has signs beside that removal.
OutStaysOut == \A e \in seen :
    /\ Honest(e) /\ Revokes(e, K)
    /\ \A u \in Blockers(seen, e) : ~Honest(u) /\ \E w \in seen : Honest(w) /\ Revokes(w, u.it.by) /\ ~Before(u, w)
    => Out(seen, K)
\* A stolen admin key an honest one removed adds nothing beside that
\* removal, also where the removal is refused.
NoSignatureBack == \A u \in seen, e \in seen :
    (Honest(u) /\ e.it.op = "add" /\ ~Honest(e) /\ Revokes(u, e.it.by) /\ ~Before(e, u))
    => ~Valid(seen, e) /\ (In(seen, X) => \E f \in seen \ {e} : f.it.op = "add" /\ Valid(seen, f))
\* An admin the root removed shuts nobody out beside that removal.
RemovedShutsNoneOut == Out(seen, K) =>
    \E e \in seen : Revokes(e, K) /\ (Honest(e) \/ ~\E u \in seen : u.it.by = Root /\ Revokes(u, e.it.by) /\ ~Before(e, u))

\* Witnesses (each must be violated): the removed admin's removal of the
\* other one is refused, and what that one removed stays out by Contested
\* alone; a stolen key's addition from before its removal admits.
W_Contested == ~(\E e \in seen : Honest(e) /\ Revokes(e, K) /\ Contested(seen, e))
W_AddedBefore == ~In(seen, X)
=============================================================================

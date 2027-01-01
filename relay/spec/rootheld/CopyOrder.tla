----------------------------- MODULE CopyOrder -----------------------------
(***************************************************************************)
(* A recovery key's replacement signed on two heads (RecoveryKeys.tla      *)
(* Twice), and whom a holder of both copies admits (client/orglog          *)
(* Log.result). The first copy a holder took stands, and what is on the    *)
(* way to it counts whatever revokes its signer elsewhere. So two holders  *)
(* of the same entries and the same checkpoint differed: an admin adds a   *)
(* machine between the two copies, and the root's removal of that admin,   *)
(* signed on an old head and refused by the issuer, is handed to both. The *)
(* holder of the second copy first admitted the machine, the other did     *)
(* not.                                                                    *)
(*                                                                         *)
(* The rule now: a holder asks what it would admit with each copy it holds *)
(* as the one that stands, and admits what every one of them does.         *)
(*                                                                         *)
(* The relay hands a holder any chain in any order. The root signs on the  *)
(* sequencer's head or, shown an old one, on that; the admin's key may be  *)
(* stolen and signs anywhere. Abstracted: which of two valid entries on    *)
(* one place a holder takes (none here: MemberLog.tla), members, rival key *)
(* changes (RecoveryKeys.tla), a removed admin's removal of another one    *)
(* (AdminOut.tla).                                                         *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Machines,
    MaxChain,   \* the longest chain
    MaxSigned,  \* the entries anybody signs
    Mutant

VARIABLES
    log,        \* the sequencer's chain
    signed,     \* every entry, each as the chain that ends with it
    seen,       \* those a holder holds, each with its prefix
    cp          \* the chain its newest checkpoint names (<<>>: none)

vars == <<log, signed, seen, cp>>

\* add, rm: a machine, by the root or the admin. out: the root removes the
\* admin. keys: the replacement, always the same change.
Item(o, k, b) == [op |-> o, k |-> k, by |-> b]
Items == {Item(o, k, b) : o \in {"add", "rm"}, k \in Machines, b \in {"root", "adm"}}
         \cup {Item("out", "adm", "root"), Item("keys", "rec", "root")}
Skip == Item("skip", "none", "none")   \* an entry passed over

Pre(c, n) == SubSeq(c, 1, n)
Last(c) == c[Len(c)]
Prefixes(c) == {Pre(c, n) : n \in 1..Len(c)}
OnWay(p, c) == Len(p) <= Len(c) /\ Pre(c, Len(p)) = p
Has(p, o, k) == \E i \in DOMAIN p : p[i].op = o /\ p[i].k = k
HasKeys(p) == Has(p, "keys", "rec")

Authorised(p, i) ==
    /\ i.by = "adm" => ~Has(p, "out", "adm")
    /\ CASE i.op = "add" -> ~Has(p, "add", i.k)
         [] i.op = "rm" -> Has(p, "add", i.k) /\ ~Has(p, "rm", i.k)
         [] OTHER -> ~Has(p, i.op, i.k)

(***************************************************************************)
(* What a holder of S admits when the copy c stands (<<>>: it holds none)  *)
(* and its checkpoint names n: the rule before.                            *)
(***************************************************************************)
Refused(S, c, p) ==
    /\ Last(p).by = "adm" /\ ~OnWay(p, c)
    /\ \E u \in S : Last(u).op = "out" /\ ~(OnWay(p, u) /\ p # u)
RECURSIVE Says(_, _, _)
Says(S, c, p) ==
    IF p = <<>> THEN p
    ELSE LET q == Says(S, c, Pre(p, Len(p) - 1)) IN
         Append(q, IF ~Refused(S, c, p) /\ Authorised(q, Last(p)) THEN Last(p) ELSE Skip)
Valid(S, c, p) == Last(Says(S, c, p)) # Skip
\* A checkpoint of a chain beside what stands is not taken (supports).
Named(c, n) == IF c = <<>> \/ HasKeys(n) \/ OnWay(n, c) THEN n ELSE <<>>
\* The chain goes on where one valid entry follows.
RECURSIVE GoOn(_, _, _)
GoOn(S, c, b) ==
    LET next == {p \in S : Len(p) = Len(b) + 1 /\ OnWay(b, p) /\ Valid(S, c, p)} IN
    IF Cardinality(next) = 1 THEN GoOn(S, c, CHOOSE p \in next : TRUE) ELSE b
ChainOf(S, c, n) == GoOn(S, c, IF HasKeys(n) \/ c = <<>> THEN n ELSE c)
In(S, c, n) ==
    LET m == Named(c, n)
        on == Prefixes(ChainOf(S, c, m)) IN
    {k \in Machines :
        /\ \E p \in on : Last(p).op = "add" /\ Last(p).k = k /\ Valid(S, c, p)
        /\ ~\E p \in S : Last(p).op = "rm" /\ Last(p).k = k /\ (Valid(S, c, p) \/ p \in Prefixes(m))}

Copies(S) == {p \in S : Last(p).op = "keys"}
\* The common way of every copy.
Common(S) == {p \in S : \A c \in Copies(S) : OnWay(p, c)}
\* What a holder of S that took the copy first before the others admits.
Admit(S, first, n) ==
    IF Copies(S) = {} THEN In(S, <<>>, n)
    ELSE CASE Mutant = "first-copy-decides" -> In(S, first, n)   \* the rule before
           [] Mutant = "any-copy-admits" -> UNION {In(S, c, n) : c \in Copies(S)}
           [] Mutant = "lowest-copy-decides" ->                  \* one copy, picked by its place
                In(S, CHOOSE c \in Copies(S) : \A d \in Copies(S) : Len(c) <= Len(d), n)
           [] Mutant = "common-way-only" ->
                {k \in In(S, first, n) : \E p \in Common(S) : Last(p).op = "add" /\ Last(p).k = k}
           [] OTHER -> {k \in Machines : \A c \in Copies(S) : k \in In(S, c, n)}

Init == log = <<>> /\ signed = {} /\ seen = {} /\ cp = <<>>
Room == Cardinality(signed) < MaxSigned
Append1(i) ==
    /\ Room /\ Len(log) < MaxChain /\ Authorised(log, i)
    /\ log' = Append(log, i) /\ signed' = signed \cup {log'}
    /\ UNCHANGED <<seen, cp>>
\* The root on an old head: the sequencer refuses the entry, and it exists.
StaleSign(n, i) ==
    /\ Room /\ n < Len(log) /\ i.by = "root" /\ Authorised(Pre(log, n), i)
    /\ LET c == Append(Pre(log, n), i) IN c \notin signed /\ signed' = signed \cup {c}
    /\ UNCHANGED <<log, seen, cp>>
\* The admin's key, stolen, anywhere.
Forge(p, i) ==
    /\ Room /\ Len(p) < MaxChain /\ i.by = "adm" /\ Authorised(p, i)
    /\ Append(p, i) \notin signed /\ signed' = signed \cup {Append(p, i)}
    /\ UNCHANGED <<log, seen, cp>>
Hand(c) ==
    /\ c \notin seen /\ seen' = seen \cup Prefixes(c)
    /\ UNCHANGED <<log, signed, cp>>
\* The root signs a checkpoint of the sequencer's chain; the holder has it.
Checkpoint ==
    /\ log # <<>> /\ log \in seen /\ cp # log /\ cp' = log
    /\ UNCHANGED <<log, signed, seen>>
Next ==
    \/ \E i \in Items : Append1(i)
    \/ \E n \in 0..MaxChain, i \in Items : StaleSign(n, i)
    \/ \E p \in signed \cup {<<>>}, i \in Items : Forge(p, i)
    \/ \E c \in signed : Hand(c)
    \/ Checkpoint
Spec == Init /\ [][Next]_vars

TypeOK == log \in signed \cup {<<>>} /\ seen \subseteq signed /\ cp \in seen \cup {<<>>}

\* Which copy came first decides nothing.
OneAnswer == \A a, b \in Copies(seen) : Admit(seen, a, cp) = Admit(seen, b, cp)
\* The same past a checkpoint that names a copy's chain: the fault as the
\* field would see it, on every checkpoint the root signs after.
OneAnswerNamed == HasKeys(cp) => OneAnswer
\* No holder admits a machine that it did not under the rule before.
NoMoreThanBefore == \A a \in Copies(seen) : Admit(seen, a, cp) \subseteq In(seen, a, cp)
\* A machine of the log that a checkpoint names is in while nothing the holder
\* has removes it or the admin: the second copy alone shuts nobody out.
NobodyOutForACopy ==
    (cp = log /\ HasKeys(log) /\ ~\E u \in seen : Last(u).op = "out") =>
        \A k \in Machines : (Has(log, "add", k) /\ ~\E u \in seen : Last(u).op = "rm" /\ Last(u).k = k) =>
            \A a \in Copies(seen) : k \in Admit(seen, a, cp)

\* Witnesses (each must be violated): a machine of the named chain that the
\* rule keeps out and one order let in; one that is in beside two copies.
W_KeptOut == ~\E a \in Copies(seen), k \in Machines : k \in In(seen, a, cp) /\ k \notin Admit(seen, a, cp) /\ HasKeys(cp) /\ Has(cp, "add", k)
W_InBesideCopies == ~(Cardinality(Copies(seen)) = 2 /\ HasKeys(cp) /\ \E a \in Copies(seen) : Admit(seen, a, cp) # {})
=============================================================================

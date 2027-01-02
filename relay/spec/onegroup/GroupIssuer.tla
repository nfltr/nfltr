---------------------------- MODULE GroupIssuer ----------------------------
(***************************************************************************)
(* One set of groups, the issuer's half, with the issuer as the            *)
(* member log's sequencer, never its authority.                            *)
(* A key's membership and groups are entries of the organisation's member  *)
(* log (spec/rootheld/MemberLog.tla), signed by the root, an admin or a    *)
(* one-shot key on the head they saw; the issuer appends an entry only on  *)
(* its head (compare-and-set) and signs no entry. Its leaf certificates,   *)
(* CRLs and statuses are freshness only: a leaf only for a key its log     *)
(* admits, in the log's groups; a CRL listing every leaf of a key the log  *)
(* removed or moved; a status that copies the log and is signed with that  *)
(* CRL. the relay server's GroupMirror spec models the relay's mirror by     *)
(* these guarantees.                                                       *)
(* The issuer's own records (its roster: each name's groups, what its CRL  *)
(* lists, what its status shows) follow the log by a second line, Follow;  *)
(* the issuer may stop between the two, and any other step may come there. *)
(*                                                                         *)
(* Abstracted: time and lifetimes (spec/enrol/Enrol.tla); one              *)
(* organisation; which signer may sign which entry (MemberLog.tla: here a  *)
(* signed entry is one some signer with the authority signed on the head  *)
(* it names); the put to the relay (GroupMirror.tla Deliver, Lose, Reput). *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    K,          \* machine keys
    G,          \* groups in the issuer's root-signed bound
    Out,        \* a group outside the bound (an entry may name it)
    MaxLog,     \* entries appended
    MaxCert,    \* leaves issued
    MaxCRL,     \* CRLs signed
    MaxStatus,  \* statuses signed
    Mutant      \* "none" or a bug put back (scripts/spec-onegroup.sh mutants)

VARIABLES
    signed,     \* entries a signer signed: [e |-> entry, prev |-> the head (log length) it signed on]
    log,        \* the issuer's log: the entries it appended, in order
    certs,      \* the leaves it issued: [k, gs, at (the log length then)]
    crls,       \* the CRLs signed: each the set of leaf indices it lists
    statuses,   \* the statuses signed: [num (its CRL), at (the entries followed), upto (leaves then), gs (each key's groups shown)]
    moveDue,    \* an entry moved or removed a key since the last CRL
    done,       \* the entries of the log the issuer's records followed
    roster,     \* its records: each key's groups ({}: none, or removed)
    dead        \* the leaves its records revoked (indices), for the CRL

own == <<done, roster, dead>>
vars == <<signed, log, certs, crls, statuses, moveDue, own>>

GS == {{g} : g \in G} \cup {{Out}}
First == CHOOSE g \in G : TRUE
Ops == {"add", "move", "remove"}
Entries == [op : Ops, k : K, gs : GS]

\* The log's state after its first n entries.
Added(n, k) == \E i \in 1..n : log[i].op = "add" /\ log[i].k = k
Removed(n, k) == \E i \in 1..n : log[i].op = "remove" /\ log[i].k = k
Admits(n, k) == Added(n, k) /\ ~Removed(n, k)
GroupsAt(n, k) ==
    LET is == {i \in 1..n : log[i].k = k /\ log[i].op \in {"add", "move"}}
    IN IF is = {} THEN {} ELSE log[CHOOSE i \in is : \A j \in is : j <= i].gs
\* A valid entry on the head n (orglog: an add of a new key; a move or a
\* removal of a key the log admits; a removed key never comes back).
ValidAt(n, e) ==
    CASE e.op = "add" -> ~Added(n, e.k)
      [] e.op = "move" -> Admits(n, e.k) /\ e.gs # GroupsAt(n, e.k)
      [] OTHER -> Admits(n, e.k) /\ e.gs = {First}

TypeOK ==
    /\ signed \subseteq [e : Entries, prev : 0..MaxLog]
    /\ Len(log) <= MaxLog /\ \A i \in 1..Len(log) : log[i] \in Entries
    /\ Len(certs) <= MaxCert
    /\ moveDue \in BOOLEAN
    /\ done \in 0..Len(log)
    /\ roster \in [K -> SUBSET (G \cup {Out})]
    /\ dead \subseteq 1..Len(certs)

Init ==
    /\ signed = {}
    /\ log = <<>>
    /\ certs = <<>>
    /\ crls = <<{}>>
    /\ statuses = <<>>
    /\ moveDue = FALSE
    /\ done = 0
    /\ roster = [k \in K |-> {}]
    /\ dead = {}

\* A signer with the authority (the root, an admin, a join's or redeem's
\* one-shot key: orglog) signs an entry valid on the head it holds, the
\* issuer's now; two may sign on one head (the second is stale once the
\* first is appended: refused, it re-signs on the new head).
SignEntry(e) ==
    /\ Len(log) < MaxLog
    /\ ValidAt(Len(log), e)
    /\ [e |-> e, prev |-> Len(log)] \notin signed
    /\ Cardinality({s \in signed : s.prev = Len(log)}) < 2
    /\ signed' = signed \cup {[e |-> e, prev |-> Len(log)]}
    /\ UNCHANGED <<log, certs, crls, statuses, moveDue, own>>

\* Issuer.AppendLog (orglog.Log.Append): the compare-and-set. An entry is
\* appended only on the head it was signed on; a stale one is refused with
\* the newer entries (the signer re-signs), and only once the issuer's
\* records followed the entries before it. Mutants: append-over-stop (the
\* records take up from this entry: what a stop left undone stays undone), append-stale (an
\* entry appended on another head than it was signed on: the issuer
\* reorders it, as after a removal), issuer-signs-entry (an entry no
\* signer signed: the issuer as the authority).
AppendEntry(e) ==
    /\ Len(log) < MaxLog
    /\ \/ [e |-> e, prev |-> Len(log)] \in signed
       \/ Mutant = "append-stale" /\ \E s \in signed : s.e = e /\ s.prev < Len(log)
       \/ Mutant = "issuer-signs-entry"
    /\ ValidAt(Len(log), e) \/ Mutant = "issuer-signs-entry"
    /\ done = Len(log) \/ Mutant = "append-over-stop"
    /\ log' = Append(log, e)
    /\ done' = Len(log)
    /\ UNCHANGED <<signed, certs, crls, statuses, moveDue, roster, dead>>

\* Issuer.applyLogged after an append, Issuer.FollowLog after a stop: the
\* records follow the next entry. A moved or removed key's leaves so far are
\* the CRL's from now.
Follow ==
    /\ done < Len(log)
    /\ LET e == log[done + 1] IN
        /\ roster' = [roster EXCEPT ![e.k] = IF Admits(done + 1, e.k) THEN GroupsAt(done + 1, e.k) ELSE {}]
        /\ dead' = IF e.op \in {"move", "remove"} THEN dead \cup {i \in 1..Len(certs) : certs[i].k = e.k} ELSE dead
        /\ moveDue' = (moveDue \/ e.op \in {"move", "remove"})
    /\ done' = done + 1
    /\ UNCHANGED <<signed, log, certs, crls, statuses>>

\* The fault this module lacked: a move order that changes the issuer's
\* records and writes no entry (Issuer.ApplyOrder, refused under a log).
\* Mutant order-past-log.
Order(k, gs) ==
    /\ Mutant = "order-past-log"
    /\ roster[k] # {} /\ gs # roster[k] /\ gs \subseteq G
    /\ roster' = [roster EXCEPT ![k] = gs]
    /\ dead' = dead \cup {i \in 1..Len(certs) : certs[i].k = k}
    /\ moveDue' = TRUE
    /\ UNCHANGED <<signed, log, certs, crls, statuses, done>>

\* Issuer.Enrol (a join's or redeem's key, after its entry), Issuer.Renew
\* (the keeper's): a leaf for key k in the log's groups now. Mutants:
\* leaf-unlogged-key (a key no entry added), leaf-removed-key (a key the
\* log removed), renew-old-groups (its last leaf's groups),
\* leaf-outside-bound (groups outside the issuer's bound),
\* issue-while-apart (a leaf in the log's groups while the records hold
\* others: the records never list it).
Issue(k) ==
    LET n == Len(log)
        last == {i \in 1..Len(certs) : certs[i].k = k}
        gs == IF Mutant = "renew-old-groups" /\ last # {}
              THEN certs[CHOOSE i \in last : \A j \in last : j <= i].gs
              ELSE GroupsAt(n, k)
    IN
    /\ Len(certs) < MaxCert
    /\ \/ Admits(n, k)
       \/ Mutant = "leaf-unlogged-key"
       \/ Mutant = "leaf-removed-key" /\ Added(n, k)
    /\ gs \subseteq G \/ Mutant = "leaf-outside-bound"
    /\ \/ roster[k] = GroupsAt(n, k)
       \/ Mutant \in {"issue-while-apart", "order-past-log", "leaf-unlogged-key", "leaf-removed-key"}
    /\ certs' = Append(certs, [k |-> k, gs |-> gs, at |-> n])
    /\ UNCHANGED <<signed, log, crls, statuses, moveDue, own>>

\* Issuer.CRL: every leaf the issuer's records revoked. Mutants
\* move-keeps-old-cert (a moved key's leaves left out), removal-not-listed
\* (a removed key's leaves left out).
CRL ==
    /\ Len(crls) < MaxCRL
    /\ crls' = Append(crls, {i \in dead :
                  /\ ~(Mutant = "move-keeps-old-cert" /\ Admits(done, certs[i].k))
                  /\ ~(Mutant = "removal-not-listed" /\ ~Admits(done, certs[i].k))})
    /\ moveDue' = FALSE
    /\ UNCHANGED <<signed, log, certs, statuses, own>>

\* Issuer.SignedStatus: the issuer's records signed with the last CRL, refused
\* while a move or a removal waits for one (ErrCRLDue). Mutant
\* status-before-crl.
Sign ==
    /\ Len(statuses) < MaxStatus
    /\ ~moveDue \/ Mutant = "status-before-crl"
    /\ statuses' = Append(statuses, [num |-> Len(crls), at |-> done, upto |-> Len(certs), gs |-> roster])
    /\ UNCHANGED <<signed, log, certs, crls, moveDue, own>>

Next ==
    \/ \E e \in Entries : SignEntry(e) \/ AppendEntry(e)
    \/ \E k \in K : Issue(k) \/ \E gs \in GS : Order(k, gs)
    \/ Follow \/ CRL \/ Sign

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Every entry of the log is one a signer signed on exactly the head it
\* follows: the issuer orders, never authors or reorders.
LogOnlySigned == \A i \in 1..Len(log) : [e |-> log[i], prev |-> i - 1] \in signed

\* A leaf only for a key the log admitted when it was issued, in the
\* log's groups then (the issuer admits nothing the log does not).
LeafLogged == \A i \in 1..Len(certs) :
    Admits(certs[i].at, certs[i].k) /\ certs[i].gs = GroupsAt(certs[i].at, certs[i].k)

\* Every leaf's groups are within the issuer's bound.
InBound == \A i \in 1..Len(certs) : certs[i].gs \subseteq G

\* Every status is signed with a CRL listing every leaf issued by then
\* that the log at the status no longer backs (a removed or moved key's).
StatusWithItsCRL == \A v \in 1..Len(statuses) : \A i \in 1..statuses[v].upto :
    LET n == statuses[v].at IN
    (~Admits(n, certs[i].k) \/ certs[i].gs # GroupsAt(n, certs[i].k)) => i \in crls[statuses[v].num]

\* A status shows each key in the log's groups, and every leaf it does not
\* list as revoked is in the groups it shows: what an approver reads there is
\* what the machine holds.
StatusSaysTheLog == \A v \in 1..Len(statuses) :
    /\ \A k \in K : statuses[v].gs[k] = IF Admits(statuses[v].at, k) THEN GroupsAt(statuses[v].at, k) ELSE {}
    /\ \A i \in 1..statuses[v].upto : i \in crls[statuses[v].num] \/ certs[i].gs = statuses[v].gs[certs[i].k]

-----------------------------------------------------------------------------
\* Witnesses (each must be violated: the configuration reaches it).
W_Moved == ~(\E i \in 1..Len(certs) : certs[i].gs # {First})
W_Removed == ~(\E v \in 1..Len(statuses) : \E i \in 1..statuses[v].upto : i \in crls[statuses[v].num] /\ ~Admits(statuses[v].at, certs[i].k))
W_Stopped == ~(\E v \in 1..Len(statuses) : statuses[v].at < Len(log) /\ log[Len(log)].op = "move")
W_StaleRefused == ~(\E s \in signed : s.prev < Len(log) /\ ~\E i \in 1..Len(log) : log[i] = s.e /\ i = s.prev + 1)
=============================================================================

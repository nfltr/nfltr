--------------------------- MODULE TraceMemberLog ---------------------------
(* Trace validation of MemberLog.tla's verifier rule against client/orglog   *)
(* (-tags relaytrace, client/orglog trace_on.go,                   *)
(* scripts/spec-rootheld.sh traces). Each line is one log's whole view    *)
(* after a step: every entry held (seen, as <<prefix, item>>; genesis is  *)
(* the empty prefix; an ancestor not held a "gap" item), the sequenced    *)
(* ones in the order the chain takes them (order: MemberLog's seqd), the  *)
(* chosen chain (copy) and the keys admitted. A line is accepted when it  *)
(* is one of the spec's steps: a merge is a Deliver and a hold a Gossip   *)
(* (the held set or the order grows), an anchor a DeliverCp (the order    *)
(* changes, the held set stays), an append an Append1 on the chain's      *)
(* head (the item authorised there, the chain one longer), genesis the   *)
(* empty chain (Init); in each the chain is MemberLog's ChainOf of the    *)
(* held set, the order and the head a checkpoint named (at each entry its  *)
(* valid child first in the order, one passed over last, but on the way to *)
(* that head; an entry not in it is never chosen), a merge, a hold and an     *)
(* append keep the order of the entries sequenced before, and the         *)
(* admitted keys are the chain's additions less every valid removal held  *)
(* that counts (MemberLog's Valid, Authorised, NotRevoked, AddsIn, Counts). An op the spec    *)
(* does not model is rejected. Accepted when TLC reaches the trace's end: *)
(* TraceUnfinished violated.                                              *)
EXTENDS MemberLog, Json, TLC

CONSTANTS TraceFile

Log == ndJsonDeserialize(TraceFile)

VARIABLE l

E == Log[l]
Held(x) == {Entry(e.log, e.it) : e \in Range(x.seen)}
Order(x) == [i \in DOMAIN x.order |-> Entry(x.order[i].log, x.order[i].it)]
\* MemberLog's q of an order: each entry with its rank on its prefix.
Ranked(o) == {[e |-> o[i], r |-> 1 + Cardinality({j \in 1..(i - 1) : o[j].log = o[i].log})] : i \in DOMAIN o}
TRemoved(S, c, k, h) == Has(h, "rm", k) \/ \E e \in S : e.it.op = "rm" /\ e.it.subj = k /\ Counts(S, e, c) /\ Valid(S, e)
TAdmit(S, c, h) == {k \in AddsIn(Says(S, c)) : ~TRemoved(S, c, k, h)}
\* The chain that ends at the head the last checkpoint named (none: empty).
Named(x) == IF "named" \in DOMAIN x THEN x.named ELSE <<>>

Modelled(x) == \A e \in Range(x.seen) :
    \A it \in Range(e.log) \cup {e.it} : it.op \in {"add", "rm", "use", "dlg", "undlg", "inv", "rot", "gap"}

\* The view after the step: the spec's chain and admission of what is held.
Conforms(x) ==
    /\ Modelled(x)
    /\ Range(Order(x)) \subseteq Held(x)
    /\ x.copy = ChainOf(Held(x), Ranked(Order(x)), Named(x))
    /\ Range(x.admit) = TAdmit(Held(x), x.copy, Named(x))

VARIABLES held, chain, ord
\* The entries sequenced before keep their order (no entry handed later
\* goes before one handed earlier: only a checkpoint reorders).
KeepsOrder(x) == Len(ord) <= Len(Order(x)) /\ Take(Order(x), Len(ord)) = ord
Step ==
    /\ Conforms(E)
    /\ held \subseteq Held(E)
    /\ CASE E.ev = "genesis" -> held = {} /\ E.copy = <<>>
         [] E.ev = "merge" -> (Held(E) # held \/ Order(E) # ord) /\ KeepsOrder(E)
         [] E.ev = "hold" -> Held(E) # held /\ Order(E) = ord
         [] E.ev = "anchor" -> Held(E) = held /\ Range(ord) \subseteq Range(Order(E))
         [] E.ev = "append" ->
              LET i == E.copy[Len(E.copy)] IN
              /\ Len(E.copy) = Len(chain) + 1
              /\ Take(E.copy, Len(chain)) = chain
              /\ Authorised(chain, i)
              /\ KeepsOrder(E)
         [] OTHER -> Print(<<"unknown event", E.ev>>, FALSE)
    /\ held' = Held(E)
    /\ chain' = E.copy
    /\ ord' = Order(E)

TraceInit == Init /\ l = 1 /\ held = {} /\ chain = <<>> /\ ord = <<>>
TraceNext == l <= Len(Log) /\ Step /\ l' = l + 1 /\ UNCHANGED vars

\* Violated once every line was taken.
TraceUnfinished == l <= Len(Log)
=============================================================================

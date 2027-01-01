---------------------------- MODULE CarrierWindow ----------------------------
(***************************************************************************)
(* The hop's resume with a bounded keep, both directions at once           *)
(* (core/anonshare resume.go, serve.go keepRoom; README                    *)
(* "CarrierWindow.tla"). CarrierResume.tla models one direction and a      *)
(* writer that forgets its oldest frame past K. The relay does not forget: *)
(* past its keep's charge it writes no more on a carrier until the         *)
(* party's ACK frees a frame (QUICBudget.tla Keep, TKeep), so its keep is  *)
(* a window of W frames. The party's ACK travels on the same carrier as    *)
(* its own frames, behind the ones written before it, and the relay reads  *)
(* a carrier in order: a frame the box has no room for holds the ACKs      *)
(* behind it. Two parties that both send can then wait in a ring: each     *)
(* relay writer for its party's ACK, each ACK behind a frame its reader    *)
(* holds, each box for the other writer (Jam). No frame ends that wait.    *)
(* The relay ends it (Relief): it ends one party's carrier after what it   *)
(* wrote on it, the party reads that to its end, opens the next carrier    *)
(* and starts it with its ACK, ahead of any frame (Reopened), which        *)
(* the relay reads whatever follows. That ACK also covers one that         *)
(* died with a cut carrier: the party does not write the same ACK twice    *)
(* (asent), so without it a writer whose window was full when the          *)
(* ACK died waited for good.                                               *)
(* Flow p is party p's frames to the other party, o(p). Party x's carrier  *)
(* is up[x] (its frames of flow x and its ACKs of flow o(x)) and           *)
(* down[o(x)] (the relay's frames of flow o(x) to it).                     *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS
    N,       \* frames each party sends
    W,       \* frames the relay keeps unacked at most (its keep's charge)
    U,       \* frames and ACKs a party's carrier holds up, unread by the relay (its flow control)
    MaxCuts, \* carrier cuts
    Mutant   \* "none" | "no-relief" | "no-lead-ack" | "relief-cuts"

P == {1, 2}
o(p) == 3 - p

VARIABLES
    sent,   \* frames of flow p its party wrote up since it last resent: 1..sent[p]
    up,     \* party p's carrier up, in the order written
    upn,    \* frames of flow p the relay queued in the box (upN)
    box,    \* the box's frame of flow p (0: none; Window is one frame)
    kept,   \* frames of flow p the relay took from the box: base[p]+1..kept[p] are its keep
    wr,     \* frames of flow p written down on o(p)'s current carrier: up to wr[p]
    base,   \* frames of flow p that o(p) acked to the relay
    down,   \* flow p's frames on o(p)'s carrier down
    took,   \* frames of flow p that o(p)'s consumer took
    asent,  \* the last ACK of flow p that o(p) wrote
    fin,    \* the relay ended party p's carrier after what it wrote (a relief)
    cuts,   \* cuts so far
    lost,   \* ghost: a party read a frame past the next one (a loss)
    eased   \* ghost: a relief ended a carrier

vars == <<sent, up, upn, box, kept, wr, base, down, took, asent, fin, cuts, lost, eased>>

Msg == [k : {"data", "ack"}, v : 0..N]

TypeOK ==
    /\ sent \in [P -> 0..N] /\ up \in [P -> Seq(Msg)] /\ upn \in [P -> 0..N]
    /\ box \in [P -> 0..N] /\ kept \in [P -> 0..N] /\ wr \in [P -> 0..N]
    /\ base \in [P -> 0..N] /\ down \in [P -> Seq(1..N)] /\ took \in [P -> 0..N]
    /\ asent \in [P -> 0..N] /\ fin \in [P -> BOOLEAN] /\ cuts \in 0..MaxCuts
    /\ lost \in BOOLEAN /\ eased \in BOOLEAN

Init ==
    /\ sent = [p \in P |-> 0] /\ up = [p \in P |-> <<>>] /\ upn = [p \in P |-> 0]
    /\ box = [p \in P |-> 0] /\ kept = [p \in P |-> 0] /\ wr = [p \in P |-> 0]
    /\ base = [p \in P |-> 0] /\ down = [p \in P |-> <<>>] /\ took = [p \in P |-> 0]
    /\ asent = [p \in P |-> 0] /\ fin = [p \in P |-> FALSE] /\ cuts = 0
    /\ lost = FALSE /\ eased = FALSE

\* Send: party p writes its next frame up, while its carrier takes one.
Send(p) ==
    /\ sent[p] < N /\ Len(up[p]) < U
    /\ up' = [up EXCEPT ![p] = Append(@, [k |-> "data", v |-> sent[p] + 1])]
    /\ sent' = [sent EXCEPT ![p] = @ + 1]
    /\ UNCHANGED <<upn, box, kept, wr, base, down, took, asent, fin, cuts, lost, eased>>

\* Ack: party x writes the ACK of what it took of flow o(x), behind what
\* it wrote before, once for each count.
Ack(x) ==
    /\ took[o(x)] > asent[o(x)] /\ Len(up[x]) < U
    /\ up' = [up EXCEPT ![x] = Append(@, [k |-> "ack", v |-> took[o(x)]])]
    /\ asent' = [asent EXCEPT ![o(x)] = took[o(x)]]
    /\ UNCHANGED <<sent, upn, box, kept, wr, base, down, took, fin, cuts, lost, eased>>

\* TakeAck: the relay reads party x's ACK at its carrier's head: it
\* forgets the frames of flow o(x) the ACK covers.
TakeAck(x) ==
    /\ ~fin[x] /\ up[x] /= <<>> /\ Head(up[x]).k = "ack"
    /\ base' = [base EXCEPT ![o(x)] = IF Head(up[x]).v > @ THEN Head(up[x]).v ELSE @]
    /\ up' = [up EXCEPT ![x] = Tail(@)]
    /\ UNCHANGED <<sent, upn, box, kept, wr, down, took, asent, fin, cuts, lost, eased>>

\* Queue: the relay reads party p's frame at its carrier's head into the
\* box, which holds one; a resent frame it has is skipped.
Queue(p) ==
    /\ ~fin[p] /\ up[p] /= <<>> /\ Head(up[p]).k = "data"
    /\ IF Head(up[p]).v <= upn[p]
         THEN UNCHANGED <<box, upn>>
         ELSE /\ box[p] = 0
              /\ box' = [box EXCEPT ![p] = Head(up[p]).v]
              /\ upn' = [upn EXCEPT ![p] = @ + 1]
    /\ up' = [up EXCEPT ![p] = Tail(@)]
    /\ UNCHANGED <<sent, kept, wr, base, down, took, asent, fin, cuts, lost, eased>>

\* Keep: the relay takes the box's frame of flow f and writes it down to
\* o(f), kept until its ACK: only while its keep holds fewer than W.
Keep(f) ==
    /\ ~fin[o(f)] /\ box[f] /= 0 /\ wr[f] = kept[f] /\ kept[f] - base[f] < W
    /\ kept' = [kept EXCEPT ![f] = box[f]]
    /\ wr' = [wr EXCEPT ![f] = box[f]]
    /\ down' = [down EXCEPT ![f] = Append(@, box[f])]
    /\ box' = [box EXCEPT ![f] = 0]
    /\ UNCHANGED <<sent, up, upn, base, took, asent, fin, cuts, lost, eased>>

\* Resend: a new carrier's first frames down: what the relay keeps.
Resend(f) ==
    /\ ~fin[o(f)] /\ wr[f] < kept[f]
    /\ wr' = [wr EXCEPT ![f] = @ + 1]
    /\ down' = [down EXCEPT ![f] = Append(@, wr[f] + 1)]
    /\ UNCHANGED <<sent, up, upn, box, kept, base, took, asent, fin, cuts, lost, eased>>

\* Take: party o(f)'s consumer takes flow f's next frame; a resent one it
\* has is skipped.
Take(f) ==
    /\ down[f] /= <<>>
    /\ IF Head(down[f]) = took[f] + 1
         THEN took' = [took EXCEPT ![f] = @ + 1] /\ UNCHANGED lost
         ELSE lost' = (lost \/ Head(down[f]) > took[f] + 1) /\ UNCHANGED took
    /\ down' = [down EXCEPT ![f] = Tail(@)]
    /\ UNCHANGED <<sent, up, upn, box, kept, wr, base, asent, fin, cuts, eased>>

\* The writer of flow f waits for o(f)'s ACK: its keep is full.
Waits(f) == box[f] /= 0 /\ wr[f] = kept[f] /\ kept[f] - base[f] >= W
\* The reader of party p holds a frame the box has no room for: the ACKs
\* behind it are not read.
Holds(p) == up[p] /= <<>> /\ Head(up[p]).k = "data" /\ Head(up[p]).v > upn[p] /\ box[p] /= 0
\* Both writers wait and both readers hold: no frame ends it.
Jam == \A p \in P : Waits(p) /\ Holds(p) /\ ~fin[p]

\* The next carrier of party x: it starts with x's ACK of what it took
\* (mutant no-lead-ack: no ACK, and x does not write the one it wrote
\* before again); x resends what the relay did not queue, the relay what
\* it keeps.
Reopened(x) ==
    /\ up' = [up EXCEPT ![x] = IF Mutant /= "no-lead-ack" /\ took[o(x)] > 0
                                 THEN <<[k |-> "ack", v |-> took[o(x)]]>> ELSE <<>>]
    /\ asent' = [asent EXCEPT ![o(x)] = IF Mutant /= "no-lead-ack" THEN took[o(x)] ELSE @]
    /\ sent' = [sent EXCEPT ![x] = upn[x]]
    /\ wr' = [wr EXCEPT ![o(x)] = base[o(x)]]
    /\ down' = [down EXCEPT ![o(x)] = <<>>]
    /\ fin' = [fin EXCEPT ![x] = FALSE]

\* Relief: in a jam the relay ends party x's carrier after what it wrote
\* on it (mutant no-relief: it waits on, the code before; mutant
\* relief-cuts: it cuts the carrier at once, what it wrote lost with it).
Relief(x) ==
    /\ Jam /\ Mutant /= "no-relief"
    /\ eased' = TRUE
    /\ IF Mutant = "relief-cuts"
         THEN Reopened(x) /\ UNCHANGED <<upn, box, kept, base, took, cuts, lost>>
         ELSE fin' = [fin EXCEPT ![x] = TRUE]
              /\ UNCHANGED <<sent, up, upn, box, kept, wr, base, down, took, asent, cuts, lost>>

\* End: party x read its ended carrier to its end and opens the next.
End(x) ==
    /\ fin[x] /\ down[o(x)] = <<>>
    /\ Reopened(x)
    /\ UNCHANGED <<upn, box, kept, base, took, cuts, lost, eased>>

\* Cut: party x's carrier dies with what is on it either way; the next
\* one opens.
Cut(x) ==
    /\ cuts < MaxCuts
    /\ cuts' = cuts + 1
    /\ Reopened(x)
    /\ UNCHANGED <<upn, box, kept, base, took, lost, eased>>

Done == \A p \in P : took[p] = N

Finished == Done /\ UNCHANGED vars

Next ==
    \/ \E p \in P : Send(p) \/ Ack(p) \/ TakeAck(p) \/ Queue(p) \/ Keep(p) \/ Resend(p) \/ Take(p)
    \/ \E p \in P : Relief(p) \/ End(p) \/ Cut(p)
    \/ Finished

Spec == Init /\ [][Next]_vars
          /\ \A p \in P : /\ WF_vars(Send(p)) /\ WF_vars(Ack(p)) /\ WF_vars(TakeAck(p)) /\ WF_vars(Queue(p))
                          /\ WF_vars(Keep(p)) /\ WF_vars(Resend(p)) /\ WF_vars(Take(p))
                          /\ WF_vars(Relief(p)) /\ WF_vars(End(p))

\* NoLoss: no party reads past its next frame: a relief and a cut lose
\* none.
NoLoss == ~lost
\* Bounded: the relay keeps at most W frames a flow, relief or not.
Bounded == \A p \in P : kept[p] - base[p] <= W
\* Completes: every frame arrives, both ways.
Completes == <>Done

\* Witnesses (TLC must violate each).
\* Every frame arrived after a relief ended a jam.
WitnessRelief == ~(Done /\ eased)
\* Both writers waited and both readers held.
WitnessJam == ~Jam
\* Every frame arrived across a cut that took an ACK with it.
WitnessCut == ~(Done /\ cuts > 0)
=============================================================================

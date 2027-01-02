---------------------------- MODULE AnonCarrier ----------------------------
(***************************************************************************)
(* An anonymous share's carrier to the relay switching between QUIC and   *)
(* TCP (core/anonshare           *)
(* client.go, quic.go). A party opens its carrier by a race: QUIC to the  *)
(* relay's UDP port and, after a short head start, the HTTPS stream; the  *)
(* first to come up wins and the other is cancelled before it asks the    *)
(* relay for the end (RFC 8305's connection race, one winner). The relay  *)
(* holds one carrier per end: a newer one ends the older, whose unread    *)
(* frames are lost. A carrier breaks (UDP cut, Wi-Fi gone); the party     *)
(* races again, and the newly opened carrier is a reconnect: the Conn     *)
(* resends from its oldest unacked record in a new epoch (AnonAck.tla     *)
(* SReconnect). Every record is sealed under the session's one key with   *)
(* the next record number pn: pn never resets across carriers (the AEAD   *)
(* nonce), and the receiver drops a pn not above the last it opened.      *)
(* One direction is modelled, the sender's carrier switching; the         *)
(* receiver's carrier is the same mechanism (AnonAck.tla RReconnect) and  *)
(* is a reliable FIFO here. MaxFaults bounds the breaks; UDP may be       *)
(* blocked for the whole share (udp).                                     *)
(* A QUIC session that comes up after TCP won (the race's late QUIC side, *)
(* or one of MaxSpares bounded retries while the carrier is TCP: a lost   *)
(* handshake packet) is a spare; with a relay that drains carriers it     *)
(* takes the end over mid-share (CarrierDrain.tla in detail): the party   *)
(* writes DRAIN as the TCP carrier's last frame and writes nothing until  *)
(* the relay has read that carrier to its end and closed it; then both    *)
(* go on on the QUIC one. Not a reconnect: nothing is resent.             *)
(* Select:                   *)
(* the leg starts on TCP alone (a clean path: TCP is faster and cheaper  *)
(* on the relay) and migrates once to QUIC, by the takeover above, when   *)
(* the side sending on it measures the path bad (Measure: srtt or         *)
(* retransmits over their bounds). It never goes back to TCP on purpose:  *)
(* after a migration a reconnect races as without Select (TCP only when   *)
(* QUIC does not come up), and never takes a second spare. A spare that   *)
(* fails leaves the TCP carrier as it was.                                *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    N,          \* data records in the share
    W,          \* the sender's window: records sent and not acked
    MaxFaults,  \* carrier breaks
    MaxSpares,  \* QUIC sessions dialled beside a TCP carrier (spares)
    Select,     \* the leg starts on TCP and migrates once to QUIC
    Mutant      \* "none", or a bug put back (spec/README.md)

Kinds == {"quic", "tcp"}
MaxDials == MaxFaults + 1
NSlots == 2 * MaxDials + MaxSpares
Slots == 1..NSlots
RaceSlots == 1..2 * MaxDials
SpareSlot(t) == 2 * MaxDials + t
Rec == [pn : Nat, d : 1..N, e : Nat]

VARIABLES
    spn,     \* the sender's next pn
    sealed,  \* every pn the sender sealed
    reused,  \* a pn was sealed twice (a nonce reused)
    snd,     \* the sender's next dseq to send
    una,     \* the sender's oldest unacked dseq
    ep,      \* the sender's epoch (rewinds)
    cars,    \* the sender's carriers: slot -> kind, state, frames in it
    dials,   \* races started
    won,     \* the current race's winner (0: none yet)
    cur,     \* the sender's carrier (0: none)
    lost,    \* the sender's carrier broke: the next one up is a reconnect
    rcur,    \* the carrier the relay holds for the sender's end (0: none)
    box,     \* frames the relay forwards to the receiver, in order
    a,       \* ACK and RESUME back to the sender (reliable)
    got,     \* dseqs the receiver delivered, in order
    rpn,     \* the receiver's lowest pn it opens (the last opened + 1)
    rres,    \* the epoch the receiver last asked a RESUME in
    rsent,   \* the last cumulative ack the receiver sent
    udp,     \* UDP to the relay is blocked
    opened,  \* the kinds of carrier that were up
    faults,  \* breaks so far
    sdone,   \* the sender reported done
    spare,   \* the spare QUIC session's slot (0: none)
    tries,   \* spares dialled
    drain,   \* the TCP carrier the relay reads to its end (0: none)
    nxt,     \* the takeover's QUIC carrier while drain (0: none)
    took,    \* takeovers done
    rseq,    \* ghost: the dseqs the relay read, in order
    bad,     \* Select: the sending side measured the TCP path bad (srtt, retransmits)
    back     \* ghost: a TCP-only dial after a migration (back to TCP on purpose)

vars == <<spn, sealed, reused, snd, una, ep, cars, dials, won, cur, lost, rcur,
          box, a, got, rpn, rres, rsent, udp, opened, faults, sdone,
          spare, tries, drain, nxt, took, rseq, bad, back>>
sv == <<spare, tries, drain, nxt, took, rseq, bad, back>>

Car == [k : Kinds, st : {"none", "dialing", "up", "open", "dead"}, q : Seq(Rec)]

TypeOK ==
    /\ spn \in Nat /\ sealed \subseteq Nat /\ reused \in BOOLEAN
    /\ snd \in 1..N+1 /\ una \in 1..N+1 /\ ep \in Nat
    /\ cars \in [Slots -> Car]
    /\ dials \in 0..MaxDials /\ won \in 0..2 * MaxDials
    /\ cur \in 0..NSlots /\ rcur \in 0..NSlots
    /\ lost \in BOOLEAN
    /\ box \in Seq(Rec)
    /\ a \in Seq([k : {"ACK", "RESUME"}, n : 1..N+1])
    /\ got \in Seq(1..N)
    /\ rpn \in Nat /\ rres \in Nat /\ rsent \in 1..N+1
    /\ udp \in BOOLEAN /\ opened \subseteq Kinds
    /\ faults \in 0..MaxFaults /\ sdone \in BOOLEAN
    /\ spare \in 0..NSlots /\ tries \in 0..MaxSpares
    /\ drain \in 0..NSlots /\ nxt \in 0..NSlots /\ took \in Nat
    /\ rseq \in Seq(1..N)
    /\ bad \in BOOLEAN /\ back \in BOOLEAN

Init ==
    /\ spn = 0 /\ sealed = {} /\ reused = FALSE
    /\ snd = 1 /\ una = 1 /\ ep = 1
    /\ cars = [s \in Slots |-> [k |-> IF s % 2 = 1 \/ s > 2 * MaxDials THEN "quic" ELSE "tcp", st |-> "none", q |-> <<>>]]
    /\ dials = 0 /\ won = 0 /\ cur = 0 /\ lost = FALSE /\ rcur = 0
    /\ box = <<>> /\ a = <<>> /\ got = <<>>
    /\ rpn = 0 /\ rres = 0 /\ rsent = 1
    /\ udp \in BOOLEAN /\ opened = {} /\ faults = 0 /\ sdone = FALSE
    /\ spare = 0 /\ tries = 0 /\ drain = 0 /\ nxt = 0 /\ took = 0 /\ rseq = <<>>
    /\ bad = FALSE /\ back = FALSE

Max(x, y) == IF x > y THEN x ELSE y
RNext == Len(got) + 1
Dialing == {s \in RaceSlots : cars[s].st = "dialing"}
\* A spare QUIC dial in flight.
SpareDialing == spare # 0 /\ cars[spare].st = "dialing"

\* The sender has no carrier and none dialing: it races QUIC against the
\* HTTPS stream (client.go dialRace). Select, not migrated yet: the HTTPS
\* stream alone (its QUIC slot never dials). Mutant back: also after a
\* migration (the leg back on TCP on purpose).
Race ==
    /\ cur = 0 /\ drain = 0 /\ Dialing = {} /\ dials < MaxDials /\ ~sdone
    /\ dials' = dials + 1
    /\ won' = 0
    /\ LET tcpOnly == Select /\ (took = 0 \/ Mutant = "back")
       IN /\ cars' = [cars EXCEPT ![2 * dials + 1].st = IF tcpOnly THEN "dead" ELSE "dialing", ![2 * dials + 2].st = "dialing"]
          /\ back' = (back \/ (tcpOnly /\ took > 0))
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, cur, lost, rcur, box, a, got, rpn, rres, rsent, udp, opened, faults, sdone>>
    /\ UNCHANGED <<spare, tries, drain, nxt, took, rseq, bad>>

\* Select: the side sending on the TCP carrier measures the path bad, its
\* own TCP_INFO after the first 2 s (srtt >= 50 ms or retransmits >= 0.1 %;
\* the relay on its legs, the client on its own): the migration may start.
\* Not fair: a clean path stays on TCP.
Measure ==
    /\ Select /\ ~bad /\ ~sdone
    /\ cur # 0 /\ cars[cur].k = "tcp"
    /\ bad' = TRUE
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, cars, dials, won, cur, lost, rcur, box, a, got, rpn, rres, rsent, udp, opened, faults, sdone>>
    /\ UNCHANGED <<spare, tries, drain, nxt, took, rseq, back>>

\* Carrier i comes up and wins the race (quic only with UDP open): only
\* the winner asks the relay for the end (mutant both-win: the loser
\* comes up too). The relay ends the carrier it held, losing its unread
\* frames (mutant loser-open: the race's loser is left connected). After
\* a break it is a reconnect: the Conn resends from una in a new epoch
\* (mutant switch-no-rewind: not when the kind changed); pn goes on
\* (mutant pn-reset: a carrier's own count from 0).
Up(i) ==
    /\ i \in RaceSlots
    /\ cars[i].st = "dialing"
    /\ won = 0 \/ Mutant = "both-win"
    /\ ~(cars[i].k = "quic" /\ udp)
    /\ ~(Mutant = "retry-blocks" /\ cars[i].k = "tcp" /\ SpareDialing)
    /\ LET rewind == lost /\ ~(Mutant = "switch-no-rewind" /\ cars[i].k \notin opened)
       IN /\ snd' = IF rewind THEN una ELSE snd
          /\ ep' = IF rewind THEN ep + 1 ELSE ep
    /\ won' = i
    /\ cars' = [s \in Slots |->
                  IF s = i THEN [cars[s] EXCEPT !.st = "open"]
                  ELSE IF s = rcur /\ rcur # 0 THEN [cars[s] EXCEPT !.st = "dead", !.q = <<>>]
                  ELSE IF Mutant = "loser-open" /\ cars[s].st = "dialing" THEN [cars[s] EXCEPT !.st = "open"]
                  ELSE cars[s]]
    /\ rcur' = i
    /\ cur' = i
    /\ lost' = FALSE
    /\ spn' = IF Mutant = "pn-reset" /\ lost THEN 0 ELSE spn
    /\ opened' = opened \cup {cars[i].k}
    /\ UNCHANGED <<sealed, reused, una, dials, box, a, got, rpn, rres, rsent, udp, faults, sdone>>
    /\ UNCHANGED sv

\* The race's loser is cancelled before it asks for the end; QUIC with UDP
\* blocked never comes up.
Cancel(i) ==
    /\ i \in RaceSlots
    /\ cars[i].st = "dialing"
    /\ (won # 0 /\ won # i) \/ (cars[i].k = "quic" /\ udp)
    /\ cars' = [cars EXCEPT ![i].st = "dead"]
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, dials, won, cur, lost, rcur, box, a, got, rpn, rres, rsent, udp, opened, faults, sdone>>
    /\ UNCHANGED sv

\* The sender seals its next record with the next pn on its carrier.
Send ==
    /\ cur # 0 /\ ~sdone
    /\ snd <= N /\ snd < una + W
    /\ cars' = [cars EXCEPT ![cur].q = Append(@, [pn |-> spn, d |-> snd, e |-> ep])]
    /\ reused' = (reused \/ spn \in sealed)
    /\ sealed' = sealed \cup {spn}
    /\ spn' = spn + 1
    /\ snd' = snd + 1
    /\ UNCHANGED <<una, ep, dials, won, cur, lost, rcur, box, a, got, rpn, rres, rsent, udp, opened, faults, sdone>>
    /\ UNCHANGED sv

\* The relay reads the next frame off the carrier it holds.
RelayRead ==
    /\ rcur # 0 /\ cars[rcur].q # <<>>
    /\ box' = Append(box, Head(cars[rcur].q))
    /\ cars' = [cars EXCEPT ![rcur].q = Tail(@)]
    /\ rseq' = IF Head(cars[rcur].q).d \in 1..N THEN Append(rseq, Head(cars[rcur].q).d) ELSE rseq
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, dials, won, cur, lost, rcur, a, got, rpn, rres, rsent, udp, opened, faults, sdone>>
    /\ UNCHANGED <<spare, tries, drain, nxt, took, bad, back>>

\* The sender's carrier breaks: its frames are lost (mutant: none).
Break ==
    /\ cur # 0 /\ faults < MaxFaults /\ ~sdone
    /\ cars' = [cars EXCEPT ![cur].st = "dead", ![cur].q = <<>>]
    /\ cur' = 0
    /\ lost' = TRUE
    /\ faults' = faults + 1
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, dials, won, rcur, box, a, got, rpn, rres, rsent, udp, opened, sdone>>
    /\ UNCHANGED sv

\* A spare QUIC session is dialled beside the TCP carrier: the race's QUIC
\* side still dialling after TCP won, or a retry (quic.go spareLoop: backed
\* off, at most MaxSpares). It never holds the TCP carrier or a race.
SpareDial ==
    /\ cur # 0 /\ cars[cur].k = "tcp" /\ spare = 0 /\ drain = 0
    /\ tries < MaxSpares /\ ~sdone
    /\ Select => bad /\ (took = 0 \/ Mutant = "remigrate")
    /\ tries' = tries + 1
    /\ spare' = SpareSlot(tries + 1)
    /\ cars' = [cars EXCEPT ![SpareSlot(tries + 1)].st = "dialing"]
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, dials, won, cur, lost, rcur, box, a, got, rpn, rres, rsent, udp, opened, faults, sdone>>
    /\ UNCHANGED <<drain, nxt, took, rseq, bad, back>>

\* The spare's handshake completes (UDP passes).
SpareUp ==
    /\ SpareDialing /\ ~udp
    /\ cars' = [cars EXCEPT ![spare].st = "up"]
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, dials, won, cur, lost, rcur, box, a, got, rpn, rres, rsent, udp, opened, faults, sdone>>
    /\ UNCHANGED sv

\* The spare's dial fails (its bound passed, UDP blocked, the relay gone):
\* the next retry may follow; the TCP carrier goes on as it was. Mutant
\* fail-drops: the failure ends the TCP carrier too (its frames lost, the
\* next carrier a reconnect).
SpareFail ==
    /\ SpareDialing
    /\ spare' = 0
    /\ IF Mutant = "fail-drops" /\ cur # 0
       THEN /\ cars' = [cars EXCEPT ![spare].st = "dead", ![cur].st = "dead", ![cur].q = <<>>]
            /\ cur' = 0 /\ lost' = TRUE
       ELSE /\ cars' = [cars EXCEPT ![spare].st = "dead"]
            /\ UNCHANGED <<cur, lost>>
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, dials, won, rcur, box, a, got, rpn, rres, rsent, udp, opened, faults, sdone>>
    /\ UNCHANGED <<tries, drain, nxt, took, rseq, bad, back>>

\* A spare nothing will take is closed: the share is done, the carrier is
\* QUIC already, or none is up (the reconnect races afresh). Mutant
\* spare-leak: it stays up.
SpareDrop ==
    /\ spare # 0 /\ Mutant # "spare-leak"
    /\ sdone \/ (cur = 0 /\ drain = 0) \/ (cur # 0 /\ cars[cur].k = "quic")
    /\ cars' = [cars EXCEPT ![spare].st = "dead"]
    /\ spare' = 0
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, dials, won, cur, lost, rcur, box, a, got, rpn, rres, rsent, udp, opened, faults, sdone>>
    /\ UNCHANGED <<tries, drain, nxt, took, rseq, bad, back>>

\* The relay answered the spare's takeover request: the party writes
\* DRAIN as the TCP carrier's last frame and waits (CarrierDrain.tla
\* PAnswer). Mutant drain-drops: the TCP carrier is ended at once, its
\* unread frames lost, and the QUIC one serves (not a reconnect).
Takeover ==
    /\ spare # 0 /\ cars[spare].st = "up"
    /\ cur # 0 /\ cars[cur].k = "tcp" /\ drain = 0 /\ ~sdone
    /\ took' = took + 1
    /\ spare' = 0
    /\ opened' = opened \cup {"quic"}
    /\ IF Mutant = "drain-drops"
       THEN /\ cars' = [cars EXCEPT ![cur].st = "dead", ![cur].q = <<>>, ![spare].st = "open"]
            /\ cur' = spare /\ rcur' = spare
            /\ UNCHANGED <<drain, nxt>>
       ELSE /\ cars' = [cars EXCEPT ![spare].st = "open"]
            /\ drain' = cur /\ nxt' = spare
            /\ cur' = 0
            /\ UNCHANGED rcur
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, dials, won, lost, box, a, got, rpn, rres, rsent, udp, faults, sdone>>
    /\ UNCHANGED <<tries, rseq, bad, back>>

\* The relay read the drained carrier to DRAIN and closed it; it serves
\* the QUIC one from where the old left off, and the party writes there.
\* Mutant switch-dup: the switch counted as a reconnect (the Conn rewinds
\* to una), so records the relay read already go again.
DrainEnd ==
    /\ drain # 0 /\ cars[drain].q = <<>> /\ rcur = drain
    /\ cars' = [cars EXCEPT ![drain].st = "dead"]
    /\ rcur' = nxt /\ cur' = nxt
    /\ drain' = 0 /\ nxt' = 0
    /\ IF Mutant = "switch-dup"
       THEN snd' = una /\ ep' = ep + 1
       ELSE UNCHANGED <<snd, ep>>
    /\ UNCHANGED <<spn, sealed, reused, una, dials, won, lost, box, a, got, rpn, rres, rsent, udp, opened, faults, sdone>>
    /\ UNCHANGED <<spare, tries, took, rseq, bad, back>>

\* A break while the carrier drains: the drained carrier's unread frames
\* and the new one are lost; the party races again (a reconnect).
DrainBreak ==
    /\ drain # 0 /\ faults < MaxFaults
    /\ cars' = [cars EXCEPT ![drain].st = "dead", ![drain].q = <<>>, ![nxt].st = "dead"]
    /\ drain' = 0 /\ nxt' = 0
    /\ lost' = TRUE
    /\ faults' = faults + 1
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, dials, won, cur, rcur, box, a, got, rpn, rres, rsent, udp, opened, sdone>>
    /\ UNCHANGED <<spare, tries, took, rseq, bad, back>>

\* The receiver opens the frame at the head: a pn below rpn is dropped
\* unopened; else the next dseq is delivered, a duplicate answered with
\* the cumulative ACK, a gap with RESUME once per epoch (AnonAck.tla
\* Recv). Mutant pn-order-only: every opened record is delivered (the
\* carrier's order taken as the record order).
Recv ==
    /\ box # <<>>
    /\ LET r == Head(box) IN
       /\ box' = Tail(box)
       /\ IF r.pn < rpn
          THEN UNCHANGED <<got, rpn, rres, rsent, a>>
          ELSE /\ rpn' = r.pn + 1
               /\ CASE r.d = RNext \/ Mutant = "pn-order-only" ->
                         /\ got' = Append(got, r.d)
                         /\ UNCHANGED <<a, rres, rsent>>
                    [] r.d < RNext ->
                         /\ a' = Append(a, [k |-> "ACK", n |-> RNext])
                         /\ rsent' = RNext
                         /\ UNCHANGED <<got, rres>>
                    [] OTHER ->
                         /\ a' = IF r.e > rres THEN Append(a, [k |-> "RESUME", n |-> RNext]) ELSE a
                         /\ rres' = Max(rres, r.e)
                         /\ UNCHANGED <<got, rsent>>
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, cars, dials, won, cur, lost, rcur, udp, opened, faults, sdone>>
    /\ UNCHANGED sv

\* The receiver's cumulative ACK of what it delivered.
AckNow ==
    /\ rsent < RNext /\ Len(got) <= N
    /\ a' = Append(a, [k |-> "ACK", n |-> RNext])
    /\ rsent' = RNext
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, cars, dials, won, cur, lost, rcur, box, got, rpn, rres, udp, opened, faults, sdone>>
    /\ UNCHANGED sv

\* The sender reads an ACK or RESUME: una moves forward; RESUME rewinds.
SAck ==
    /\ a # <<>>
    /\ LET m == Head(a)
           u == IF m.n > N + 1 THEN N + 1 ELSE Max(una, m.n)
       IN /\ una' = u
          /\ snd' = IF m.k = "RESUME" THEN u ELSE Max(snd, u)
          /\ ep' = IF m.k = "RESUME" THEN ep + 1 ELSE ep
    /\ a' = Tail(a)
    /\ UNCHANGED <<spn, sealed, reused, cars, dials, won, cur, lost, rcur, box, got, rpn, rres, rsent, udp, opened, faults, sdone>>
    /\ UNCHANGED sv

\* Done on the ack past the last record.
SDone ==
    /\ ~sdone /\ una = N + 1
    /\ sdone' = TRUE
    /\ UNCHANGED <<spn, sealed, reused, snd, una, ep, cars, dials, won, cur, lost, rcur, box, a, got, rpn, rres, rsent, udp, opened, faults>>
    /\ UNCHANGED sv

Finished ==
    /\ sdone /\ spare = 0
    /\ UNCHANGED vars

Next ==
    \/ Race \/ Send \/ RelayRead \/ Break \/ Recv \/ AckNow \/ SAck \/ SDone \/ Finished
    \/ Measure \/ SpareDial \/ SpareUp \/ SpareFail \/ SpareDrop \/ Takeover \/ DrainEnd \/ DrainBreak
    \/ \E i \in Slots : Up(i) \/ Cancel(i)

\* A spare dial ends within its bound (SpareFail fair: up or failed); a
\* drained carrier is read to its end and closed (DrainEnd); a spare
\* nothing will take is closed (SpareDrop). Takeover is not fair: the
\* relay may never answer, the TCP carrier then carries the share.
Spec == Init /\ [][Next]_vars
    /\ WF_vars(Race) /\ WF_vars(\E i \in Slots : Up(i)) /\ WF_vars(\E i \in Slots : Cancel(i))
    /\ WF_vars(Send) /\ WF_vars(RelayRead) /\ WF_vars(Recv) /\ WF_vars(AckNow)
    /\ WF_vars(SAck) /\ WF_vars(SDone)
    /\ WF_vars(SpareFail) /\ WF_vars(SpareDrop) /\ WF_vars(DrainEnd)

----------------------------------------------------------------------------
\* Invariants.

\* No loss, no duplicate, no reorder: the receiver delivered exactly 1..n.
InOrder == \A i \in 1..Len(got) : got[i] = i

\* pn never resets: no two records sealed under one nonce.
NonceUnique == ~reused

\* Done only when every record was delivered.
DoneTrue == sdone => Len(got) = N

\* The relay holds the sender's carrier: never one the sender does not use
\* while the sender has one up.
OneCarrier == cur # 0 => rcur = cur /\ Cardinality({s \in Slots : cars[s].st = "open"}) = 1

\* A switch with no break loses, duplicates or reorders nothing on the
\* hop: the relay reads 1, 2, ... once each (the record layer never had
\* to heal it).
SwitchKept == faults = 0 => \A i \in 1..Len(rseq) : rseq[i] = i

\* A spare QUIC dial never holds the HTTPS stream of a race: the TCP side
\* comes up whenever it is due (the UDP-blocked fallback is not delayed).
FallbackFree == \A i \in RaceSlots :
    (cars[i].k = "tcp" /\ cars[i].st = "dialing" /\ won = 0) => ENABLED Up(i)

\* Every share completes, whatever broke and whether UDP passes, and the
\* drain never strands it.
Completes == <>sdone

\* No orphan leg: in the end the only connection left is the carrier (a
\* spare, a drained or a losing carrier all closed).
NoOrphan == <>[](\A s \in Slots : cars[s].st \in {"open", "up", "dialing"} => s = cur)

\* Witnesses (non-vacuity): TLC must find each state.
WitnessSwitched == ~(sdone /\ opened = Kinds)
WitnessBlockedDone == ~(sdone /\ udp)
WitnessQuicDone == ~(sdone /\ ~udp /\ cur # 0 /\ cars[cur].k = "quic" /\ faults = 0)
WitnessResent == ~(sdone /\ ep >= 2 /\ faults = MaxFaults)
WitnessTakenOver == ~(sdone /\ faults = 0 /\ took > 0 /\ cur # 0 /\ cars[cur].k = "quic")
WitnessRetried == ~(took > 0 /\ tries >= 2 /\ faults = 0)
WitnessDrainedInFlight == ~(drain # 0 /\ cars[drain].q # <<>>)

\* Select: at most one migration a leg, never back to TCP
\* on purpose.
OneMigration == Select => took <= 1
NeverBack == ~back

\* Select witnesses: a clean path done on TCP with UDP open; a migrated one
\* done on QUIC with no break; a failed QUIC dial done on TCP.
WitnessSelectClean == ~(Select /\ sdone /\ ~udp /\ ~bad /\ took = 0)
WitnessSelectMigrated == ~(Select /\ sdone /\ took = 1 /\ faults = 0 /\ cur # 0 /\ cars[cur].k = "quic")
WitnessSelectFailStays == ~(Select /\ sdone /\ bad /\ tries > 0 /\ took = 0 /\ faults = 0 /\ cur # 0 /\ cars[cur].k = "tcp")
=============================================================================

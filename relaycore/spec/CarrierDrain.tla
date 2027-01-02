---------------------------- MODULE CarrierDrain ----------------------------
(***************************************************************************)
(* A QUIC session's takeover of a share party's TCP carrier to the relay  *)
(* (core/anonshare client.go drain, serve.go serveUp; README              *)
(* "CarrierDrain.tla"). A raw mailbox consumer has no record layer: a     *)
(* frame the switch drops is gone. So the party drains the old carrier    *)
(* (HTTP/2's GOAWAY, RFC 9113 section 6.8, as one frame): it writes       *)
(* nothing more there after its DRAIN notice; the relay reads the old     *)
(* carrier up to DRAIN, finishes the frame it is writing and closes it    *)
(* (TLS close_notify, then FIN: every frame before it arrives); the party *)
(* reads the old carrier to that end, and only then opens the new one,    *)
(* which the relay serves from its box where the old left off. Both      *)
(* directions are modelled; each carrier is a reliable FIFO until closed. *)
(* The party's reader keeps what its consumer has not taken (backlog:     *)
(* the consumer may wait in a Send for the new carrier), and the share    *)
(* can end while it drains: the relay's last frame down is the peer's    *)
(* CLOSE, after which it writes END and refuses a new carrier (the box is *)
(* freed); what the backlog holds then still reaches the consumer.       *)
(* Relay-driven drain: the party asks for the                            *)
(* new carrier while the old one flows both ways (it never waits for the  *)
(* answer with no carrier to write on: NoStall; mutant "drain-first",     *)
(* the code before, drained the old carrier first and then waited for a   *)
(* late or lost answer: a 5 s stall). The relay, taking the request,      *)
(* answers and goes on serving the old carrier both ways; the party, on   *)
(* the answer, writes its DRAIN up as the old carrier's last frame; the   *)
(* relay reads the old carrier to it, closes it after the frame it is     *)
(* writing and only then serves the new one. (Stopping the old carrier's  *)
(* writes at the request deadlocked two parties taking over at once: each *)
(* relay reader waited for room in a box only the other's stopped writer  *)
(* drained; the box's room is not modelled, TestCarrierFaults caught it.) *)
(* A request whose session dies before the party read the answer leaves   *)
(* the old carrier as it was. A relay that ends the old carrier when it   *)
(* takes the request (mutant "no-wait": a relay without relay-driven      *)
(* drain) loses what was on it.                                           *)
(* The new carrier may break under a Send (the party's Send then waits    *)
(* for the next carrier, holding its consumer: a Conn reads in the same   *)
(* goroutine that sends); the party reopens at once, before its consumer  *)
(* took the backlog (mutant "backlog-first": the reader handed the        *)
(* backlog over before it watched the new carrier, so the reopen waited   *)
(* on a consumer waiting on the reopen: a held share hung). The party's   *)
(* last frame up is its CLOSE; a break under it loses it, and the Send    *)
(* writes it again on the next carrier (mutant "close-lost": the Send     *)
(* returned at the reopen as for a record, which the Conn resends, and    *)
(* nothing resent the CLOSE: the relay never ended the share).            *)
(* Carrier 3 is taken over in turn (a spare comes up after the reopen;    *)
(* its new carrier takes slot 2 again): it is drained while the reader    *)
(* may still hand the backlog over before it reads carrier 3, the         *)
(* consumer waiting in a Send for the next carrier; the reader then reads *)
(* carrier 3 to its end into the backlog (mutant "backlog-blocks": it     *)
(* went on waiting for the consumer, which waited for the carrier only    *)
(* that read brings: TestCarrierFaults quic/Sw/mid hung).                 *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS
    N,      \* frames each way
    Mutant  \* "none" | "kill" | "no-wait" | "drop-backlog" | "drain-first" | "backlog-first" | "close-lost" | "backlog-blocks"

VARIABLES
    up,     \* up[c]: the party's frames on carrier c to the relay (numbers; 0: DRAIN; N+1: its CLOSE)
    down,   \* down[c]: the relay's frames on carrier c to the party (numbers; 0: its close; N+1: END)
    cs,     \* the party's next frame to write (N+1: its CLOSE; N+2: none)
    rs,     \* the relay's next frame to write
    back,   \* the frames the party read and its consumer has not taken yet, in order
    pgot,   \* the frames the party delivered to its consumer, in order
    rgot,   \* the frames the relay took into the box, in order
    pw,     \* the carrier the party writes on (0: none, waiting for the new)
    pr,     \* the carrier the party reads
    rh,     \* the carrier the relay holds for the end (0: none)
    old,    \* the old (TCP) carrier: "open" | "draining" | "closed" | "dead"
    new,    \* the new (QUIC) carrier: "none" | "asked" (its request out) | "accepted" (the relay took it,
            \* its answer on the way) | "answered" (the party read it) | "refused" | "died" (its session
            \* died before the party read the answer) | "broke" (it broke under a Send) | "reopened" (carrier 3 replaced it) |
            \* "redrained" (carrier 3 drained in turn, its new carrier in slot 2)
    pend,   \* the party's mailbox ended: END read, or the new carrier refused
    cend,   \* the consumer saw the end (Recv's error)
    fly,    \* ghost: frames were on the old carrier, either way, at the takeover
    sw,     \* the party's Send waits for the next carrier after a break: its consumer takes nothing
    cl,     \* the party's CLOSE: "no" | "lost" (a break took it, its Send waits) | "taken" (the relay read it)
    lc      \* ghost: a break lost the party's CLOSE

vars == <<up, down, cs, rs, back, pgot, rgot, pw, pr, rh, old, new, pend, cend, fly, sw, cl, lc>>

TypeOK ==
    /\ up \in Seq(0..N+1) \X Seq(0..N+1) \X Seq(0..N+1) /\ down \in Seq(0..N+1) \X Seq(0..N+1) \X Seq(0..N+1)
    /\ cs \in 1..N+2 /\ rs \in 1..N+2 /\ cl \in {"no", "lost", "taken"} /\ lc \in BOOLEAN
    /\ back \in Seq(1..N) /\ pgot \in Seq(1..N) /\ rgot \in Seq(1..N)
    /\ pend \in BOOLEAN /\ cend \in BOOLEAN
    /\ pw \in 0..3 /\ pr \in 1..3 /\ rh \in 0..3
    /\ old \in {"open", "draining", "closed", "dead"} /\ new \in {"none", "asked", "accepted", "answered", "refused", "died", "broke", "reopened", "redrained"}
    /\ fly \in BOOLEAN /\ sw \in BOOLEAN

Init ==
    /\ up = <<<<>>, <<>>, <<>>>> /\ down = <<<<>>, <<>>, <<>>>>
    /\ cs = 1 /\ rs = 1 /\ back = <<>> /\ pgot = <<>> /\ rgot = <<>>
    /\ pend = FALSE /\ cend = FALSE
    /\ pw = 1 /\ pr = 1 /\ rh = 1 /\ old = "open" /\ new = "none"
    /\ fly = FALSE /\ sw = FALSE /\ cl = "no" /\ lc = FALSE

\* PSend: the party writes its next frame on its carrier, its CLOSE last.
PSend ==
    /\ pw /= 0 /\ cs <= N+1
    /\ up' = [up EXCEPT ![pw] = Append(@, cs)]
    /\ cs' = cs + 1
    /\ UNCHANGED <<down, rs, back, pgot, rgot, pw, pr, rh, old, new, pend, cend, fly, sw, cl, lc>>

\* RSend: the relay writes the box's next frame on the carrier it holds.
RSend ==
    /\ rh /= 0 /\ rs <= N
    /\ (rh = 1 => old \in {"open", "draining"})
    /\ down' = [down EXCEPT ![rh] = Append(@, rs)]
    /\ rs' = rs + 1
    /\ UNCHANGED <<up, cs, back, pgot, rgot, pw, pr, rh, old, new, pend, cend, fly, sw, cl, lc>>

\* REnd: the box ended (the relay took its last frame down, the peer's
\* CLOSE, and freed the box): END on the carrier it holds (serveDown's
\* take answers the end), once.
REnd ==
    /\ rh /= 0 /\ rs = N+1
    /\ (rh = 1 => old \in {"open", "draining"})
    /\ down' = [down EXCEPT ![rh] = Append(@, N+1)]
    /\ rs' = N+2
    /\ UNCHANGED <<up, cs, back, pgot, rgot, pw, pr, rh, old, new, pend, cend, fly, sw, cl, lc>>

\* Takeover (mutant drain-first only, the code before): the QUIC spare is
\* up; the party drains the old carrier before it asks for the new one.
Takeover ==
    /\ Mutant = "drain-first" /\ old = "open" /\ pw = 1 /\ new = "none"
    /\ pw' = 0
    /\ fly' = (up[1] /= <<>> \/ down[1] /= <<>>)
    /\ old' = "draining" /\ up' = [up EXCEPT ![1] = Append(@, 0)]
    /\ UNCHANGED <<down, pr, rh, cs, rs, back, pgot, rgot, new, pend, cend, sw, cl, lc>>

\* RRead: the relay reads the next frame off a carrier it serves (the new
\* one only once the old one is closed). DRAIN on the old: it closes it
\* after the frames it wrote (0) and serves the new carrier it took.
RRead(c) ==
    /\ up[c] /= <<>>
    /\ (c = 1 => old \in {"open", "draining"})
    /\ (c = 2 => rh = 2) /\ (c = 3 => rh = 3)
    /\ LET f == Head(up[c]) IN
       CASE f = 0 /\ c = 3 -> /\ rh' = 2 /\ down' = [down EXCEPT ![3] = Append(@, 0)]
                     /\ UNCHANGED <<rgot, cl, old>>
         [] f = 0 -> /\ old' = "closed"
                     /\ rh' = IF new \in {"accepted", "answered"} THEN 2 ELSE IF rh = 1 THEN 0 ELSE rh
                     /\ down' = [down EXCEPT ![1] = Append(@, 0)]
                     /\ UNCHANGED <<rgot, cl>>
         [] f = N+1 -> /\ cl' = "taken" /\ UNCHANGED <<rgot, old, rh, down>>
         [] OTHER -> /\ rgot' = Append(rgot, f)
                     /\ UNCHANGED <<old, rh, down, cl>>
    /\ up' = [up EXCEPT ![c] = Tail(@)]
    /\ UNCHANGED <<cs, rs, back, pgot, pw, pr, new, pend, cend, fly, sw, lc>>

\* PRead: the party reads the next frame off the carrier it reads into
\* what its consumer takes (back); the old one's close moves it to the new
\* one, where the party then writes; END ends the mailbox (run returns).
\* On carrier 3 the reader hands the backlog over first (read's
\* deliverBacklog), unless carrier 3 was drained meanwhile (mutant
\* backlog-blocks: even then).
PRead ==
    /\ down[pr] /= <<>> /\ ~pend
    /\ pr = 3 => (back = <<>> \/ (new = "redrained" /\ Mutant /= "backlog-blocks"))
    /\ LET f == Head(down[pr]) IN
       CASE f = 0 -> /\ pr' = 2 /\ UNCHANGED <<back, pend>>
                     /\ pw' = IF pw = 0 /\ new \in {"answered", "redrained"} THEN 2 ELSE pw
         [] f = N+1 -> /\ pend' = TRUE /\ UNCHANGED <<back, pr, pw>>
         [] OTHER -> /\ back' = Append(back, f) /\ UNCHANGED <<pr, pend, pw>>
    /\ down' = [down EXCEPT ![pr] = Tail(@)]
    /\ UNCHANGED <<up, cs, rs, pgot, rgot, rh, old, new, cend, fly, sw, cl, lc>>

\* Deliver: the consumer takes the next frame read (Recv). Mutant
\* drop-backlog: once the mailbox ended, what the reader kept is gone
\* (run closed the frames channel without it: the code before).
Deliver ==
    /\ back /= <<>> /\ ~sw
    /\ ~(pw = 0 /\ cs <= N+1 /\ new = "redrained" /\ ~pend) \* its Send waits for carrier 3's successor (the end returns it)
    /\ ~(pend /\ Mutant = "drop-backlog")
    /\ pgot' = Append(pgot, Head(back)) /\ back' = Tail(back)
    /\ UNCHANGED <<up, down, cs, rs, rgot, pw, pr, rh, old, new, pend, cend, fly, sw, cl, lc>>

\* ConsumerEnd: the consumer sees the mailbox's end once it took every
\* frame read before it (Recv's error after the frames channel).
ConsumerEnd ==
    /\ pend /\ ~cend
    /\ back = <<>> \/ Mutant = "drop-backlog"
    /\ cend' = TRUE
    /\ UNCHANGED <<up, down, cs, rs, back, pgot, rgot, pw, pr, rh, old, new, pend, fly, sw, cl, lc>>

\* NewAsk: the party sends the new carrier's request on the spare while
\* the old carrier flows (mutant drain-first: once it read the drained old
\* carrier to its end).
NewAsk ==
    /\ new = "none" /\ ~pend
    /\ IF Mutant = "drain-first" THEN old /= "open" /\ pr = 2 ELSE old = "open" /\ pw = 1
    /\ new' = "asked"
    /\ UNCHANGED <<up, down, cs, rs, back, pgot, rgot, pw, pr, rh, old, pend, cend, fly, sw, cl, lc>>

\* Accept: the relay takes the request, at any later time, and answers;
\* it serves the old carrier both ways until the party's DRAIN, and the
\* new one once the old one is closed (RRead). A box that ended refuses it: the
\* party keeps the old carrier, END comes there (mutant drain-first: the
\* old is gone, the mailbox ends). Mutant no-wait: the relay ends the old
\* carrier at once, what was on it lost.
Accept ==
    /\ new = "asked"
    /\ IF rs > N
         THEN /\ new' = "refused"
              /\ IF old = "open" THEN UNCHANGED <<pend, pr>> ELSE pend' = TRUE /\ pr' = 2
              /\ UNCHANGED <<rh, old, up, down>>
         ELSE /\ new' = "accepted" /\ UNCHANGED <<pend, pr>>
              /\ IF Mutant = "no-wait" /\ old = "open"
                   THEN /\ old' = "dead" /\ up' = [up EXCEPT ![1] = <<>>] /\ down' = [down EXCEPT ![1] = <<>>]
                        /\ rh' = 2
                   ELSE /\ rh' = IF old = "closed" THEN 2 ELSE rh
                        /\ UNCHANGED <<old, up, down>>
    /\ UNCHANGED <<cs, rs, back, pgot, rgot, pw, cend, fly, sw, cl, lc>>

\* PAnswer: the party reads the answer: DRAIN up as the old carrier's last
\* frame; it writes on the new one once it read the old one to its end
\* (PRead). Mutant kill: the old carrier is closed at once, what was on it
\* either way lost.
PAnswer ==
    /\ new = "accepted"
    /\ new' = "answered"
    /\ CASE old = "open" /\ Mutant = "kill" ->
              /\ old' = "dead" /\ up' = [up EXCEPT ![1] = <<>>] /\ down' = [down EXCEPT ![1] = <<>>]
              /\ pw' = 2 /\ pr' = 2 /\ rh' = 2 /\ fly' = (up[1] /= <<>> \/ down[1] /= <<>>)
      [] old = "open" ->
              /\ old' = "draining" /\ up' = [up EXCEPT ![1] = Append(@, 0)] /\ pw' = 0
              /\ fly' = (up[1] /= <<>> \/ down[1] /= <<>>)
              /\ UNCHANGED <<down, pr, rh>>
      [] old = "dead" -> /\ pw' = 2 /\ pr' = 2 /\ UNCHANGED <<old, up, down, rh, fly>>
      [] OTHER -> /\ pw' = IF pr = 2 THEN 2 ELSE pw /\ UNCHANGED <<old, up, down, pr, rh, fly>>
    /\ UNCHANGED <<cs, rs, back, pgot, rgot, pend, cend, sw, cl, lc>>

\* Die: the request's session dies before the party read the answer (a
\* lost answer, a QUIC path gone): the party and the relay keep the old
\* carrier as it was.
Die ==
    /\ new \in {"asked", "accepted"} /\ old = "open"
    /\ new' = "died"
    /\ UNCHANGED <<up, down, cs, rs, back, pgot, rgot, pw, pr, rh, old, pend, cend, fly, sw, cl, lc>>

\* Break: the new carrier breaks under the party's Send (a QUIC path cut,
\* a write error), both ends see it; nothing was on it (what a break loses
\* the Conn resends: AnonAck.tla). The Send waits for the next carrier,
\* and its consumer (the same goroutine in a Conn) takes nothing meanwhile.
Break ==
    /\ new = "answered" /\ pw = 2 /\ rh = 2 /\ cs <= N /\ ~pend
    /\ up[2] = <<>> /\ down[2] = <<>>
    /\ new' = "broke" /\ pw' = 0 /\ rh' = 0 /\ sw' = TRUE
    /\ UNCHANGED <<up, down, cs, rs, back, pgot, rgot, pr, old, pend, cend, fly, cl, lc>>

\* BreakClose: the new carrier breaks under the party's CLOSE (written,
\* not read by the relay): lost with it. The Send waits for the next
\* carrier as Break's.
BreakClose ==
    /\ new = "answered" /\ pw = 2 /\ rh = 2 /\ cs = N+2 /\ ~pend
    /\ up[2] = <<N+1>> /\ down[2] = <<>>
    /\ new' = "broke" /\ pw' = 0 /\ rh' = 0 /\ sw' = TRUE /\ cl' = "lost" /\ lc' = TRUE
    /\ up' = [up EXCEPT ![2] = <<>>]
    /\ UNCHANGED <<down, cs, rs, back, pgot, rgot, pr, old, pend, cend, fly>>

\* Reopen: the party's reader sees the break and opens carrier 3, which the
\* relay serves from its box (or refuses: the box ended); the Send goes on
\* there. What the backlog holds is still delivered first (read hands it
\* over before carrier 3's frames). Mutant backlog-first: the reader hands
\* the backlog over before it watches the carrier, so it sees the break
\* only once the consumer took it all. A CLOSE the break lost is written
\* again on carrier 3 (mutant close-lost: not).
Reopen ==
    /\ new = "broke"
    /\ back = <<>> \/ Mutant /= "backlog-first"
    /\ new' = "reopened" /\ sw' = FALSE /\ pr' = 3
    /\ IF rs > N
         THEN /\ pend' = TRUE /\ UNCHANGED <<pw, rh, up>>
         ELSE /\ pw' = 3 /\ rh' = 3 /\ UNCHANGED pend
              /\ up' = IF cl = "lost" /\ Mutant /= "close-lost" THEN [up EXCEPT ![3] = Append(@, N+1)] ELSE up
    /\ UNCHANGED <<down, cs, rs, back, pgot, rgot, old, cend, fly, cl, lc>>

\* Redrain: a spare's takeover of carrier 3, answered at once (Accept and
\* PAnswer model a late or lost answer): DRAIN up as carrier 3's last
\* frame; the relay reads carrier 3 to it, closes it and serves slot 2
\* (RRead); the party writes there once it read carrier 3 to its end.
Redrain ==
    /\ new = "reopened" /\ pw = 3 /\ rh = 3 /\ rs <= N /\ ~pend
    /\ new' = "redrained" /\ pw' = 0 /\ up' = [up EXCEPT ![3] = Append(@, 0)]
    /\ UNCHANGED <<down, cs, rs, back, pgot, rgot, pr, rh, old, pend, cend, fly, sw, cl, lc>>

Done == Len(pgot) = N /\ Len(rgot) = N

\* Finished: every frame arrived each way, or the consumer saw the end.
Finished == (Done \/ cend) /\ UNCHANGED vars

Next == PSend \/ RSend \/ REnd \/ Takeover \/ RRead(1) \/ RRead(2) \/ RRead(3) \/ PRead \/ Deliver
          \/ ConsumerEnd \/ NewAsk \/ Accept \/ PAnswer \/ Die \/ Break \/ BreakClose \/ Reopen \/ Redrain \/ Finished

\* REnd is not fair: the peer may never close (a receiver waits for the
\* sender's CLOSE, CloseArrives).
Spec == Init /\ [][Next]_vars /\ WF_vars(PSend) /\ WF_vars(RSend) /\ WF_vars(RRead(1))
          /\ WF_vars(RRead(2)) /\ WF_vars(RRead(3)) /\ WF_vars(PRead) /\ WF_vars(Deliver) /\ WF_vars(ConsumerEnd)
          /\ WF_vars(NewAsk) /\ WF_vars(Accept) /\ WF_vars(PAnswer) /\ WF_vars(Reopen)

\* Kept: no frame lost, duplicated or reordered either way, a takeover or
\* not: what each side delivered is 1..n in order.
Kept == /\ \A i \in 1..Len(pgot) : pgot[i] = i
        /\ \A i \in 1..Len(rgot) : rgot[i] = i
\* Whole: the consumer sees the end only after every frame the relay sent
\* down (the last its peer's CLOSE): nothing read is dropped at the end.
Whole == cend => Len(pgot) = N
\* NoStall: the party never waits for the new carrier's answer with no
\* carrier to write on (the old one flows until the answer came).
NoStall == ~(pw = 0 /\ new = "asked")
\* Completes: every frame arrives each way, or the share ended with every
\* frame down delivered.
Completes == <>(Done \/ cend)
\* CloseArrives: the party's CLOSE reaches the relay, unless the share
\* ended first.
CloseArrives == (cs = N+2) ~> (cl = "taken" \/ pend)

\* Witnesses (TLC must violate each).
\* Frames were on the old carrier at the takeover, and every frame arrived.
WitnessDrainedInFlight == ~(Done /\ new = "answered" /\ fly)
\* A share done with no takeover.
WitnessNoTakeover == ~(Done /\ new = "none")
\* The share ended while the reader held frames its consumer had not taken.
WitnessEndedWithBacklog == ~(pend /\ back /= <<>>)
\* Frames arrived both ways while the request waited for its answer.
WitnessAnswerLate == ~(new = "asked" /\ Len(rgot) > 0 /\ Len(pgot) > 0)
\* The request's session died after the relay took it, and every frame
\* arrived on the old carrier.
WitnessResumed == ~(Done /\ new = "died" /\ old = "open" /\ rgot /= <<>>)
\* The new carrier broke under a Send while the reader held frames its
\* consumer had not taken.
WitnessBrokeWithBacklog == ~(new = "broke" /\ back /= <<>>)
\* A break lost the party's CLOSE, and the relay took it after all.
WitnessCloseResent == ~(cl = "taken" /\ lc)
\* carrier 3 drained while the reader still held frames for a consumer
\* waiting in a Send
WitnessRedrainedWithBacklog == ~(new = "redrained" /\ pr = 3 /\ pw = 0 /\ back /= <<>> /\ cs <= N)
=============================================================================

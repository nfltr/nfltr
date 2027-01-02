----------------------------- MODULE ShareGone -----------------------------
(***************************************************************************)
(* A share's end when the other side leaves mid-transfer (the share's end  *)
(* beside ShareEnd.tla's end after the OK). The relay knows a fact: the    *)
(* peer's end has a carrier attached or none (a killed process's carrier  *)
(* is detached once the relay's read of it fails or falls silent: no guess *)
(* from FIN or RST, a killed QUIC carrier sends neither). It tells this    *)
(* side each change on this side's carrier (NOTICE detached / attached),   *)
(* and the current state first on every new carrier. This side owns the   *)
(* policy: once told the peer is detached it starts a timer of N; a        *)
(* re-attach cancels it; at N it ends with "the receiver left" (or the     *)
(* sender, both directions are the same rule). A peer that has not       *)
(* attached a carrier yet (its first still dialling: a browser throttling  *)
(* its reconnects) has not left: nothing is told until it attaches, and    *)
(* the relay's Abandon covers one that never comes. AckWait (no ack progress *)
(* for A > N) stays the backstop for a notice that never came. One side is *)
(* modelled; the other is its mirror.                                      *)
(* Time is ticks; a notice on a live carrier arrives within a tick (N =   *)
(* 20 s against milliseconds), and a timer fires at its time.              *)
(* Code: core/anonshare rendezvous.go (the box's attach count, peerTell),  *)
(* serve.go (serveDown writes the notice), client.go (HTTPMailbox: the     *)
(* timer, ErrReceiverLeft / ErrSenderLeft).                                *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    N,          \* the side's detach timer (ticks)
    A,          \* AckWait (ticks), A > N
    MaxDet,     \* the peer's carrier breaks at most this often (it re-attaches)
    MaxBreaks,  \* this side's own carrier breaks at most this often
    MaxLost,    \* notices lost at most this often (a relay that never wrote one)
    Mutant      \* "none", or a bug put back (spec/README.md)

VARIABLES
    alive,  \* the peer process lives (FALSE: killed, it never re-attaches)
    att,    \* the relay holds a carrier of the peer's end
    was,    \* the peer's end has attached a carrier once (FALSE: its first still dialling)
    dt,     \* ghost: ticks the peer's end has been detached without a break (capped at N)
    ag,     \* the peer end's attach generation (each re-attach adds one)
    told,   \* what the relay last told on this side's current carrier: [s |-> att or det, g |-> ag], or s |-> none (a new carrier)
    inq,    \* the notice in flight to this side: att, det, none
    view,   \* what this side knows of the peer: att, det, unknown (its carrier broke)
    t,      \* this side's detach timer (ticks, capped at N), running while view = det
    aw,     \* AckWait: ticks without ack progress (capped at A)
    side,   \* this side: run, left (ended: the peer left), noacks (AckWait), done
    dets,   \* the peer's carrier breaks so far
    brks,   \* this side's carrier breaks so far
    lost,   \* notices lost so far
    late,   \* ghost: since the peer's detach, this side's carrier broke or a notice was lost
    gap     \* ghost: the ticks the peer's end was detached before its last re-attach

vars == <<alive, att, was, dt, ag, told, inq, view, t, aw, side, dets, brks, lost, late, gap>>

cur == IF att THEN "att" ELSE "det"
now == [s |-> cur, g |-> ag]
unsaid == [s |-> "none", g |-> 0]

\* This side's timer is due: it fires before anything else happens at
\* that instant (a peer step at the same instant is ordered after it:
\* either order is a right answer, the model takes this one).
due == view = "det" /\ t >= N

Init ==
    /\ alive = TRUE /\ att \in BOOLEAN /\ was = att /\ dt = 0 /\ ag = 0
    /\ told = IF att THEN [s |-> "att", g |-> 0] ELSE unsaid
    /\ view = IF att THEN "att" ELSE "unknown"
    /\ inq = "none" /\ t = 0
    /\ aw = 0 /\ side = "run"
    /\ dets = 0 /\ brks = 0 /\ lost = 0 /\ late = FALSE /\ gap = 0

\* --- The peer and the relay's fact. ---

\* The peer's carrier breaks (the peer lives: it re-attaches), or the
\* relay finds a killed peer's carrier gone (its read failed or fell
\* silent).
Detach ==
    /\ side = "run" /\ att /\ ~due
    /\ alive => dets < MaxDet
    /\ att' = FALSE /\ dt' = 0
    \* late: this side will not hear on time (its carrier is down, or a lost
    \* notice left it believing other than the relay last told)
    /\ late' = (told.s # IF inq = "none" THEN view ELSE inq)
    /\ dets' = IF alive THEN dets + 1 ELSE dets
    /\ UNCHANGED <<was, ag, alive, told, inq, view, t, aw, side, brks, lost, gap>>

\* The peer is killed: its carrier stays attached at the relay until
\* the relay finds it gone (Detach).
Kill ==
    /\ side = "run" /\ alive
    /\ alive' = FALSE
    /\ UNCHANGED <<was, ag, att, dt, told, inq, view, t, aw, side, dets, brks, lost, late, gap>>

\* The live peer attaches a new carrier (or its first).
Reattach ==
    /\ side = "run" /\ alive /\ ~att /\ ~due
    /\ att' = TRUE /\ was' = TRUE /\ dt' = 0 /\ gap' = dt /\ ag' = ag + 1
    /\ UNCHANGED <<alive, told, inq, view, t, aw, side, dets, brks, lost, late>>

\* The relay tells this side the peer's state when it differs from
\* what it last told on this carrier (the first on a new carrier); a
\* re-attach since the last tell is told even when the end is detached
\* again (attached, then detached: a quick break never hides one;
\* mutant coalesce: the state alone is compared). Nothing before the
\* peer's first carrier (mutant never-attached: told detached).
Tell ==
    /\ side = "run" /\ inq = "none" /\ told # now
    /\ was \/ Mutant = "never-attached"
    /\ IF told # unsaid /\ told.g # ag /\ ~att /\ Mutant # "coalesce"
       THEN inq' = "att" /\ told' = [s |-> "att", g |-> ag]
       ELSE IF told # unsaid /\ told.s = cur /\ Mutant = "coalesce"
            THEN inq' = "none" /\ told' = now
            ELSE inq' = cur /\ told' = now
    /\ UNCHANGED <<was, ag, alive, att, dt, view, t, aw, side, dets, brks, lost, late, gap>>

\* --- This side. ---

\* A notice arrives: detached starts the timer, attached cancels it
\* (mutant no-cancel: the timer runs on after a re-attach).
Deliver ==
    /\ side = "run" /\ inq # "none"
    /\ inq' = "none"
    /\ IF inq = "att" /\ Mutant = "no-cancel"
       THEN UNCHANGED <<view, t>>
       ELSE /\ view' = inq
            /\ t' = IF inq = "det" /\ view = "det" THEN t ELSE 0
    /\ UNCHANGED <<was, ag, alive, att, dt, told, aw, side, dets, brks, lost, late, gap>>

\* This side's carrier breaks: what it knew of the peer goes with it
\* (the timer stops), and the relay tells the state again on the next.
OwnBreak ==
    /\ side = "run" /\ brks < MaxBreaks
    /\ brks' = brks + 1 /\ told' = unsaid /\ inq' = "none"
    /\ view' = "unknown" /\ t' = 0 /\ late' = TRUE
    /\ UNCHANGED <<was, ag, alive, att, dt, aw, side, dets, lost, gap>>

\* A detached notice is lost and not told again (no live carrier loses
\* one: the carrier is ordered and reliable, and its break is OwnBreak,
\* which forgets the peer's state; this is a relay that never wrote
\* it); AckWait covers it. An attached notice is never lost alone: a
\* carrier that loses it breaks (OwnBreak).
LoseNotice ==
    /\ side = "run" /\ inq = "det" /\ lost < MaxLost
    /\ inq' = "none" /\ lost' = lost + 1 /\ late' = TRUE
    /\ UNCHANGED <<was, ag, alive, att, dt, told, view, t, aw, side, dets, brks, gap>>

\* The peer's ack moves forward (it is there to send it).
Progress ==
    /\ side = "run" /\ alive /\ att /\ aw > 0
    /\ aw' = 0
    /\ UNCHANGED <<was, ag, alive, att, dt, told, inq, view, t, side, dets, brks, lost, late, gap>>

\* The transfer completes (the peer is there to answer).
Complete ==
    /\ side = "run" /\ alive /\ att
    /\ side' = "done"
    /\ UNCHANGED <<was, ag, alive, att, dt, told, inq, view, t, aw, dets, brks, lost, late, gap>>

\* The timer fires: the peer left.
PeerLeft ==
    /\ side = "run" /\ view = "det" /\ t >= N
    /\ side' = "left"
    /\ UNCHANGED <<was, ag, alive, att, dt, told, inq, view, t, aw, dets, brks, lost, late, gap>>

\* AckWait fires: the backstop (mutant no-fallback: none).
AckWaitEnd ==
    /\ side = "run" /\ aw >= A /\ Mutant # "no-fallback"
    /\ side' = "noacks"
    /\ UNCHANGED <<was, ag, alive, att, dt, told, inq, view, t, aw, dets, brks, lost, late, gap>>

\* A tick: notices on a live carrier arrived (none in flight or untold),
\* and timers fire at their time (none due).
Tick ==
    /\ side = "run"
    /\ inq = "none" /\ told \in {unsaid, now}
    /\ ~due
    /\ aw < A \/ Mutant = "no-fallback"
    /\ dt' = IF att THEN dt ELSE IF dt < N THEN dt + 1 ELSE N
    /\ t' = IF view = "det" /\ t < N THEN t + 1 ELSE t
    /\ aw' = IF aw < A THEN aw + 1 ELSE A
    /\ UNCHANGED <<was, ag, alive, att, told, inq, view, side, dets, brks, lost, late, gap>>

Env == Detach \/ Kill \/ Reattach \/ OwnBreak \/ LoseNotice \/ Progress \/ Complete
Sys == Tell \/ Deliver \/ PeerLeft \/ AckWaitEnd \/ Tick
Next == Env \/ Sys

\* The relay's and this side's steps and time are weakly fair, and the
\* relay finds a killed peer's carrier gone; the peer and the network
\* never are.
Spec == Init /\ [][Next]_vars
    /\ WF_vars(Tell) /\ WF_vars(Deliver) /\ WF_vars(PeerLeft) /\ WF_vars(AckWaitEnd) /\ WF_vars(Tick)
    /\ WF_vars(Detach /\ ~alive)

-----------------------------------------------------------------------------
TypeOK ==
    /\ alive \in BOOLEAN /\ att \in BOOLEAN /\ was \in BOOLEAN /\ dt \in 0..N /\ ag \in 0..MaxDet + 1
    /\ told \in {unsaid} \cup [s : {"att", "det"}, g : 0..MaxDet + 1] /\ inq \in {"att", "det", "none"}
    /\ view \in {"att", "det", "unknown"} /\ t \in 0..N /\ aw \in 0..A
    /\ side \in {"run", "left", "noacks", "done"}
    /\ dets \in 0..MaxDet /\ brks \in 0..MaxBreaks /\ lost \in 0..MaxLost
    /\ late \in BOOLEAN /\ gap \in 0..N

\* A re-attach before N never ends the share: "left" only while the
\* peer's end has been detached N, after it attached once (a peer whose
\* first carrier is late has not left).
LeftOnlyGone == side = "left" => was /\ ~att /\ dt >= N

\* The bound: N past the relay's detach (unless this side's carrier
\* broke or a notice was lost since), this side has ended.
GoneByN == side = "run" /\ was /\ ~att /\ dt >= N /\ ~late => view = "det" /\ t >= N

\* A killed peer ends this side: by N, or by AckWait if the notice is lost.
KilledEnds == [](~alive => <>(side # "run"))

\* Witnesses (TLC must violate each: the case is reachable).
WitnessLeft == ~(side = "left" /\ ~alive)
WitnessReattachDone == ~(side = "done" /\ gap = N - 1)
WitnessBackstop == ~(side = "noacks" /\ ~alive /\ lost > 0)
WitnessLateFirstDone == ~(side = "done" /\ ag = 1 /\ dets = 0 /\ gap = N)
=============================================================================

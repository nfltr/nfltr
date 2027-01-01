---------------------------- MODULE ShareDuplex ----------------------------
(***************************************************************************)
(* How a share ends, both directions at once. ShareCore.tla and           *)
(* ShareEnd.tla carry data one way; here both sides send data records and *)
(* acks over one ordered carrier each way (through the relay), so an ack  *)
(* waits behind its sender's own data, as on the wire: every record       *)
(* carries the cumulative ack, and a CUMACK is queued behind the records  *)
(* written before it. Each side ends with exactly one verdict:            *)
(*   complete   its records all acked, the peer's all delivered, the      *)
(*              peer's END read, its own END written;                      *)
(*   noacks     AckWait: records held and no progress for A;              *)
(*   silent     the silence bound: no progress for A + Q while waiting;   *)
(*   left       the relay told it the peer detached and N passed;         *)
(*   abandoned  the relay closed the share (an end detached for Ab).      *)
(* Progress (what restarts AckWait and the silence bound) is only         *)
(* authenticated new-record progress: a peer record delivered in order,   *)
(* an ack moving forward, or a keepalive reporting at least one more      *)
(* quantum (16 KiB) of this side's record in flight and no more than was  *)
(* sent of it. A duplicate, a CUMACK that moves nothing and raw bytes are *)
(* not progress. A data record is RU quanta: the reader takes it one      *)
(* quantum at a time (a slow leg) and sends a keepalive per quantum.      *)
(* Time is ticks; a side's own steps and control records take no time;    *)
(* a timer fires at its time, before the next tick.                       *)
(* The carrier is ordered and reliable (TCP, a QUIC stream, a WebSocket): *)
(* it loses only by breaking, and one session uses one carrier each way   *)
(* (Conn.MaxStreams is 1), so nothing reorders. A break loses what is in  *)
(* flight both ways; on the re-attach both sides resend from what the     *)
(* other confirmed (RESUME), the END again too.                           *)
(* Progressing (FALSE: faults): every leg with a record to move moves a   *)
(* quantum each tick, every carrier break heals within the tick, no side  *)
(* dies or stalls; TRUE checks that such a share never ends by a timer    *)
(* and ends complete.                                                      *)
(* Code: core/anonshare owner.go (tick, open, data, keepalive), conn.go,  *)
(* client.go (peerNotice, PeerLeftAfter), rendezvous.go (Abandon).        *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS
    D,           \* data records each side sends
    RU,          \* quanta per data record
    A,           \* AckWait (ticks)
    Q,           \* the quiet wait: the silence bound is A + Q
    N,           \* PeerLeftAfter (ticks)
    Ab,          \* the relay's Abandon (ticks), Ab > N
    Cap,         \* records in flight per direction at most
    MaxBreaks,   \* carrier breaks at most
    Progressing, \* TRUE: a progressing transfer (see above); FALSE: faults
    Faults,      \* the faults: a subset of {"kill", "stall"} (breaks: MaxBreaks)
    Mutant       \* "none", or a bug put back (spec/README.md)

Side == {"s", "r"}
peer(x) == IF x = "s" THEN "r" ELSE "s"
Sil == A + Q
Ended == {"complete", "noacks", "silent", "left", "abandoned"}

\* A record on the carrier: <<kind, dseq, ack, quanta>>; kind "d" data,
\* "k" CUMACK (quanta > 0: a keepalive), "e" END. ack: the peer records
\* the writer had delivered (cumulative).
VARIABLES
    ch,     \* ch[x]: the records x wrote toward its peer, in order
    part,   \* part[x]: quanta of ch[x]'s head data record the peer read
    out,    \* out[x]: x's data records written (resent from conf after a break)
    conf,   \* conf[x]: x's records the peer acked, as x knows
    got,    \* got[x]: the peer's records delivered in order at x
    keepN,  \* keepN[x]: quanta the last keepalive x accepted reported
    ctl,    \* ctl[x]: x owes a CUMACK (its one control slot; sealed with the ack and quanta of then)
    w,      \* w[x]: ticks since x's progress (AckWait, the silence bound)
    endS,   \* endS[x]: x's END is written (and not lost since)
    endG,   \* endG[x]: x read the peer's END
    st,     \* st[x]: run, or x's verdict
    alive,  \* alive[x]: x's process lives
    stall,  \* stall[x]: x's app stopped reading (its Conn still writes CUMACKs)
    att,    \* att[x]: the relay holds a carrier of x's end
    was,    \* was[x]: x's end attached a carrier once
    dt,     \* dt[x]: ticks x's end has been detached since it attached once
    view,   \* view[x]: what x was told of its peer: att, det, unk
    inq,    \* inq[x]: the notice in flight to x: none, att, det
    t,      \* t[x]: x's detach timer (runs while view[x] = det)
    brks,   \* carrier breaks so far
    moved,  \* ghost: moved[x]: ch[x]'s head moved since the last tick
    g,      \* ghost: g[x]: ticks since x's progress by the rule above
    hb      \* ghost: ticks s waited for its last ack after r had all its records

vars == <<ch, part, out, conf, got, keepN, ctl, w, endS, endG, st, alive, stall,
          att, was, dt, view, inq, t, brks, moved, g, hb>>

held(x) == conf[x] < D
waiting(x) == st[x] = "run"
due(x) == st[x] = "run" /\ alive[x] /\
          ((held(x) /\ w[x] >= A) \/ w[x] >= Sil \/ (view[x] = "det" /\ t[x] >= N))
abandonDue == \E x \in Side : ~att[x] /\ was[x] /\ dt[x] >= Ab /\ \E y \in Side : st[y] = "run"

Init ==
    /\ ch = [x \in Side |-> <<>>] /\ part = [x \in Side |-> 0]
    /\ out = [x \in Side |-> 0] /\ conf = [x \in Side |-> 0] /\ got = [x \in Side |-> 0]
    /\ keepN = [x \in Side |-> 0] /\ ctl = [x \in Side |-> FALSE] /\ w = [x \in Side |-> 0]
    /\ endS = [x \in Side |-> FALSE] /\ endG = [x \in Side |-> FALSE]
    /\ st = [x \in Side |-> "run"] /\ alive = [x \in Side |-> TRUE]
    /\ stall = [x \in Side |-> FALSE]
    \* one end attached; the other attached too, or its first still dialling
    /\ att \in {f \in [Side -> BOOLEAN] : \E x \in Side : f[x]}
    /\ was = att /\ dt = [x \in Side |-> 0]
    /\ view = [x \in Side |-> IF att[peer(x)] THEN "att" ELSE "unk"]
    /\ inq = [x \in Side |-> "none"] /\ t = [x \in Side |-> 0]
    /\ brks = 0 /\ moved = [x \in Side |-> FALSE]
    /\ g = [x \in Side |-> 0] /\ hb = 0

\* --- A side's writes (no time). ---

\* x writes its next data record (carrying its ack).
Write(x) ==
    /\ st[x] = "run" /\ alive[x] /\ out[x] < D /\ Len(ch[x]) < Cap
    /\ ch' = [ch EXCEPT ![x] = Append(@, <<"d", out[x] + 1, got[x], 0>>)]
    /\ out' = [out EXCEPT ![x] = @ + 1]
    /\ UNCHANGED <<part, conf, got, keepN, ctl, w, endS, endG, st, alive, stall, att, was, dt, view, inq, t, brks, moved, g, hb>>

\* x's END (CLOSE done) once every record of its is acked (Flush); written
\* again after a break lost it, also by a side that already completed
\* (the mailbox resends its CLOSE until the relay ends).
WriteEnd(x) ==
    /\ st[x] \in {"run", "complete"} /\ alive[x] /\ conf[x] = D /\ ~endS[x] /\ Len(ch[x]) < Cap
    /\ ch' = [ch EXCEPT ![x] = Append(@, <<"e", 0, got[x], 0>>)]
    /\ endS' = [endS EXCEPT ![x] = TRUE]
    /\ UNCHANGED <<part, out, conf, got, keepN, ctl, w, endG, st, alive, stall, att, was, dt, view, inq, t, brks, moved, g, hb>>

\* x reports complete: every record of its acked and its END written, the
\* peer's all delivered and its END read (mutant complete-no-final-ack:
\* once its records are written, without the ack of the last).
Complete(x) ==
    /\ st[x] = "run" /\ alive[x] /\ got[x] = D /\ endG[x]
    /\ IF Mutant = "complete-no-final-ack" THEN out[x] = D ELSE conf[x] = D /\ endS[x]
    /\ st' = [st EXCEPT ![x] = "complete"]
    /\ UNCHANGED <<ch, part, out, conf, got, keepN, ctl, w, endS, endG, alive, stall, att, was, dt, view, inq, t, brks, moved, g, hb>>

\* --- A side's reads: y takes ch[x]'s head (x = peer(y)). ---

canRead(y) ==
    LET x == peer(y) IN
    /\ st[y] = "run" /\ alive[y] /\ ~stall[y] /\ att[x] /\ att[y] /\ Len(ch[x]) > 0

\* One more quantum of the head data record arrives (a slow leg takes
\* time per quantum); the reader's keepalive reports what it has read of
\* it (CUMACK, queued behind its own records).
ReadQuantum(y) ==
    LET x == peer(y) IN
    /\ canRead(y) /\ Head(ch[x])[1] = "d" /\ part[x] + 1 < RU
    /\ part' = [part EXCEPT ![x] = @ + 1]
    /\ moved' = [moved EXCEPT ![x] = TRUE]
    /\ ctl' = [ctl EXCEPT ![y] = TRUE]
    /\ UNCHANGED <<ch, out, conf, got, keepN, w, endS, endG, st, alive, stall, att, was, dt, view, inq, t, brks, g, hb>>

\* y takes the whole head record: its ack, then its data, keepalive or END.
Deliver(y) ==
    LET x == peer(y)
        m == Head(ch[x])
        fwd == m[3] > conf[y]
        new == m[1] = "d" /\ m[2] = got[y] + 1
        isKeep == m[1] = "k" /\ m[4] > 0 /\ ~fwd /\ held(y)
        keepOK == m[4] >= keepN[y] + 1 /\ m[4] <= RU \* a quantum more, no more than sent
        keep == isKeep /\ (keepOK \/ Mutant = "keep-any")
        real == fwd \/ new \/ keep
        honest == fwd \/ new \/ (isKeep /\ keepOK)
    IN
    /\ canRead(y)
    /\ m[1] = "d" => part[x] + 1 >= RU
    /\ part' = [part EXCEPT ![x] = 0]
    /\ moved' = [moved EXCEPT ![x] = TRUE]
    /\ conf' = [conf EXCEPT ![y] = IF fwd THEN m[3] ELSE @]
    /\ keepN' = [keepN EXCEPT ![y] = IF fwd THEN 0 ELSE IF keep THEN m[4] ELSE @]
    /\ got' = [got EXCEPT ![y] = IF new THEN @ + 1 ELSE @]
    /\ endG' = [endG EXCEPT ![y] = @ \/ m[1] = "e"]
    \* the ack of a delivered record goes behind y's own records
    /\ ch' = [ch EXCEPT ![x] = Tail(@)]
    /\ ctl' = [ctl EXCEPT ![y] = @ \/ new]
    \* progress restarts y's timers; mutant ack-any-record: any record
    \* does; mutant progress-ack-only (this week's flake): only an ack
    \* forward or a keepalive does, not the peer's own new record.
    /\ IF real /\ ~(Mutant = "progress-ack-only" /\ new /\ ~fwd /\ ~keep)
       THEN /\ w' = [w EXCEPT ![y] = 0]
            /\ g' = IF honest THEN [g EXCEPT ![y] = 0] ELSE g
       ELSE /\ w' = IF Mutant = "ack-any-record" THEN [w EXCEPT ![y] = 0] ELSE w
            /\ g' = IF honest THEN [g EXCEPT ![y] = 0] ELSE g
    /\ hb' = IF y = "r" /\ new /\ got[y] + 1 = D THEN 0 ELSE hb
    /\ UNCHANGED <<out, endS, st, alive, stall, att, was, dt, view, inq, t, brks>>

\* y seals the CUMACK it owes: its ack and the quanta of the record in
\* flight to it read so far (a keepalive when that is not 0), behind the
\* records y wrote before.
SendCtl(y) ==
    LET x == peer(y) IN
    /\ ctl[y] /\ alive[y] /\ st[y] = "run" /\ Len(ch[y]) < Cap
    /\ ch' = [ch EXCEPT ![y] = Append(@, <<"k", 0, got[y],
                 IF Len(ch[x]) > 0 /\ Head(ch[x])[1] = "d" THEN part[x] ELSE 0>>)]
    /\ ctl' = [ctl EXCEPT ![y] = FALSE]
    /\ UNCHANGED <<part, out, conf, got, keepN, w, endS, endG, st, alive, stall, att, was, dt, view, inq, t, brks, moved, g, hb>>

\* --- The relay's notices and Abandon. ---

\* x takes the relay's notice: detached starts its timer (a running one
\* goes on), attached cancels it (mutant no-cancel: the timer runs on).
TakeNotice(x) ==
    /\ inq[x] # "none" /\ att[x] /\ alive[x] /\ st[x] = "run"
    /\ inq' = [inq EXCEPT ![x] = "none"]
    /\ IF inq[x] = "att" /\ view[x] = "det" /\ Mutant = "no-cancel"
       THEN UNCHANGED <<view, t>>
       ELSE /\ view' = [view EXCEPT ![x] = inq[x]]
            /\ t' = [t EXCEPT ![x] = IF inq[x] = "det" /\ view[x] = "det" THEN @ ELSE 0]
    /\ UNCHANGED <<ch, part, out, conf, got, keepN, ctl, w, endS, endG, st, alive, stall, att, was, dt, brks, moved, g, hb>>

\* The relay closes the share once an end that attached was detached Ab.
Abandon ==
    /\ abandonDue
    /\ st' = [y \in Side |-> IF st[y] = "run" THEN "abandoned" ELSE st[y]]
    /\ UNCHANGED <<ch, part, out, conf, got, keepN, ctl, w, endS, endG, alive, stall, att, was, dt, view, inq, t, brks, moved, g, hb>>

\* --- Timers (each fires at its time). ---

AckWaitEnd(x) ==
    /\ st[x] = "run" /\ alive[x] /\ held(x) /\ w[x] >= A
    /\ st' = [st EXCEPT ![x] = "noacks"]
    /\ UNCHANGED <<ch, part, out, conf, got, keepN, ctl, w, endS, endG, alive, stall, att, was, dt, view, inq, t, brks, moved, g, hb>>

SilenceEnd(x) ==
    /\ st[x] = "run" /\ alive[x] /\ w[x] >= Sil
    /\ st' = [st EXCEPT ![x] = "silent"]
    /\ UNCHANGED <<ch, part, out, conf, got, keepN, ctl, w, endS, endG, alive, stall, att, was, dt, view, inq, t, brks, moved, g, hb>>

PeerLeft(x) ==
    /\ st[x] = "run" /\ alive[x] /\ view[x] = "det" /\ t[x] >= N
    /\ st' = [st EXCEPT ![x] = "left"]
    /\ UNCHANGED <<ch, part, out, conf, got, keepN, ctl, w, endS, endG, alive, stall, att, was, dt, view, inq, t, brks, moved, g, hb>>

\* --- The environment. ---

\* x's carrier breaks: what is in flight both ways is lost; both sides
\* will resend from what the other confirmed; x forgets what it was told
\* of its peer; the relay tells the peer x detached (once x attached).
Break(x) ==
    /\ att[x] /\ alive[x] /\ brks < MaxBreaks
    /\ att' = [att EXCEPT ![x] = FALSE]
    /\ ch' = [y \in Side |-> <<>>] /\ part' = [y \in Side |-> 0]
    /\ out' = conf /\ keepN' = [y \in Side |-> 0] /\ ctl' = [y \in Side |-> TRUE]
    /\ endS' = [y \in Side |-> FALSE]
    /\ dt' = [dt EXCEPT ![x] = 0]
    /\ view' = [view EXCEPT ![x] = "unk"] /\ t' = [t EXCEPT ![x] = 0]
    /\ inq' = [inq EXCEPT ![x] = "none", ![peer(x)] = IF att[peer(x)] THEN "det" ELSE "none"]
    /\ brks' = brks + 1
    /\ UNCHANGED <<conf, got, w, endG, st, alive, stall, was, moved, g, hb>>

\* x attaches a carrier (its first, or again): the relay tells x the
\* peer's state (nothing while the peer never attached), and the peer
\* that x attached. Mutant notice-before-attach: a peer whose first
\* carrier is still dialling is told detached.
Attach(x) ==
    /\ ~att[x] /\ alive[x]
    /\ ~\E y \in Side : due(y) \* a timer due fires first at that instant
    /\ att' = [att EXCEPT ![x] = TRUE] /\ was' = [was EXCEPT ![x] = TRUE]
    /\ dt' = [dt EXCEPT ![x] = 0]
    /\ inq' = [inq EXCEPT
                 ![x] = IF att[peer(x)] THEN "att"
                        ELSE IF was[peer(x)] \/ Mutant = "notice-before-attach" THEN "det" ELSE "none",
                 ![peer(x)] = IF att[peer(x)] THEN "att" ELSE "none"]
    /\ UNCHANGED <<ch, part, out, conf, got, keepN, ctl, w, endS, endG, st, alive, stall, view, t, brks, moved, g, hb>>

\* x's process is killed; the relay finds its carrier gone (its read
\* fails or falls silent: folded into this step) and tells the peer.
Kill(x) ==
    /\ ~Progressing /\ "kill" \in Faults /\ alive[x] /\ st[x] = "run"
    /\ alive' = [alive EXCEPT ![x] = FALSE] /\ att' = [att EXCEPT ![x] = FALSE]
    /\ dt' = [dt EXCEPT ![x] = 0]
    /\ inq' = [inq EXCEPT ![peer(x)] = IF att[peer(x)] /\ was[x] THEN "det" ELSE @]
    /\ UNCHANGED <<ch, part, out, conf, got, keepN, ctl, w, endS, endG, st, stall, was, view, t, brks, moved, g, hb>>

\* x's app stops reading; its Conn writes CUMACKs that move nothing:
\* the quanta it last reported again, or more than was sent (a liar).
Stall(x) ==
    /\ ~Progressing /\ "stall" \in Faults /\ alive[x] /\ ~stall[x] /\ st[x] = "run"
    /\ stall' = [stall EXCEPT ![x] = TRUE]
    /\ UNCHANGED <<ch, part, out, conf, got, keepN, ctl, w, endS, endG, st, alive, att, was, dt, view, inq, t, brks, moved, g, hb>>

StallAck(x) ==
    /\ stall[x] /\ alive[x] /\ st[x] = "run" /\ Len(ch[x]) < Cap
    /\ \E b \in {keepN[peer(x)], RU + 1} :
        ch' = [ch EXCEPT ![x] = Append(@, <<"k", 0, got[x], b>>)]
    /\ UNCHANGED <<part, out, conf, got, keepN, ctl, w, endS, endG, st, alive, stall, att, was, dt, view, inq, t, brks, moved, g, hb>>

\* What must happen before time passes: a side's own steps, control
\* records, notices, due timers, Abandon.
ctlHead(y) == canRead(y) /\ Head(ch[peer(y)])[1] # "d"
Urgent ==
    \/ abandonDue
    \/ \E x \in Side :
        \/ due(x) \/ ctlHead(x)
        \/ ENABLED Write(x) \/ ENABLED WriteEnd(x) \/ ENABLED Complete(x) \/ ENABLED SendCtl(x)
        \/ (inq[x] # "none" /\ att[x] /\ alive[x] /\ st[x] = "run")
\* A leg with a data record to move (Progressing: it moves a quantum a tick).
legDue(x) == canRead(peer(x)) /\ Head(ch[x])[1] = "d" /\ ~moved[x]

Tick ==
    /\ \E x \in Side : st[x] = "run"
    /\ ~Urgent
    /\ Progressing => \A x \in Side : att[x] /\ ~legDue(x)
    /\ w' = [x \in Side |-> IF st[x] = "run" /\ w[x] < Sil THEN w[x] + 1 ELSE w[x]]
    /\ g' = [x \in Side |-> IF st[x] = "run" /\ g[x] <= Sil THEN g[x] + 1 ELSE g[x]]
    /\ t' = [x \in Side |-> IF view[x] = "det" /\ t[x] < N THEN t[x] + 1 ELSE t[x]]
    /\ dt' = [x \in Side |-> IF ~att[x] /\ was[x] /\ dt[x] < Ab THEN dt[x] + 1 ELSE dt[x]]
    /\ hb' = IF got["r"] = D /\ conf["s"] < D /\ hb <= A THEN hb + 1 ELSE hb
    /\ moved' = [x \in Side |-> FALSE]
    /\ UNCHANGED <<ch, part, out, conf, got, keepN, ctl, endS, endG, st, alive, stall, att, was, view, inq, brks>>

Sys == \E x \in Side :
    Write(x) \/ WriteEnd(x) \/ Complete(x) \/ SendCtl(x) \/ ReadQuantum(x) \/ Deliver(x)
    \/ TakeNotice(x) \/ AckWaitEnd(x) \/ SilenceEnd(x) \/ PeerLeft(x) \/ StallAck(x)
Env == \E x \in Side : Break(x) \/ Attach(x) \/ Kill(x) \/ Stall(x)
Next == Sys \/ Abandon \/ Tick \/ Env

\* The sides, the relay and time are weakly fair; the network and the
\* processes never are (Progressing: a broken carrier re-attaches).
Spec == Init /\ [][Next]_vars /\ WF_vars(Sys) /\ WF_vars(Abandon) /\ WF_vars(Tick)
    /\ (Progressing => \A x \in Side : WF_vars(Attach(x)))

-----------------------------------------------------------------------------
TypeOK ==
    /\ \A x \in Side :
        /\ Len(ch[x]) <= Cap /\ part[x] \in 0..RU /\ out[x] \in 0..D
        /\ conf[x] \in 0..D /\ got[x] \in 0..D /\ keepN[x] \in 0..RU + 1 /\ ctl[x] \in BOOLEAN
        /\ w[x] \in 0..Sil /\ g[x] \in 0..Sil + 1 /\ t[x] \in 0..N /\ dt[x] \in 0..Ab
        /\ st[x] \in {"run"} \cup Ended /\ view[x] \in {"att", "det", "unk"}
        /\ inq[x] \in {"none", "att", "det"}
    /\ brks \in 0..MaxBreaks /\ hb \in 0..A + 1

\* No side reports complete unless every byte both ways was delivered
\* and acked.
CompleteAcked == \A x \in Side :
    st[x] = "complete" => got[peer(x)] = D /\ got[x] = D /\ conf[x] = D

\* "left" only for a peer killed, or detached N after it attached once
\* (when the verdict is taken: the peer may come back after it).
LeftOnlyGone == [][\A x \in Side :
    st[x] = "run" /\ st'[x] = "left" =>
        ~alive[peer(x)] \/ (was[peer(x)] /\ ~att[peer(x)] /\ dt[peer(x)] >= N)]_vars

\* Every side ends within its bound: AckWait while it holds records, the
\* silence bound always, counted from its last progress by the rule.
InBound == \A x \in Side :
    st[x] = "run" /\ alive[x] => g[x] <= Sil /\ (held(x) => g[x] <= A)

\* A live, progressing transfer never ends by a timer (Progressing).
NoTimerEnd == \A x \in Side : st[x] \in {"run", "complete"}

\* A progressing transfer ends complete on both sides.
EndsComplete == <>(\A x \in Side : st[x] = "complete")

\* Witnesses (TLC must violate each: the case is reachable).
\* s's last ack came behind more of r's data than AckWait drains: complete.
WitnessAckBehind == ~(st["s"] = "complete" /\ hb > A)
\* A killed peer ends the other side within its bound.
WitnessKilled == ~(\E x \in Side : ~alive[x] /\ st[peer(x)] \in {"left", "noacks", "silent"})
\* A break, re-attach and resend, then both complete.
WitnessBreakComplete == ~(brks > 0 /\ \A x \in Side : st[x] = "complete")
=============================================================================

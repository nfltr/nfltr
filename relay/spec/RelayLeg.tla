------------------------------ MODULE RelayLeg ------------------------------
(* The relayed leg of a session on QUIC, falling back to TCP                *)
(* (spec/README.md "RelayLeg.tla"). One direction of a byte stream, N       *)
(* bytes from the sender S to the receiver R through the relay, carried by  *)
(* link's pathswitch: each relayed leg is an epoch; a new leg starts with   *)
(* OPEN(epoch), answered by RESUME(the receiver's received count); the      *)
(* sender resends from that count; the receiver drops a frame of another    *)
(* epoch; the sender keeps a byte until it is acknowledged.                 *)
(*                                                                          *)
(* The leg to the relay is opened by a race (RFC 8305): QUIC first, TCP     *)
(* after a head start or as soon as QUIC failed; the first up carries the   *)
(* leg (TCP up first waits a bounded grace for QUIC) and the other is       *)
(* closed before it carries a byte. The environment                         *)
(* blocks UDP at any time, also under a leg that carries bytes: a QUIC leg  *)
(* then delivers nothing more and breaks at its liveness bound, the frames  *)
(* in flight on it late or lost. A failed QUIC is remembered: the next race *)
(* goes straight to TCP until the memory expires. After a break both ends   *)
(* attach again on a new leg: R's count is read again, S resends from it.   *)
(*                                                                          *)
(* A TCP leg need not stay one: beside it QUIC is dialled again, MaxTries    *)
(* times at most, nothing carried on it; one that comes up takes the bytes  *)
(* over as a new leg, and only then the TCP leg ends. A share's sessions do *)
(* so, one after another (each is a leg here; what the new one goes on from *)
(* is the receiver's count of what it wrote).                               *)
(*                                                                          *)
(* The TCP fallback is Conns connections to the relay (the session's own    *)
(* beside the ones its link's sessions share): a TCP leg rides one of them, *)
(* chosen when it starts, and every frame of the leg goes on that one, so   *)
(* the leg stays one ordered stream; frames on two connections arrive in    *)
(* any order.                                                               *)
EXTENDS Naturals, Sequences

CONSTANTS
    N,          \* bytes S's program writes
    MaxFlips,   \* times the environment blocks or unblocks UDP
    MaxBreaks,  \* times a TCP leg breaks
    Conns,      \* TCP connections of the fallback a leg may ride
    MaxTries,   \* times QUIC is dialled again beside a TCP leg
    Mutant      \* "none"; "resume-not-reread": after a switch S goes on
                \* from its own sent count, not RESUME's;
                \* "stale-epoch": R accepts a frame of an older leg;
                \* "free-on-send": S frees a byte when sent, not when
                \* acknowledged; "no-tcp-fallback": a failed QUIC dial is
                \* dialled again on QUIC, never TCP; "loser-carries": the
                \* race's loser is not closed and carries the leg too;
                \* "spread-frames": a TCP leg's frames go on any of the
                \* fallback's connections, not the leg's one;
                \* "try-forever": QUIC is dialled again beside a TCP leg
                \* with no bound; "leave-early": the TCP leg ends as the
                \* dial starts, not once QUIC is up

VARIABLES
    udp,     \* "ok", "blocked": UDP between this end and the relay
    flips,   \* times the environment changed udp
    breaks,  \* times a TCP leg broke
    mem,     \* QUIC failed lately: the next race goes straight to TCP
    q,       \* the QUIC side: "idle", "dial", "up", "failed", "closed"
    t,       \* the TCP side: "idle", "dial", "up", "closed"
    car,     \* the leg's carrier: "none" (a race runs), "quic", "tcp"
    tc,      \* the TCP connection a TCP leg rides (1..Conns); 0: none
    ep,      \* S's epoch: the legs opened so far
    rep,     \* R's epoch: the last OPEN it took
    live,    \* S read RESUME on this leg: it sends
    sent,    \* S: bytes 1..sent written to this leg
    freed,   \* S: bytes 1..freed dropped from its buffer
    wire,    \* frames in flight, [e: epoch, c: carrier, k: its TCP
             \* connection (0 on QUIC), b: byte]
    del,     \* what R delivered to its program
    used,    \* history: the carriers that carried a leg
    usedk,   \* history: the TCP connections that carried a leg
    hi,      \* history: the highest byte S ever sent
    resent,  \* history: S sent a byte a second time
    tries,   \* QUIC dials beside a TCP leg so far
    back     \* history: a TCP leg ended for a QUIC one that was up

vars == <<udp, flips, breaks, mem, q, t, car, tc, ep, rep, live, sent, freed, wire, del, used, usedk, hi, resent, tries, back>>
env == <<udp, flips, breaks>>
race == <<mem, q, t, car, tc, ep, used, usedk, tries, back>>
data == <<sent, freed, wire, del, hi, resent>>

Max(a, b) == IF a > b THEN a ELSE b
Up(c) == IF c = "quic" THEN q = "up" ELSE t = "up"
\* The leg's carrier reaches the relay (a QUIC leg only while UDP passes).
Reaches == car # "none" /\ (car = "quic" => udp = "ok")

Init ==
    /\ udp \in {"ok", "blocked"} /\ flips = 0 /\ breaks = 0 /\ mem = FALSE
    /\ q = "idle" /\ t = "idle" /\ car = "none" /\ tc = 0 /\ ep = 0 /\ rep = 0
    /\ live = FALSE /\ sent = 0 /\ freed = 0 /\ wire = <<>> /\ del = <<>>
    /\ used = {} /\ usedk = {} /\ hi = 0 /\ resent = FALSE
    /\ tries = 0 /\ back = FALSE

\* The environment: UDP blocked or passed again, at any time.
Block ==
    /\ udp = "ok" /\ flips < MaxFlips /\ udp' = "blocked" /\ flips' = flips + 1
    /\ UNCHANGED <<breaks, race, rep, live, data>>
Unblock ==
    /\ udp = "blocked" /\ flips < MaxFlips /\ udp' = "ok" /\ flips' = flips + 1
    /\ UNCHANGED <<breaks, race, rep, live, data>>

\* The race: QUIC first, unless it failed lately.
QDial ==
    /\ car = "none" /\ q = "idle" /\ t = "idle"
    /\ (mem => Mutant = "no-tcp-fallback") /\ q' = "dial"
    /\ UNCHANGED <<env, mem, t, car, tc, ep, used, usedk, rep, live, data, tries, back>>
QUp ==
    /\ q = "dial" /\ udp = "ok" /\ q' = "up"
    /\ UNCHANGED <<env, mem, t, car, tc, ep, used, usedk, rep, live, data, tries, back>>
\* The QUIC dial's bound passed with UDP blocked: remembered.
QFail ==
    /\ q = "dial" /\ udp = "blocked" /\ mem' = TRUE
    /\ q' = IF Mutant = "no-tcp-fallback" THEN "idle" ELSE "failed"
    /\ UNCHANGED <<env, t, car, tc, ep, used, usedk, rep, live, data, tries, back>>
\* The memory of a failed QUIC expires between two races.
MemExpire ==
    /\ mem /\ car = "none" /\ q = "idle" /\ t = "idle" /\ mem' = FALSE
    /\ UNCHANGED <<env, q, t, car, tc, ep, used, usedk, rep, live, data, tries, back>>
\* TCP: after QUIC's head start, as soon as QUIC failed, or at once when
\* QUIC failed lately.
TDial ==
    /\ car = "none" /\ t = "idle" /\ Mutant # "no-tcp-fallback"
    /\ (q \in {"dial", "failed"} \/ (mem /\ q = "idle")) /\ t' = "dial"
    /\ UNCHANGED <<env, mem, q, car, tc, ep, used, usedk, rep, live, data, tries, back>>
TUp ==
    /\ t = "dial" /\ t' = "up"
    /\ UNCHANGED <<env, mem, q, car, tc, ep, used, usedk, rep, live, data, tries, back>>
\* The first up carries the new leg (a new epoch); the loser is closed. TCP
\* up first waits a bounded grace for QUIC: TWin may come any time after
\* TUp, and QUp and QWin before it. A TCP leg takes one of the fallback's
\* connections.
QWin ==
    /\ car = "none" /\ q = "up" /\ car' = "quic" /\ ep' = ep + 1
    /\ t' = IF Mutant = "loser-carries" THEN t ELSE "closed"
    /\ used' = used \cup {"quic"}
    /\ UNCHANGED <<env, mem, q, tc, usedk, rep, live, data, tries, back>>
TWin ==
    /\ car = "none" /\ t = "up" /\ car' = "tcp" /\ ep' = ep + 1
    /\ q' = IF Mutant = "loser-carries" THEN q ELSE "closed"
    /\ used' = used \cup {"tcp"}
    /\ \E k \in 1..Conns : tc' = k /\ usedk' = usedk \cup {k}
    /\ UNCHANGED <<env, mem, t, rep, live, data, tries, back>>

\* QUIC dialled again beside the TCP leg that carries: it carries nothing.
BDial ==
    /\ car = "tcp" /\ q \in {"failed", "closed"}
    /\ (tries < MaxTries \/ (Mutant = "try-forever" /\ tries <= MaxTries))
    /\ q' = "dial" /\ tries' = tries + 1
    /\ IF Mutant = "leave-early"
       THEN car' = "none" /\ t' = "idle" /\ tc' = 0 /\ live' = FALSE
       ELSE UNCHANGED <<car, t, tc, live>>
    /\ UNCHANGED <<env, mem, ep, used, usedk, rep, data, back>>
\* It came up: a new leg on it, and the TCP leg ends.
Back ==
    /\ car = "tcp" /\ q = "up" /\ car' = "quic" /\ ep' = ep + 1 /\ back' = TRUE
    /\ t' = "closed" /\ tc' = 0 /\ live' = FALSE /\ mem' = FALSE
    /\ used' = used \cup {"quic"}
    /\ UNCHANGED <<env, q, usedk, rep, data, tries>>

\* R takes the new leg's OPEN: frames of the older legs are dropped from
\* now on, and its count goes back in RESUME.
ROpen ==
    /\ Reaches /\ rep < ep /\ rep' = ep
    /\ UNCHANGED <<env, race, live, data>>
\* S reads RESUME: it sends again from R's count (what it still holds).
SResume ==
    /\ Reaches /\ rep = ep /\ ~live /\ live' = TRUE
    /\ sent' = IF Mutant = "resume-not-reread" THEN sent ELSE Max(Len(del), freed)
    /\ UNCHANGED <<env, race, rep, freed, wire, del, hi, resent>>

\* S writes its next byte to an up side of the leg (the carrier): a TCP
\* leg's on the leg's connection.
Send(c) ==
    /\ live /\ Up(c) /\ (c = car \/ Mutant = "loser-carries") /\ sent < N /\ sent' = sent + 1
    /\ \E k \in 0..Conns :
        /\ IF c = "quic" THEN k = 0
           ELSE IF Mutant = "spread-frames" THEN k > 0 ELSE k = tc
        /\ wire' = Append(wire, [e |-> ep, c |-> c, k |-> k, b |-> sent + 1])
    /\ freed' = IF Mutant = "free-on-send" THEN sent + 1 ELSE freed
    /\ hi' = Max(hi, sent + 1) /\ resent' = (resent \/ sent + 1 <= hi)
    /\ UNCHANGED <<env, race, rep, live, del>>

Without(i) == SubSeq(wire, 1, i - 1) \o SubSeq(wire, i + 1, Len(wire))
\* Frames i and j ride one ordered stream: one leg, carrier and connection
\* (two legs' frames, and two connections', arrive in any order).
Same(i, j) == wire[j].e = wire[i].e /\ wire[j].c = wire[i].c /\ wire[j].k = wire[i].k
\* Frame i is the oldest in flight of its stream.
First(i) == \A j \in 1..(i - 1) : ~Same(i, j)

\* R reads a frame: its epoch's goes to the program, another's is dropped.
\* The live QUIC leg's frames arrive only while UDP passes.
Recv(i) ==
    /\ First(i) /\ wire' = Without(i)
    /\ (wire[i].e = ep /\ wire[i].c = "quic" /\ car # "none") => udp = "ok"
    /\ del' = IF wire[i].e = rep \/ Mutant = "stale-epoch" THEN Append(del, wire[i].b) ELSE del
    /\ UNCHANGED <<env, race, rep, live, sent, freed, hi, resent>>
\* A broken leg loses its newest frames in flight (a stream ends at one
\* point: nothing behind a lost frame arrives).
Lose(i) ==
    /\ (wire[i].e < ep \/ car = "none") /\ wire' = Without(i)
    /\ \A j \in (i + 1)..Len(wire) : ~Same(i, j)
    /\ UNCHANGED <<env, race, rep, live, sent, freed, del, hi, resent>>
\* R's acknowledgement reaches S: S frees what R delivered.
SAck ==
    /\ live /\ Reaches /\ freed < Len(del) /\ freed' = Len(del)
    /\ UNCHANGED <<env, race, rep, live, sent, wire, del, hi, resent>>

\* The QUIC leg's liveness bound passed with UDP blocked: the leg breaks,
\* and QUIC is remembered as failed.
QuicBreak ==
    /\ car = "quic" /\ udp = "blocked"
    /\ car' = "none" /\ q' = "idle" /\ t' = "idle" /\ live' = FALSE /\ mem' = TRUE
    /\ UNCHANGED <<env, tc, ep, used, usedk, rep, data, tries, back>>
TcpBreak ==
    /\ car = "tcp" /\ breaks < MaxBreaks /\ breaks' = breaks + 1
    /\ car' = "none" /\ q' = "idle" /\ t' = "idle" /\ live' = FALSE /\ tc' = 0
    /\ UNCHANGED <<udp, flips, mem, ep, used, usedk, rep, data, tries, back>>

Sends == \E c \in {"quic", "tcp"} : Send(c)
Recvs == \E i \in DOMAIN wire : Recv(i)
Loses == \E i \in DOMAIN wire : Lose(i)
Next ==
    \/ Block \/ Unblock \/ QDial \/ QUp \/ QFail \/ MemExpire \/ TDial \/ TUp \/ QWin \/ TWin
    \/ BDial \/ Back
    \/ ROpen \/ SResume \/ Sends \/ Recvs \/ Loses \/ SAck
    \/ QuicBreak \/ TcpBreak

\* The dials, the attach and the transfer go on; TCP comes up; a blocked
\* QUIC leg breaks. The environment's steps and losses are not fair.
Fairness ==
    /\ WF_vars(QDial) /\ WF_vars(QUp) /\ WF_vars(QFail) /\ WF_vars(TDial) /\ WF_vars(TUp)
    /\ WF_vars(QWin) /\ WF_vars(TWin) /\ WF_vars(ROpen) /\ WF_vars(SResume)
    /\ WF_vars(Sends) /\ WF_vars(Recvs) /\ WF_vars(QuicBreak)
    /\ WF_vars(BDial) /\ WF_vars(Back)

Spec == Init /\ [][Next]_vars /\ Fairness

Legs == MaxFlips + MaxBreaks + MaxTries + 1
TypeOK ==
    /\ udp \in {"ok", "blocked"} /\ flips \in 0..MaxFlips /\ breaks \in 0..MaxBreaks
    /\ mem \in BOOLEAN /\ q \in {"idle", "dial", "up", "failed", "closed"}
    /\ t \in {"idle", "dial", "up", "closed"} /\ car \in {"none", "quic", "tcp"}
    /\ tc \in 0..Conns /\ usedk \subseteq 1..Conns
    /\ ep \in 0..Legs /\ rep \in 0..ep /\ live \in BOOLEAN
    /\ sent \in 0..N /\ freed \in 0..N /\ hi \in 0..N /\ resent \in BOOLEAN
    /\ wire \in Seq([e : 1..Legs, c : {"quic", "tcp"}, k : 0..Conns, b : 1..N])
    /\ back \in BOOLEAN /\ tries \in Nat
    /\ del \in Seq(1..N) /\ used \subseteq {"quic", "tcp"}

\* What R's program read is a prefix of what S's program wrote: no byte
\* lost, twice or out of order, across any switch.
Prefix == Len(del) <= N /\ \A i \in DOMAIN del : del[i] = i

\* One carrier per leg: an epoch's frames are all on one of QUIC and TCP,
\* and TCP is closed under a QUIC leg (under a TCP leg QUIC may be up for a
\* moment, a dial again that carries nothing: Back).
OneCarrier ==
    /\ car = "quic" => t # "up"
    /\ \A i, j \in DOMAIN wire : wire[i].e = wire[j].e => wire[i].c = wire[j].c

\* One connection per TCP leg: an epoch's frames are all on one of the
\* fallback's connections (a QUIC leg's on none).
OneConn ==
    \A i, j \in DOMAIN wire : wire[i].e = wire[j].e => wire[i].k = wire[j].k

\* A network that blocks UDP sees no more dials than that.
TriesBounded == tries <= MaxTries
\* The TCP leg ends for a QUIC that is up, or because it broke: never for
\* one still being dialled.
KeepsLeg == [][(car = "tcp" /\ car' # "tcp") => (q = "up" \/ breaks' > breaks)]_vars

\* The transfer completes: also with UDP blocked from the start, or
\* blocked under a QUIC leg that carries it.
Done == Len(del) = N
Completes == <>Done

\* Witnesses (make spec-mutants: TLC must violate each).
\* The transfer completed over a QUIC leg and a TCP leg.
W_BothCarriers == ~(Done /\ used = {"quic", "tcp"})
W_AllQUIC == ~(Done /\ used = {"quic"})
\* A leg that fell to TCP went back to QUIC, and the transfer completed.
W_BackToQUIC == ~(Done /\ back)
\* UDP blocked from the start, never passed.
W_BlockedFromStart == ~(Done /\ udp = "blocked" /\ flips = 0)
\* A byte lost with its leg was sent again on the next.
W_Resent == ~(Done /\ resent)
\* Two TCP legs rode two of the fallback's connections.
W_TwoConns == ~(Done /\ usedk = 1..Conns)
=============================================================================

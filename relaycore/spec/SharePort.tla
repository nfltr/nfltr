----------------------------- MODULE SharePort -----------------------------
(* A share relay's one UDP port: the share carriers, QAD, the clients' data *)
(* connection and a share sender's agent link on one socket, one QUIC Node, *)
(* told apart by the application protocol their TLS handshake names         *)
(* (spec/README.md "SharePort.tla"). The sender S asks the relay for its    *)
(* agent link; a relay that serves it on the share port says so in a word   *)
(* an older sender does not read. S races QUIC against TCP: QUIC takes the  *)
(* race before it sends its bind hello, TCP at its grace's end, and the     *)
(* other is closed. The bytes of the share, N of them, go to the relay on   *)
(* the winner (link's pathswitch: a new leg starts at the count R took).    *)
(* Every connection on the socket is charged to one pool before its         *)
(* handshake and gives its charge back when it ends. UDP may be blocked at  *)
(* any time.                                                                *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    N,          \* bytes of the share
    Pool,       \* connections the socket's pool holds
    Others,     \* the other connections that arrive on the socket
    MaxFlips,   \* times the environment blocks or unblocks UDP
    MaxCuts,    \* legs cut before R may give up
    Mutant      \* "none", or a planted fault (spec/README.md)

Kinds == {"carrier", "qad", "connect", "unknown", "forged"}
\* What serves a connection of each kind; a forged one offers the agent
\* link's protocol with a token no live primary holds.
Serves(k) == IF k \in {"unknown", "forged"} THEN "none" ELSE k

VARIABLES
    snew, rnew, \* the sender, the relay know the share port's agent link
    udp, flips, \* "ok", "blocked"
    kind, ost, served, \* the other connections: what they offer, their state, what served them
    used,       \* connections charged to the pool
    mem,        \* QUIC failed lately: S goes straight to TCP
    q, t,       \* S's QUIC and TCP connections
    race,       \* "open", "quic", "tcp": who took S's race
    asked,      \* the protocol S's QUIC dial named: "none", "agent", "carrier"
    car, ep,    \* the leg's carrier; the legs so far
    cuts,       \* legs cut so far
    drained,    \* the relay's agent link drains (the relay leaves)
    sent, wire, del, \* S's count on this leg, frames in flight, what R took
    file        \* R's file: "part", "whole", "error"

vars == <<snew, rnew, udp, flips, kind, ost, served, used, mem, q, t, race, asked, car, ep, cuts, drained, sent, wire, del, file>>
fixed == <<snew, rnew, kind>>
other == <<ost, served>>
link == <<mem, q, t, race, asked, car, ep, cuts>>
data == <<sent, wire, del, file>>

Charged == {"up", "bound"}  \* a QUIC connection of S that holds a charge
Free(n) == IF Mutant = "leak" THEN used ELSE used - n
QHeld == IF q \in Charged THEN 1 ELSE 0
\* S dials QUIC only on an offer it reads. The bug: the relay offers the
\* share port in the word old senders read; one dials it as it dials an
\* agent link's own port, with the carriers' protocol.
MayQUIC == rnew /\ (snew \/ Mutant = "old-word")

Init ==
    /\ snew \in BOOLEAN /\ rnew \in BOOLEAN
    /\ udp \in {"ok", "blocked"} /\ flips = 0
    /\ kind \in [Others -> Kinds] /\ ost = [c \in Others |-> "new"] /\ served = [c \in Others |-> "none"]
    /\ used = 0 /\ mem = FALSE /\ q = "idle" /\ t = "idle" /\ race = "open" /\ asked = "none"
    /\ car = "none" /\ ep = 0 /\ cuts = 0 /\ drained = FALSE
    /\ sent = 0 /\ wire = <<>> /\ del = <<>> /\ file = "part"

\* The environment: UDP blocked or passed again.
Flip ==
    /\ flips < MaxFlips /\ flips' = flips + 1
    /\ udp' = IF udp = "ok" THEN "blocked" ELSE "ok"
    /\ UNCHANGED <<fixed, other, used, link, drained, data>>

\* Another connection's first packet: charged, or refused by a full pool.
Arrive(c) ==
    /\ rnew /\ ost[c] = "new" /\ udp = "ok"
    /\ IF used < Pool \/ Mutant = "admit-over"
       THEN ost' = [ost EXCEPT ![c] = "hello"] /\ used' = used + 1
       ELSE ost' = [ost EXCEPT ![c] = "refused"] /\ UNCHANGED used
    /\ UNCHANGED <<fixed, udp, flips, served, link, drained, data>>
\* Its protocol chooses what serves it; one of no protocol served, or an
\* agent link's whose token names no live primary, is refused and gives
\* its charge back.
Choose(c) ==
    /\ ost[c] = "hello"
    /\ LET s == CASE kind[c] = "unknown" /\ Mutant = "unknown-served" -> "carrier"
                  [] kind[c] = "forged" /\ Mutant = "forged-bound" -> "agent"
                  [] OTHER -> Serves(kind[c])
       IN /\ served' = [served EXCEPT ![c] = s]
          /\ ost' = [ost EXCEPT ![c] = IF s = "none" THEN "refused" ELSE "open"]
          /\ used' = IF s = "none" THEN Free(1) ELSE used
    /\ UNCHANGED <<fixed, udp, flips, link, drained, data>>
Leave(c) ==
    /\ ost[c] = "open" /\ ost' = [ost EXCEPT ![c] = "ended"] /\ used' = Free(1)
    /\ UNCHANGED <<fixed, udp, flips, served, link, drained, data>>

\* S's race, once a leg.
Racing == car = "none" /\ file = "part"
QDial ==
    /\ Racing /\ q = "idle" /\ t = "idle" /\ MayQUIC /\ (~mem \/ Mutant = "no-tcp-fallback")
    /\ q' = "dial" /\ asked' = IF snew THEN "agent" ELSE "carrier"
    /\ UNCHANGED <<fixed, udp, flips, other, used, mem, t, race, car, ep, cuts, drained, data>>
\* The handshake: the pool held it, or refused it (the relay answered: no
\* failure of UDP to remember).
QUp ==
    /\ q = "dial" /\ udp = "ok"
    /\ IF (used < Pool \/ Mutant = "admit-over") /\ ~drained
       THEN q' = "up" /\ used' = used + 1
       ELSE q' = "failed" /\ UNCHANGED used
    /\ UNCHANGED <<fixed, udp, flips, other, mem, t, race, asked, car, ep, cuts, drained, data>>
QFail ==
    /\ q = "dial" /\ udp = "blocked" /\ mem' = TRUE
    /\ q' = IF Mutant = "no-tcp-fallback" THEN "idle" ELSE "failed"
    /\ UNCHANGED <<fixed, udp, flips, other, used, t, race, asked, car, ep, cuts, drained, data>>
TDial ==
    /\ Racing /\ t = "idle" /\ (Mutant = "no-tcp-fallback" => ~MayQUIC)
    /\ q # "idle" \/ mem \/ ~MayQUIC
    /\ t' = "dial"
    /\ UNCHANGED <<fixed, udp, flips, other, used, mem, q, race, asked, car, ep, cuts, drained, data>>
TUp ==
    /\ t = "dial" /\ t' = "up"
    /\ UNCHANGED <<fixed, udp, flips, other, used, mem, q, race, asked, car, ep, cuts, drained, data>>
\* QUIC takes the race, then sends its bind hello.
QTake ==
    /\ Racing /\ q = "up" /\ race = "open" /\ race' = "quic"
    /\ UNCHANGED <<fixed, udp, flips, other, used, mem, q, t, asked, car, ep, cuts, drained, data>>
\* The hello is answered: the relay named the connection by its token, so
\* it may put sessions on it. The bug: a hello sent before the race is
\* taken, on a connection TCP then beats.
QBind ==
    /\ Racing /\ q = "up" /\ udp = "ok" /\ asked = "agent"
    /\ race = "quic" \/ Mutant = "hello-first"
    /\ q' = "bound"
    /\ IF race = "quic"
       THEN car' = "quic" /\ ep' = ep + 1 /\ sent' = Len(del) /\ t' = IF Mutant = "loser-carries" THEN t ELSE "closed"
       ELSE UNCHANGED <<car, ep, sent, t>>
    /\ UNCHANGED <<fixed, udp, flips, other, used, mem, race, asked, cuts, drained, wire, del, file>>
\* The hello came to nothing (UDP blocked under it, or the relay leaves):
\* QUIC gives the race back.
QGive ==
    /\ Racing /\ q = "up" /\ race = "quic" /\ (udp = "blocked" \/ drained)
    /\ q' = "failed" /\ race' = "open" /\ used' = Free(1)
    /\ UNCHANGED <<fixed, udp, flips, other, mem, t, asked, car, ep, cuts, drained, data>>
\* TCP, up, takes the race at its grace's end: QUIC's connection is closed
\* before a hello.
TWin ==
    /\ Racing /\ t = "up" /\ race = "open" /\ race' = "tcp"
    /\ t' = "bound" /\ car' = "tcp" /\ ep' = ep + 1 /\ sent' = Len(del)
    /\ IF Mutant \in {"loser-carries", "hello-first"} THEN UNCHANGED <<q, used>>
       ELSE q' = "closed" /\ used' = Free(QHeld)
    /\ UNCHANGED <<fixed, udp, flips, other, mem, asked, cuts, drained, wire, del, file>>

\* The share's bytes, on the leg's carrier. The bug: also on the loser's
\* connection.
Send(c) ==
    /\ car # "none" /\ sent < N /\ file = "part"
    /\ (c = car \/ (Mutant = "loser-carries" /\ (IF c = "quic" THEN q \in Charged ELSE t = "up")))
    /\ sent' = sent + 1 /\ wire' = Append(wire, [e |-> ep, c |-> c, b |-> sent + 1])
    /\ UNCHANGED <<fixed, udp, flips, other, used, link, drained, del, file>>
Without(i) == SubSeq(wire, 1, i - 1) \o SubSeq(wire, i + 1, Len(wire))
Same(i, j) == wire[i].e = wire[j].e /\ wire[i].c = wire[j].c
Recv(i) ==
    /\ file = "part" /\ \A j \in 1..(i - 1) : ~Same(i, j)
    /\ (wire[i].c = "quic" /\ wire[i].e = ep) => udp = "ok"
    /\ wire' = Without(i)
    /\ del' = IF (wire[i].e = ep /\ car # "none") \/ Mutant = "stale-leg" THEN Append(del, wire[i].b) ELSE del
    /\ UNCHANGED <<fixed, udp, flips, other, used, link, drained, sent, file>>

\* A leg dies: QUIC's when UDP stays blocked past its liveness bound (it is
\* remembered), TCP's when the network cut it. The next leg is raced again.
Cut ==
    /\ (car = "quic" /\ udp = "blocked") \/ (car = "tcp" /\ cuts < MaxCuts)
    /\ cuts' = IF cuts < MaxCuts THEN cuts + 1 ELSE cuts
    /\ mem' = (mem \/ car = "quic")
    /\ car' = "none" /\ q' = "idle" /\ t' = "idle" /\ race' = "open" /\ asked' = "none" /\ used' = Free(QHeld)
    /\ file' = IF Mutant = "cut-as-whole" THEN "whole" ELSE file
    /\ UNCHANGED <<fixed, udp, flips, other, ep, drained, sent, wire, del>>
\* R read every byte: the file takes its name. Cut too often, R says so.
Finish ==
    /\ file = "part" /\ Len(del) = N /\ file' = "whole"
    /\ UNCHANGED <<fixed, udp, flips, other, used, link, drained, sent, wire, del>>
GiveUp ==
    /\ Racing /\ cuts = MaxCuts /\ Len(del) < N /\ file' = "error"
    /\ UNCHANGED <<fixed, udp, flips, other, used, link, drained, sent, wire, del>>

\* The relay's agent link drains: it takes no agent any more. The bug: it
\* drains the socket's Node, which the carriers share.
Drain ==
    /\ rnew /\ ~drained /\ drained' = TRUE
    /\ ost' = IF Mutant = "drain-node" THEN [c \in Others |-> IF ost[c] = "open" THEN "cut" ELSE ost[c]] ELSE ost
    /\ used' = IF Mutant = "drain-node" THEN used - Cardinality({c \in Others : ost[c] = "open"}) ELSE used
    /\ UNCHANGED <<fixed, udp, flips, served, link, data>>

Arrives == \E c \in Others : Arrive(c)
Chooses == \E c \in Others : Choose(c)
Leaves == \E c \in Others : Leave(c)
Sends == \E c \in {"quic", "tcp"} : Send(c)
Recvs == \E i \in DOMAIN wire : Recv(i)
Next ==
    \/ Flip \/ Arrives \/ Chooses \/ Leaves
    \/ QDial \/ QUp \/ QFail \/ TDial \/ TUp \/ QTake \/ QBind \/ QGive \/ TWin
    \/ Sends \/ Recvs \/ Cut \/ Finish \/ GiveUp \/ Drain

Fairness ==
    /\ WF_vars(QDial) /\ WF_vars(QUp) /\ WF_vars(QFail) /\ WF_vars(TDial) /\ WF_vars(TUp)
    /\ WF_vars(QTake) /\ WF_vars(QBind) /\ WF_vars(QGive) /\ WF_vars(TWin)
    /\ WF_vars(Sends) /\ WF_vars(Recvs) /\ WF_vars(Finish)
    /\ WF_vars(car = "quic" /\ Cut)
Spec == Init /\ [][Next]_vars /\ Fairness

TypeOK ==
    /\ udp \in {"ok", "blocked"} /\ flips \in 0..MaxFlips /\ mem \in BOOLEAN /\ drained \in BOOLEAN
    /\ ost \in [Others -> {"new", "hello", "open", "refused", "ended", "cut"}]
    /\ served \in [Others -> {"none", "carrier", "qad", "connect", "agent"}]
    /\ used \in Nat /\ q \in {"idle", "dial", "up", "bound", "failed", "closed"}
    /\ t \in {"idle", "dial", "up", "bound", "closed"} /\ race \in {"open", "quic", "tcp"}
    /\ asked \in {"none", "agent", "carrier"} /\ car \in {"none", "quic", "tcp"}
    /\ cuts \in 0..MaxCuts /\ sent \in 0..N /\ file \in {"part", "whole", "error"}

\* What R took is a prefix of the share: nothing lost, twice or out of order.
Prefix == Len(del) <= N /\ \A i \in DOMAIN del : del[i] = i
\* One transport has the leg: the relay holds one bound connection of S,
\* and a leg's frames are all on one.
OneTransport ==
    /\ ~(q = "bound" /\ t = "bound")
    /\ car = "tcp" => q \notin Charged
    /\ \A i, j \in DOMAIN wire : wire[i].e = wire[j].e => wire[i].c = wire[j].c
\* A connection is served by what its protocol names, or refused.
ClassOnly == \A c \in Others : served[c] \in {"none", Serves(kind[c])}
\* S's connection never reaches the socket under another's protocol.
AskedAsAgent == asked # "carrier"
\* The pool: never over, and every charge is an open connection's.
WithinPool == used <= Pool
Accounted == used = QHeld + Cardinality({c \in Others : ost[c] \in {"hello", "open"}})
\* The agent link's drain ends no other connection.
OthersGoOn == \A c \in Others : ost[c] # "cut"
\* A file under its name is the whole share.
WholeIsWhole == file = "whole" => Len(del) = N
\* An old end keeps TCP.
OldKeepsTCP == ~(snew /\ rnew) => q = "idle" \/ q = "closed"

\* The share ends: whole, or with an error that says so.
Ends == <>(file # "part")

\* Witnesses (make spec-mutants: TLC must violate each).
W_QUIC == ~(file = "whole" /\ car = "quic" /\ cuts = 0)
W_Fallback == ~(file = "whole" /\ rnew /\ snew /\ udp = "blocked" /\ flips = 0)
W_DiedOnQUIC == ~(file = "whole" /\ car = "tcp" /\ cuts = 1 /\ mem)
W_PoolFull == ~(file = "whole" /\ car = "tcp" /\ q = "closed" /\ used = Pool /\ snew /\ ~mem)
W_Error == file # "error"
W_Refused == \A c \in Others : ~(kind[c] = "unknown" /\ ost[c] = "refused" /\ used < Pool)
=============================================================================

---------------------------- MODULE ConfirmedEnd ----------------------------
(* An organisation session's end, confirmed by the far end through a      *)
(* relay that may be hostile (spec/README.md "ConfirmedEnd.tla"). This     *)
(* spec came before the code.                                              *)
(*                                                                         *)
(* One direction of one session: the program at S writes bytes 1..N and    *)
(* closes; the program at R reads them and the end. The path layer (link   *)
(* pathswitch: DATA, END, ACK, OPEN, RESUME, ABORT) runs INSIDE a sealed   *)
(* channel on every path stream (epoch): the session's own TLS on its      *)
(* first relayed stream, a fresh TLS per relayed re-attach, the QUIC       *)
(* connection of a direct path. A sealed channel numbers its records each  *)
(* way; the reader takes a record only with the next number, and anything  *)
(* else (a record dropped before it, two out of order, one played twice,   *)
(* one the relay wrote itself, the stream's end) fails the channel at      *)
(* that end: never a changed, missing or added frame. link's               *)
(* spec/DirectPath.tla takes that channel as its environment; this model   *)
(* checks that the layering gives it against the relay, and what each      *)
(* program is then told.                                                   *)
(*                                                                         *)
(* The relay carries every relayed stream and is hostile: it drops a       *)
(* record (Drop), swaps two (Swap), plays one again (Replay), writes one   *)
(* of its own (Forge), ends a stream at one end, whatever was in flight    *)
(* (Cut: a tail drop is Drop or Cut), or holds everything from now on      *)
(* (Stall: a delay past every bound). The network loses a direct path      *)
(* (Die). R's program may stop before it read the end (AppStop).           *)
(*                                                                         *)
(* The client (Decider: the side that dialled) alone opens a stream        *)
(* (Open): at any time (a move), and fairly once its stream failed (the    *)
(* fallback). The server reads a new stream's OPEN and from then on only   *)
(* that stream; the counts in OPEN and RESUME say where S goes on. A       *)
(* session that cannot re-attach has MaxEpoch = 1: its stream's end is     *)
(* its end.                                                                *)
(*                                                                         *)
(* What the programs are told: S's Close is clean only on R's ACK of the   *)
(* END, which R sends only once its program read the end (io.EOF); R's     *)
(* program reads a clean end only at S's END. Every other end is an error  *)
(* (GiveUp: the close bound with nothing heard, the detach bound with no   *)
(* stream, a session that cannot re-attach). Time is abstract: a bound     *)
(* fires only once something went wrong (TimersOn), the environment's      *)
(* assumption that an honest relay and a live peer answer within it.       *)
(*                                                                         *)
(* The other direction is the same model with the decider swapped          *)
(* (ConfirmedEndRecv.cfg). The path layer's window, its FINs, the punch    *)
(* and the token are link's DirectPath.tla and DirectPunch.tla here; the   *)
(* handshakes are spec/proverif.                                           *)
EXTENDS Naturals, Sequences

CONSTANTS
    N,         \* bytes S's program writes; then it closes
    MaxEpoch,  \* path streams the session may open (1: it cannot re-attach)
    Decider,   \* "S" or "R": the client, the one side that opens streams
    Kinds,     \* what a later stream may ride: a subset of {"relay", "direct"}
    MaxAttack, \* the relay's hostile steps
    MaxDie,    \* deaths of a direct path
    MaxStop,   \* 0 or 1: R's program may stop before it read the end
    Mutant     \* "none" or a bug put back (scripts/spec.sh mutants):
               \* "ack-outside-tls": the acknowledgement is no sealed record
               \* (the layering before: the relay's own ENDACK, or a path
               \* frame under the session's TLS); "reattach-unsealed": a
               \* relayed re-attach carries the path frames with no TLS of
               \* its own; "ack-on-receipt": R counts the END once its path
               \* layer took it; "cut-reads-eof": a session that ended
               \* without the END reads as a clean end; "resume-own-count":
               \* S goes on from its own count after a switch;
               \* "read-stale": R takes frames of a stream it left;
               \* "stale-attach": the server takes an OPEN of an older
               \* stream; "close-unbounded": S's Close waits with no bound

VARIABLES
    hi,       \* bytes S's program wrote
    sEp,      \* S's stream
    sWait,    \* S opened sEp and waits for R's RESUME (Decider S)
    nxt,      \* the next position S sends on sEp (N: the END)
    acked,    \* S freed every position below acked (N + 1: the END too)
    sres,     \* what S's program is told at its Close: "none", "clean", "error"
    rEp,      \* R's stream: the only one it reads
    out,      \* the bytes R's path layer took, in order
    rEnd,     \* R took the END
    rEndHere, \* on rEp, or the count that opened rEp had it (link AckPos)
    rAck,     \* the count R last told S on rEp
    rGone,    \* R's path layer ended the session (a reset)
    got,      \* how many bytes of out R's program read
    rEOF,     \* R's program read the end
    rres,     \* what R's program is told: "none", "eof", "error", "stopped"
    ep,       \* the newest stream
    kind,     \* kind[e]: "none" (not opened), "relay", "direct"
    sq,       \* sq[e][x]: sealed records written toward x on e
    xq,       \* xq[e][x]: sealed records x took on e
    fail,     \* fail[e][x]: e failed at x (it reads and writes it no more)
    stall,    \* stall[e]: the relay delivers nothing more of e
    fl,       \* fl[e][x]: records in flight toward x on e
    attacks,  \* the relay's hostile steps so far
    dies      \* direct path deaths so far

vars == <<hi, sEp, sWait, nxt, acked, sres, rEp, out, rEnd, rEndHere, rAck, rGone, got, rEOF, rres,
          ep, kind, sq, xq, fail, stall, fl, attacks, dies>>
sVars == <<hi, sEp, sWait, nxt, acked, sres>>
rVars == <<rEp, out, rEnd, rEndHere, rAck, rGone>>
appVars == <<got, rEOF, rres>>
chVars == <<ep, kind, stall>>
envVars == <<attacks, dies>>

Ends == {"S", "R"}
Epochs == 1..MaxEpoch
Other(x) == IF x = "S" THEN "R" ELSE "S"
Max(a, b) == IF a > b THEN a ELSE b
Sendable == IF hi = N THEN N + 1 ELSE hi

\* R counts the END once its program read it (link DirectPath.tla EndRead).
EndRead == rEOF \/ Mutant = "ack-on-receipt"
RPos == Len(out) + (IF rEnd /\ EndRead THEN 1 ELSE 0)
AckPos == Len(out) + (IF rEnd /\ EndRead /\ rEndHere THEN 1 ELSE 0)

\* A bound may fire once something went wrong: the relay misbehaved, a path
\* died, or an end reset the session.
TimersOn == attacks > 0 \/ dies > 0 \/ rGone \/ sres = "error"

\* A frame of type t on a stream of kind k, epoch e, is a sealed record.
SealedOn(k, e, t) ==
    ~(k = "relay" /\ ((Mutant = "ack-outside-tls" /\ t = "ack") \/ (Mutant = "reattach-unsealed" /\ e > 1)))
Sealed(e, t) == SealedOn(kind[e], e, t)

Rec(e, x, t, n) == [q |-> IF Sealed(e, t) THEN sq[e][x] + 1 ELSE 0, t |-> t, n |-> n]
\* The end Other(x) writes a frame toward x on e (nothing once e failed there).
Put(e, x, t, n) ==
    IF fail[e][Other(x)] THEN UNCHANGED <<fl, sq>>
    ELSE /\ fl' = [fl EXCEPT ![e][x] = Append(@, Rec(e, x, t, n))]
         /\ sq' = [sq EXCEPT ![e][x] = IF Sealed(e, t) THEN @ + 1 ELSE @]

\* x can read e's next record; it is the next sealed one (or of a type
\* that is not sealed: the mutants').
Ready(x, e) == kind[e] # "none" /\ ~stall[e] /\ ~fail[e][x] /\ fl[e][x] # <<>>
Good(x, e) == ~Sealed(e, Head(fl[e][x]).t) \/ Head(fl[e][x]).q = xq[e][x] + 1
Took(x, e) == [xq EXCEPT ![e][x] = IF Sealed(e, Head(fl[e][x]).t) THEN @ + 1 ELSE @]
\* Both programs were told the session's end: no step after it changes
\* what they were told, so the model stops there.
Over == sres # "none" /\ rres # "none"
Live(x) == ~Over /\ (IF x = "S" THEN sres = "none" ELSE ~rGone)
Cur(x) == IF x = "S" THEN sEp ELSE rEp

Init ==
    /\ hi = 0 /\ sEp = 1 /\ sWait = FALSE /\ nxt = 0 /\ acked = 0 /\ sres = "none"
    /\ rEp = 1 /\ out = <<>> /\ rEnd = FALSE /\ rEndHere = FALSE /\ rAck = 0 /\ rGone = FALSE
    /\ got = 0 /\ rEOF = FALSE /\ rres = "none"
    /\ ep = 1 /\ kind = [e \in Epochs |-> IF e = 1 THEN "relay" ELSE "none"]
    /\ sq = [e \in Epochs |-> [x \in Ends |-> 0]] /\ xq = sq
    /\ fail = [e \in Epochs |-> [x \in Ends |-> FALSE]] /\ stall = [e \in Epochs |-> FALSE]
    /\ fl = [e \in Epochs |-> [x \in Ends |-> <<>>]]
    /\ attacks = 0 /\ dies = 0

\* S's program writes a byte; after the last it closes (the END is due).
Write ==
    /\ sres = "none" /\ hi < N /\ hi' = hi + 1
    /\ UNCHANGED <<sEp, sWait, nxt, acked, sres, sq, xq, fail, fl>> /\ UNCHANGED <<rVars, appVars, chVars, envVars>>

SendData ==
    /\ sres = "none" /\ ~sWait /\ nxt < hi /\ ~fail[sEp]["S"]
    /\ Put(sEp, "R", "data", nxt + 1) /\ nxt' = nxt + 1
    /\ UNCHANGED <<hi, sEp, sWait, acked, sres, xq, fail>> /\ UNCHANGED <<rVars, appVars, chVars, envVars>>

SendEnd ==
    /\ sres = "none" /\ ~sWait /\ hi = N /\ nxt = N /\ ~fail[sEp]["S"]
    /\ Put(sEp, "R", "end", N) /\ nxt' = N + 1
    /\ UNCHANGED <<hi, sEp, sWait, acked, sres, xq, fail>> /\ UNCHANGED <<rVars, appVars, chVars, envVars>>

\* The client opens a stream: a move at any time, the fallback once its
\* stream failed. Its OPEN carries R's count when R is the client.
Open(k) ==
    /\ ep < MaxEpoch /\ k \in Kinds /\ Live(Decider)
    /\ LET e == ep + 1
           n == IF Decider = "S" THEN 0 ELSE RPos
           x == Other(Decider) IN
       /\ ep' = e /\ kind' = [kind EXCEPT ![e] = k]
       /\ fl' = [fl EXCEPT ![e][x] = <<[q |-> IF SealedOn(k, e, "open") THEN 1 ELSE 0, t |-> "open", n |-> n]>>]
       /\ sq' = [sq EXCEPT ![e][x] = IF SealedOn(k, e, "open") THEN 1 ELSE 0]
       /\ IF Decider = "S"
          THEN sEp' = e /\ sWait' = TRUE /\ UNCHANGED <<rEp, rAck, rEndHere>>
          ELSE rEp' = e /\ rAck' = RPos /\ rEndHere' = (RPos > Len(out)) /\ UNCHANGED <<sEp, sWait>>
    /\ UNCHANGED <<hi, nxt, acked, sres, out, rEnd, rGone, xq, fail, stall>> /\ UNCHANGED <<appVars, envVars>>
Fallback == fail[Cur(Decider)][Decider] /\ \E k \in Kinds : Open(k)

\* The server R takes the client's OPEN on a newer stream and answers RESUME
\* with its count; it reads only that stream from now on.
RAttach(e) ==
    /\ Decider = "S" /\ Live("R") /\ Ready("R", e) /\ Good("R", e) /\ Head(fl[e]["R"]).t = "open"
    /\ e > rEp \/ (Mutant = "stale-attach" /\ e # rEp)
    /\ rEp' = e /\ rAck' = RPos /\ rEndHere' = (RPos > Len(out))
    /\ xq' = Took("R", e)
    /\ fl' = [fl EXCEPT ![e]["R"] = Tail(@), ![e]["S"] = Append(@, Rec(e, "S", "resume", RPos))]
    /\ sq' = [sq EXCEPT ![e]["S"] = IF Sealed(e, "resume") THEN @ + 1 ELSE @]
    /\ UNCHANGED <<out, rEnd, rGone, fail>> /\ UNCHANGED <<sVars, appVars, chVars, envVars>>

\* The server S takes the client's OPEN(n): it goes on from n.
SAttach(e) ==
    /\ Decider = "R" /\ sres = "none" /\ Ready("S", e) /\ Good("S", e) /\ Head(fl[e]["S"]).t = "open"
    /\ e > sEp \/ (Mutant = "stale-attach" /\ e # sEp)
    /\ LET n == Head(fl[e]["S"]).n IN
       IF n >= acked /\ n <= Sendable
       THEN /\ sEp' = e /\ sWait' = FALSE /\ acked' = n
            /\ nxt' = IF Mutant = "resume-own-count" THEN nxt ELSE n
            /\ sres' = IF n = N + 1 THEN "clean" ELSE sres
       ELSE sres' = "error" /\ UNCHANGED <<sEp, sWait, acked, nxt>>
    /\ xq' = Took("S", e) /\ fl' = [fl EXCEPT ![e]["S"] = Tail(@)]
    /\ UNCHANGED <<hi, sq, fail>> /\ UNCHANGED <<rVars, appVars, chVars, envVars>>

\* S takes its stream's next record: R's count (ACK; the END's ends its
\* Close clean), the RESUME it waits for, or the session's reset (ABORT, or
\* a frame the protocol does not allow).
STake ==
    /\ sres = "none" /\ Ready("S", sEp) /\ Good("S", sEp)
    /\ LET r == Head(fl[sEp]["S"]) IN
       CASE r.t = "ack" /\ ~sWait /\ r.n <= nxt ->
              /\ acked' = Max(acked, r.n)
              /\ sres' = IF Max(acked, r.n) = N + 1 THEN "clean" ELSE sres
              /\ UNCHANGED <<nxt, sWait>>
         [] r.t = "resume" /\ Decider = "S" /\ sWait /\ r.n >= acked /\ r.n <= Sendable ->
              /\ acked' = r.n /\ sWait' = FALSE
              /\ nxt' = IF Mutant = "resume-own-count" THEN nxt ELSE r.n
              /\ sres' = IF r.n = N + 1 THEN "clean" ELSE sres
         [] OTHER -> sres' = "error" /\ UNCHANGED <<nxt, acked, sWait>>
    /\ xq' = Took("S", sEp) /\ fl' = [fl EXCEPT ![sEp]["S"] = Tail(@)]
    /\ UNCHANGED <<hi, sEp, sq, fail>> /\ UNCHANGED <<rVars, appVars, chVars, envVars>>

\* R takes its stream's next record: a byte, the END (its count is R's), or
\* the session's reset.
RTake(e) ==
    /\ Live("R") /\ Ready("R", e) /\ Good("R", e)
    /\ e = rEp \/ (Mutant = "read-stale" /\ e < rEp)
    /\ LET r == Head(fl[e]["R"]) IN
       CASE r.t = "data" /\ ~rEnd -> out' = Append(out, r.n) /\ UNCHANGED <<rEnd, rEndHere, rGone>>
         [] r.t = "end" /\ r.n = Len(out) -> rEnd' = TRUE /\ rEndHere' = TRUE /\ UNCHANGED <<out, rGone>>
         [] OTHER -> rGone' = TRUE /\ UNCHANGED <<out, rEnd, rEndHere>>
    /\ xq' = Took("R", e) /\ fl' = [fl EXCEPT ![e]["R"] = Tail(@)]
    /\ UNCHANGED <<rEp, rAck, sq, fail>> /\ UNCHANGED <<sVars, appVars, chVars, envVars>>

\* A record that is not the next sealed one (or no OPEN where a stream
\* starts): the channel's error, at that end.
TakeBad(x, e) ==
    /\ Live(x) /\ Ready(x, e)
    /\ e = Cur(x) \/ (x # Decider /\ e > Cur(x))
    /\ ~Good(x, e) \/ (e > Cur(x) /\ Head(fl[e][x]).t # "open")
    /\ fail' = [fail EXCEPT ![e][x] = TRUE] /\ fl' = [fl EXCEPT ![e][x] = <<>>]
    /\ UNCHANGED <<sq, xq>> /\ UNCHANGED <<sVars, rVars, appVars, chVars, envVars>>

\* R tells S its count.
Ack ==
    /\ Live("R") /\ AckPos > rAck /\ ~fail[rEp]["R"]
    /\ Put(rEp, "S", "ack", AckPos) /\ rAck' = AckPos
    /\ UNCHANGED <<rEp, out, rEnd, rEndHere, rGone, xq, fail>> /\ UNCHANGED <<sVars, appVars, chVars, envVars>>

\* R's program: it reads the bytes R took, then the end (END taken) or the
\* reset's error; or it stops before the end.
AppRead ==
    /\ rres = "none" /\ got < Len(out) /\ got' = got + 1
    /\ UNCHANGED <<rEOF, rres, sq, xq, fail, fl>> /\ UNCHANGED <<sVars, rVars, chVars, envVars>>
AppEOF ==
    /\ rres = "none" /\ got = Len(out) /\ (rEnd \/ (Mutant = "cut-reads-eof" /\ rGone))
    /\ rEOF' = TRUE /\ rres' = "eof"
    /\ UNCHANGED <<got, sq, xq, fail, fl>> /\ UNCHANGED <<sVars, rVars, chVars, envVars>>
AppErr ==
    /\ rres = "none" /\ got = Len(out) /\ rGone /\ ~rEnd
    /\ rres' = "error"
    /\ UNCHANGED <<got, rEOF, sq, xq, fail, fl>> /\ UNCHANGED <<sVars, rVars, chVars, envVars>>
AppStop ==
    /\ MaxStop > 0 /\ rres = "none" /\ ~rGone /\ ~(rEnd /\ got = Len(out))
    /\ rres' = "stopped" /\ rGone' = TRUE /\ Put(rEp, "S", "abort", 0)
    /\ UNCHANGED <<rEp, out, rEnd, rEndHere, rAck, got, rEOF, xq, fail>> /\ UNCHANGED <<sVars, chVars, envVars>>

\* A bound passed: the close bound with nothing heard, the detach bound
\* with no stream, or the end of a session that cannot re-attach. The end
\* resets the session; its ABORT goes out if its stream still takes it.
GiveUp(x) ==
    /\ TimersOn
    /\ IF x = "S"
       THEN /\ sres = "none" /\ Mutant # "close-unbounded"
            /\ sres' = "error" /\ Put(sEp, "R", "abort", 0) /\ UNCHANGED rGone
       ELSE /\ ~rGone /\ rres = "none"
            /\ rGone' = TRUE /\ Put(rEp, "S", "abort", 0) /\ UNCHANGED sres
    /\ UNCHANGED <<hi, sEp, sWait, nxt, acked, rEp, out, rEnd, rEndHere, rAck, xq, fail>> /\ UNCHANGED <<appVars, chVars, envVars>>

\* The relay, on a relayed stream e, toward x.
Hostile(e) == ~Over /\ kind[e] = "relay" /\ attacks < MaxAttack /\ attacks' = attacks + 1
Drop(e, x) ==
    /\ Hostile(e)
    /\ \E i \in 1..Len(fl[e][x]) :
         fl' = [fl EXCEPT ![e][x] = SubSeq(@, 1, i - 1) \o SubSeq(@, i + 1, Len(@))]
    /\ UNCHANGED <<sq, xq, fail, dies>> /\ UNCHANGED <<sVars, rVars, appVars, chVars>>
Swap(e, x) ==
    /\ Hostile(e) /\ Len(fl[e][x]) >= 2
    /\ fl' = [fl EXCEPT ![e][x] = <<@[2], @[1]>> \o SubSeq(@, 3, Len(@))]
    /\ UNCHANGED <<sq, xq, fail, dies>> /\ UNCHANGED <<sVars, rVars, appVars, chVars>>
Replay(e, x) ==
    /\ Hostile(e) /\ fl[e][x] # <<>>
    /\ fl' = [fl EXCEPT ![e][x] = <<Head(@)>> \o @]
    /\ UNCHANGED <<sq, xq, fail, dies>> /\ UNCHANGED <<sVars, rVars, appVars, chVars>>
\* What the relay writes itself: it holds no channel's key, so its record
\* carries no number (q 0).
Forged(x) ==
    IF x = "S"
    THEN {[q |-> 0, t |-> "ack", n |-> N + 1], [q |-> 0, t |-> IF Decider = "S" THEN "resume" ELSE "open", n |-> N + 1]}
    ELSE {[q |-> 0, t |-> "data", n |-> 0], [q |-> 0, t |-> "end", n |-> Len(out)]}
Forge(e, x) ==
    /\ Hostile(e)
    /\ \E r \in Forged(x) : fl' = [fl EXCEPT ![e][x] = <<r>> \o @]
    /\ UNCHANGED <<sq, xq, fail, dies>> /\ UNCHANGED <<sVars, rVars, appVars, chVars>>
Cut(e, x) ==
    /\ Hostile(e) /\ ~fail[e][x]
    /\ fail' = [fail EXCEPT ![e][x] = TRUE] /\ fl' = [fl EXCEPT ![e][x] = <<>>]
    /\ UNCHANGED <<sq, xq, dies>> /\ UNCHANGED <<sVars, rVars, appVars, chVars>>
Stall(e) ==
    /\ Hostile(e) /\ ~stall[e] /\ stall' = [stall EXCEPT ![e] = TRUE]
    /\ UNCHANGED <<ep, kind, sq, xq, fail, fl, dies>> /\ UNCHANGED <<sVars, rVars, appVars>>

\* The network: a direct path dies, every record in flight on it lost.
Die(e) ==
    /\ ~Over /\ kind[e] = "direct" /\ dies < MaxDie /\ ~(fail[e]["S"] /\ fail[e]["R"])
    /\ dies' = dies + 1
    /\ fail' = [fail EXCEPT ![e] = [x \in Ends |-> TRUE]] /\ fl' = [fl EXCEPT ![e] = [x \in Ends |-> <<>>]]
    /\ UNCHANGED <<sq, xq, attacks>> /\ UNCHANGED <<sVars, rVars, appVars, chVars>>

Next ==
    \/ Write \/ SendData \/ SendEnd \/ STake \/ Ack
    \/ \E k \in Kinds : Open(k)
    \/ \E e \in Epochs : RAttach(e) \/ SAttach(e) \/ RTake(e) \/ Stall(e) \/ Die(e)
    \/ \E e \in Epochs, x \in Ends : TakeBad(x, e) \/ Drop(e, x) \/ Swap(e, x) \/ Replay(e, x) \/ Forge(e, x) \/ Cut(e, x)
    \/ AppRead \/ AppEOF \/ AppErr \/ AppStop
    \/ \E x \in Ends : GiveUp(x)

\* Every step of the ends is taken while enabled, a record in flight is
\* delivered (a relay that holds one for good stalls the stream), the
\* client falls back, a bound fires. The relay's hostile steps, a path's
\* death, a move and the program's stop are free choices.
Fairness ==
    /\ WF_vars(Write) /\ WF_vars(SendData) /\ WF_vars(SendEnd) /\ WF_vars(STake) /\ WF_vars(Ack)
    /\ WF_vars(\E e \in Epochs : RAttach(e)) /\ WF_vars(\E e \in Epochs : SAttach(e))
    /\ WF_vars(\E e \in Epochs : RTake(e)) /\ WF_vars(\E e \in Epochs, x \in Ends : TakeBad(x, e))
    /\ WF_vars(Fallback)
    /\ WF_vars(AppRead) /\ WF_vars(AppEOF) /\ WF_vars(AppErr)
    /\ WF_vars(GiveUp("S")) /\ WF_vars(GiveUp("R"))

Spec == Init /\ [][Next]_vars /\ Fairness

Frames == [q : 0..(2 * N + 6), t : {"data", "end", "ack", "open", "resume", "abort"}, n : 0..(N + 1)]
TypeOK ==
    /\ hi \in 0..N /\ sEp \in Epochs /\ sWait \in BOOLEAN /\ nxt \in 0..(N + 1) /\ acked \in 0..(N + 1)
    /\ sres \in {"none", "clean", "error"}
    /\ rEp \in Epochs /\ out \in Seq(0..N) /\ rEnd \in BOOLEAN /\ rEndHere \in BOOLEAN /\ rAck \in 0..(N + 1)
    /\ rGone \in BOOLEAN /\ got \in 0..Len(out) /\ rEOF \in BOOLEAN
    /\ rres \in {"none", "eof", "error", "stopped"}
    /\ ep \in Epochs /\ \A e \in Epochs : kind[e] \in {"none", "relay", "direct"} /\ (kind[e] # "none" <=> e <= ep)
    /\ \A e \in Epochs, x \in Ends :
         /\ fail[e][x] \in BOOLEAN /\ xq[e][x] <= sq[e][x]
         /\ \A i \in 1..Len(fl[e][x]) : fl[e][x][i] \in Frames
    /\ attacks \in 0..MaxAttack /\ dies \in 0..MaxDie

\* What R's path layer took (so what its program reads) is a prefix of
\* what S's program wrote: no byte lost, twice, out of order or made up,
\* across any switch of path.
Prefix == \A i \in 1..Len(out) : out[i] = i

\* S frees only what R holds; the END only once R's program read it.
NoLoss == acked <= Len(out) + (IF rEOF THEN 1 ELSE 0)

\* S's Close is clean only once R's program read every byte and the end.
Confirmed == sres = "clean" => (rres = "eof" /\ got = N)

\* R's program reads a clean end only after every byte S's program wrote.
CutIsError == rres = "eof" => (hi = N /\ got = N /\ Len(out) = N)

\* A session over whose stream did not all reach R's program is an error
\* at both ends: the relay's cut or tail drop is never a clean end.
BothErr == (sres # "none" /\ rres # "none" /\ (got < hi \/ ~rEOF)) => (sres = "error" /\ rres # "eof")

\* Both programs are told the session's end, whatever the relay does.
SessionEnds == <>(sres # "none" /\ rres # "none")

\* With nothing going wrong the session ends clean at both ends, across
\* any move (ConfirmedEndLive.cfg: no hostile step, no death, no stop).
Completes == <>(sres = "clean" /\ rres = "eof")

\* Witnesses (scripts/spec.sh mutants: TLC must violate each).
W_Clean == sres # "clean"
\* clean on a direct path, and clean after the relay's hostile step or a
\* direct path's death (ConfirmedEndMove.cfg: the fallback to the relay)
W_CleanDirect == ~(sres = "clean" /\ kind[rEp] = "direct")
W_Healed == ~(sres = "clean" /\ attacks > 0 /\ ep > 1)
\* R's program has it all, S's is told an error: the acknowledgement was
\* cut (sent, not confirmed: no protocol can do better)
W_Unconfirmed == ~(sres = "error" /\ rres = "eof")
\* the tail dropped: an error at both ends
W_TailDrop == ~(sres = "error" /\ rres = "error" /\ hi = N /\ got < N /\ attacks > 0)
\* a record refused by its number: the channel's error at R, at S
W_RefusedAtR == ~(\E e \in Epochs : fail[e]["R"] /\ xq[e]["R"] < sq[e]["R"] /\ fl[e]["R"] = <<>> /\ attacks = 1 /\ ~stall[e] /\ rres = "error")
W_RefusedAtS == ~(\E e \in Epochs : fail[e]["S"] /\ attacks = 1 /\ ~stall[e] /\ sres = "error" /\ nxt = N + 1 /\ rres = "eof")
W_Stopped == ~(rres = "stopped" /\ sres = "error")
W_DirectDied == ~(dies > 0 /\ sres = "clean")
=============================================================================

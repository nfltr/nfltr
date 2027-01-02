------------------------------ MODULE CodeJoin ------------------------------
(* Which join spends a share's single attempt when a code's number can be  *)
(* split more than one way (spec/README.md "CodeJoin.tla").   *)
(* A share code's number is the relay's channel, then the relay id in      *)
(* code_relay_digits digits (relaylist.List.Number); during a change of    *)
(* that length a receiver tries the current split, then the previous one   *)
(* (List.Resolve), and a receiver pointed at one relay (--relay, the       *)
(* browser page's meta tag) sends every split to that relay. A wrong split *)
(* names another channel, and that channel may hold someone else's live    *)
(* share: its first claim burns it. So the open records the relay id and   *)
(* digits the sender wrote into the code, the join carries the relay id    *)
(* and digits the receiver assumed, and the relay spends the attempt only  *)
(* when both match; any other join is answered "unknown" and changes       *)
(* nothing. A relay on no list (a lab, a local test, a self-hosted relay)  *)
(* is named by the reserved all-nines id at the code's length (9 for one   *)
(* digit, 99 for two): "the relay this client is configured with"; no      *)
(* listed relay has that id (relaylist Validate, Go mutant).               *)
(* The model: listed relays 2 and 12 and one lab relay; lengths 1 and 2    *)
(* (relay 12 fits only 2); channels 1, 11 and 110, chosen so that a wrong  *)
(* split lands on a live share at the same relay (1102: 110 at relay 2     *)
(* with one digit, 11 at relay 2 with two) and at another relay id         *)
(* (112: 11 at relay 2 with one digit, 1 at relay 12 with two).            *)
EXTENDS Naturals, FiniteSets

CONSTANTS MaxShares, \* shares opened in a behaviour
          Mutant     \* "none", or a bug put back (spec/README.md)

Listed == {2, 12}
Lab == 0                    \* the relay process on no list
Procs == Listed \cup {Lab}
Digits == {1, 2}
Channels == {1, 11, 110}
Pow(d) == 10^d
Nines(d) == Pow(d) - 1      \* the reserved id: the configured relay
Fits(p, d) == p = Lab \/ p < Pow(d)
IdOf(p, d) == IF p = Lab THEN Nines(d) ELSE p
Num(ch, r, d) == ch * Pow(d) + r
None == [st |-> "none"]

VARIABLES
    sh,     \* proc -> channel -> the share: st "none", "open", "spent"; relay, digits as opened
    spends, \* ghost: every spend, the share's placement and the join's
    missed  \* ghost: a join that hit a live share and left it unspent

vars == <<sh, spends, missed>>

Share == [st : {"open", "spent"}, relay : Listed \cup {Nines(d) : d \in Digits}, digits : Digits]

TypeOK ==
    /\ \A p \in Procs, c \in Channels : sh[p][c] = None \/ sh[p][c] \in Share
    /\ missed \in BOOLEAN

Init ==
    /\ sh = [p \in Procs |-> [c \in Channels |-> None]]
    /\ spends = {}
    /\ missed = FALSE

(* A sender opens a share at proc p, writing its code with d digits: the   *)
(* relay picks a free channel; the open carries the id and length.         *)
Open(p, d, c) ==
    /\ Cardinality({x \in Procs \X Channels : sh[x[1]][x[2]] # None}) < MaxShares
    /\ Fits(p, d)
    /\ sh[p][c] = None
    /\ sh' = [sh EXCEPT ![p][c] = [st |-> "open", relay |-> IdOf(p, d), digits |-> d]]
    /\ UNCHANGED <<spends, missed>>

Match(s, r, d) ==
    CASE Mutant = "spend-on-mismatch" -> TRUE
      [] Mutant = "no-digits"        -> s.relay = r
      [] Mutant = "no-relay"         -> s.digits = d
      [] Mutant = "current-only"     -> s.relay = r /\ s.digits = d /\ d = 2
      [] OTHER                       -> s.relay = r /\ s.digits = d

(* The relay's step on a join of channel c naming relay id r and d digits *)
(* (TraceCodeJoin.tla checks the relay's recorded joins against it): it   *)
(* spends only on a match.                                                 *)
JoinAt(c, r, d, q) ==
    LET s == sh[q][c]
    IN /\ c \in Channels
       /\ r >= 1
       /\ s.st = "open"
       /\ IF Match(s, r, d)
            THEN /\ sh' = [sh EXCEPT ![q][c].st = "spent"]
                 /\ spends' = spends \cup {[sr |-> s.relay, sd |-> s.digits, jr |-> r, jd |-> d]}
                 /\ UNCHANGED missed
            ELSE /\ missed' = TRUE
                 /\ UNCHANGED <<sh, spends>>

(* A receiver holding the code n of a live share splits it with d digits   *)
(* (right or wrong) and joins at proc q: the split's relay by the list, or *)
(* the one relay it is pointed at.                                         *)
Join(n, d, q) == JoinAt(n \div Pow(d), n % Pow(d), d, q)

Codes == UNION {{Num(c, sh[p][c].relay, sh[p][c].digits) : c \in {x \in Channels : sh[p][x] # None}} : p \in Procs}

Next ==
    \/ \E p \in Procs, d \in Digits, c \in Channels : Open(p, d, c)
    \/ \E n \in Codes, d \in Digits, q \in Procs : Join(n, d, q)

Spec == Init /\ [][Next]_vars

(* The receiver holding share (p, c)'s code tries its splits, the current *)
(* and the previous one, at the share's relay (List.Resolve); fairness:   *)
(* while the share is open it keeps trying. A wrong split is answered     *)
(* "unknown" (missed); only the right one may end the attempt.            *)
TryCode(p, c) ==
    /\ sh[p][c] # None
    /\ \E d \in Digits : Join(Num(c, sh[p][c].relay, sh[p][c].digits), d, p)
LiveSpec == Spec /\ \A p \in Procs, c \in Channels : WF_vars(TryCode(p, c))

(* Only a join matching the share's relay id and digits spends the attempt. *)
OnlyMatchingSpends == \A e \in spends : e.jr = e.sr /\ e.jd = e.sd

(* Liveness (LiveSpec, CodeJoinLive.cfg): every opened share's attempt is *)
(* spent by its receiver's right split; a wrong split never leaves it     *)
(* unjoinable. Mutant "current-only": the relay matches only the current  *)
(* length, so a share opened during a digits change is never joined (no   *)
(* invariant sees it: nothing wrong is spent).                            *)
OpenEndsSpent == \A p \in Procs, c \in Channels :
    (sh[p][c] # None /\ sh[p][c].st = "open") ~> (sh[p][c].st = "spent")

(* Witnesses (each must be violated: the model reaches the case). *)
WitnessSpend == spends = {}
WitnessMissedLive == ~missed
WitnessLabSpend == \A e \in spends : e.sr \notin {Nines(d) : d \in Digits}
=============================================================================

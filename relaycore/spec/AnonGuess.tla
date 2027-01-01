------------------------------ MODULE AnonGuess ------------------------------
(* Guess accounting for share codes over their whole life (spec/README.md *)
(* "AnonGuess.tla").                                                             *)
(* AnonShare.tla bounds guesses per claim: one per party per session.      *)
(* This spec counts them per code, across a user's retypes, and counts     *)
(* codes burnt by outsiders who claim live channels.                       *)
(*                                                                         *)
(* A guess is one PAKE run that ends in a confirmation the guesser can     *)
(* check (CPace gives no offline test, spec/proverif anon_share.pv Q9).    *)
(* The sender runs at most one PAKE per code (Sender.Handshake). A hostile *)
(* relay answers every claim and plays the sender to the receiver, so each *)
(* time the user types the code again it gets one more guess, unless the  *)
(* receiver remembers the code (Mode "fix": a per-code attempt record).    *)
(* An outsider claims a channel with the relay's public placement (At); a  *)
(* claim that finds a live share burns it and is one guess against the     *)
(* sender. Claims are charged per source (IPv4 or IPv6 /64) per hour and,  *)
(* in Mode "fix", per aggregate prefix (IPv6 /48, IPv4 /24) per hour.      *)
(* The outsider is worst case here: it always knows which channel is live; *)
(* the channel pool's density (PoolSparse) is what makes a blind claim     *)
(* hit rarely, and the proposal turns it into an expected rate.            *)
(* Time is whole hours (Tick); a token bucket refilled hourly is the       *)
(* "at most N per hour window" the relay's rate.Limiter gives.             *)
EXTENDS Naturals, FiniteSets

CONSTANTS Codes,       \* the shares opened in a behaviour
          Groups,      \* outsider sources (an IPv4 address or an IPv6 /64),
                       \* one set per aggregate prefix (IPv6 /48, IPv4 /24)
          PerHour,     \* claims and opens per source per hour (30)
          PerPrefix,   \* claims per prefix per hour (Mode "fix")
          Hours,       \* hours in a behaviour
          MaxTypes,    \* times the user types one code
          RecvLimit,   \* PAKE runs a receiver allows per code (Mode "fix")
          Channels,    \* the pool to start with (999; 9 here)
          Density,     \* the pool keeps live * Density <= pool
          Mode,        \* "today" or "fix"
          Mutant       \* "none", or a bug put back (spec/README.md)

Sources == UNION Groups
Prefixes == Groups
PrefixOf(s) == CHOOSE g \in Groups : s \in g

VARIABLES hostile,   \* the relay is hostile (chosen once)
          st,        \* [Codes -> {"new", "open", "claimed", "gone"}]
          pool,      \* the channel range the last open drew from
          sRuns,     \* [Codes -> Nat]: the sender's PAKE runs
          rRuns,     \* [Codes -> Nat]: the receiver's PAKE runs (confirm-R sent)
          typed,     \* [Codes -> Nat]: times the user typed the code
          relayG,    \* [Codes -> Nat]: the hostile relay's guesses
          outG,      \* [Codes -> Nat]: outsiders' guesses
          srcUsed,   \* [Sources -> Nat]: claims charged this hour
          pfxUsed,   \* [Prefixes -> Nat]: claims charged this hour
          burnH,     \* [Prefixes -> Nat]: codes outsiders burnt this hour
          hour

vars == <<hostile, st, pool, sRuns, rRuns, typed, relayG, outG, srcUsed, pfxUsed, burnH, hour>>

Live == {c \in Codes : st[c] \in {"open", "claimed"}}

\* Rendezvous.pool: the start range, a digit more until the new code
\* keeps the density; "half-full" is the rule today (grow when the codes
\* in use reach half the range, before the new one is placed).
RECURSIVE Grow(_, _)
Grow(n, l) ==
    IF Mutant = "half-full" \/ Mode = "today"
    THEN IF l >= n \div 2 THEN Grow(n * 10 + 9, l) ELSE n
    ELSE IF (l + 1) * Density > n THEN Grow(n * 10 + 9, l) ELSE n

Init ==
    /\ hostile \in BOOLEAN
    /\ st = [c \in Codes |-> "new"]
    /\ pool = Channels
    /\ sRuns = [c \in Codes |-> 0]
    /\ rRuns = [c \in Codes |-> 0]
    /\ typed = [c \in Codes |-> 0]
    /\ relayG = [c \in Codes |-> 0]
    /\ outG = [c \in Codes |-> 0]
    /\ srcUsed = [s \in Sources |-> 0]
    /\ pfxUsed = [p \in Prefixes |-> 0]
    /\ burnH = [p \in Prefixes |-> 0]
    /\ hour = 0

Open(c) ==
    /\ st[c] = "new"
    /\ st' = [st EXCEPT ![c] = "open"]
    /\ pool' = IF Mutant = "no-grow" THEN pool ELSE Grow(Channels, Cardinality(Live))
    /\ UNCHANGED <<hostile, sRuns, rRuns, typed, relayG, outG, srcUsed, pfxUsed, burnH, hour>>

\* The share ends: done, expired or closed; its channel leaves the pool.
End(c) ==
    /\ st[c] \in {"open", "claimed"}
    /\ st' = [st EXCEPT ![c] = "gone"]
    /\ UNCHANGED <<hostile, pool, sRuns, rRuns, typed, relayG, outG, srcUsed, pfxUsed, burnH, hour>>

SenderFree(c) == sRuns[c] < 1 \/ Mutant = "sender-rearm"

\* The hostile relay plays the receiver to the sender: one guess.
RelayVsSender(c) ==
    /\ hostile
    /\ st[c] \in {"open", "claimed"}
    /\ SenderFree(c)
    /\ sRuns' = [sRuns EXCEPT ![c] = @ + 1]
    /\ relayG' = [relayG EXCEPT ![c] = @ + 1]
    /\ UNCHANGED <<hostile, st, pool, rRuns, typed, outG, srcUsed, pfxUsed, burnH, hour>>

\* The receiver refuses a PAKE for a code it already ran RecvLimit times
\* (Mode "fix": "this code was tried already; ask the sender for a new one").
RecvRefuses(c) == Mode = "fix" /\ Mutant # "no-memo" /\ rRuns[c] >= RecvLimit

\* The user types the code (again). An honest relay answers the first claim
\* and refuses later ones; a hostile one answers every claim and plays the
\* sender: one guess per receiver PAKE.
Type(c) ==
    /\ st[c] # "new"
    /\ typed[c] < MaxTypes
    /\ typed' = [typed EXCEPT ![c] = @ + 1]
    /\ IF hostile
       THEN IF RecvRefuses(c)
            THEN UNCHANGED <<rRuns, relayG, sRuns, st>>
            ELSE /\ rRuns' = [rRuns EXCEPT ![c] = @ + 1]
                 /\ relayG' = [relayG EXCEPT ![c] = @ + 1]
                 /\ UNCHANGED <<sRuns, st>>
       ELSE IF st[c] = "open" /\ ~RecvRefuses(c)
            THEN /\ st' = [st EXCEPT ![c] = "claimed"]
                 /\ rRuns' = [rRuns EXCEPT ![c] = @ + 1]
                 /\ sRuns' = [sRuns EXCEPT ![c] = IF SenderFree(c) THEN @ + 1 ELSE @]
                 /\ UNCHANGED relayG
            ELSE UNCHANGED <<rRuns, relayG, sRuns, st>>
    /\ UNCHANGED <<hostile, pool, outG, srcUsed, pfxUsed, burnH, hour>>

Charged(s) ==
    /\ srcUsed[s] < PerHour
    /\ (Mode = "fix" /\ Mutant # "no-prefix") => pfxUsed[PrefixOf(s)] < PerPrefix
    /\ srcUsed' = [srcUsed EXCEPT ![s] = @ + 1]
    /\ pfxUsed' = [pfxUsed EXCEPT ![PrefixOf(s)] = @ + 1]

\* An outsider claims a live share's channel: it burns the code and runs
\* one PAKE with the sender (if the sender is still free). An honest relay
\* answers only the first claim ("second-claim": a claimed code answers again).
OutsiderHit(s, c) ==
    /\ hour < Hours
    /\ ~hostile
    /\ st[c] = "open" \/ (Mutant = "second-claim" /\ st[c] = "claimed")
    /\ Charged(s)
    /\ st' = [st EXCEPT ![c] = "claimed"]
    /\ burnH' = [burnH EXCEPT ![PrefixOf(s)] = @ + IF st[c] = "open" THEN 1 ELSE 0]
    /\ outG' = [outG EXCEPT ![c] = @ + 1]
    /\ sRuns' = [sRuns EXCEPT ![c] = IF SenderFree(c) THEN @ + 1 ELSE @]
    /\ UNCHANGED <<hostile, pool, rRuns, typed, relayG, hour>>

\* A claim that names no live share: charged, changes nothing else.
OutsiderMiss(s) ==
    /\ hour < Hours
    /\ Charged(s)
    /\ UNCHANGED <<hostile, st, pool, sRuns, rRuns, typed, relayG, outG, burnH, hour>>

Tick ==
    /\ hour < Hours
    /\ hour' = hour + 1
    /\ srcUsed' = [s \in Sources |-> 0]
    /\ pfxUsed' = [p \in Prefixes |-> 0]
    /\ burnH' = [p \in Prefixes |-> 0]
    /\ UNCHANGED <<hostile, st, pool, sRuns, rRuns, typed, relayG, outG>>

Next ==
    \/ \E c \in Codes : Open(c) \/ End(c) \/ RelayVsSender(c) \/ Type(c)
    \/ \E s \in Sources : OutsiderMiss(s) \/ \E c \in Codes : OutsiderHit(s, c)
    \/ Tick

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ hostile \in BOOLEAN
    /\ st \in [Codes -> {"new", "open", "claimed", "gone"}]
    /\ \A c \in Codes : sRuns[c] \in Nat /\ rRuns[c] \in Nat /\ relayG[c] \in Nat /\ outG[c] \in Nat

\* N: a hostile relay gets at most one guess against the sender and
\* RecvLimit against the receiver per code, over the code's whole life,
\* however often the user types it.
RelayGuesses == \A c \in Codes : relayG[c] <= 1 + RecvLimit

\* An outsider gets at most one guess per code (it must win the first claim).
OutsiderGuesses == \A c \in Codes : outG[c] <= 1

\* X: outsiders burn at most PerPrefix codes per prefix per hour (worst
\* case: every claim hits); the expected rate is PerPrefix / Density.
BurnRate == \A p \in Prefixes : burnH[p] <= PerPrefix

\* The pool the last open drew from keeps the live codes sparse.
PoolSparse == Cardinality(Live) * Density <= pool

\* The sender runs one PAKE per code.
SenderOnce == \A c \in Codes : sRuns[c] <= 1

\* Witnesses (each must be violated: the bounds are reached, not vacuous).
WitnessRelayMax == \A c \in Codes : relayG[c] < 1 + RecvLimit
WitnessBurnMax == \A p \in Prefixes : burnH[p] < PerPrefix
WitnessOutsiderGuess == \A c \in Codes : outG[c] = 0
WitnessPoolGrows == pool = Channels
=============================================================================

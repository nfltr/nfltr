----------------------------- MODULE QUICBudget -----------------------------
(***************************************************************************)
(* The share relay's one receive budget over its QUIC carrier connections *)
(* (core/anonshare/budget.go, quic.go).                                    *)
(* A                            connection the relay accepts is granted   *)
(* its first window (Init) out of the budget, or refused when the budget  *)
(* cannot hold it (the party's race falls back to the HTTPS stream). Its  *)
(* window grows (quic-go's auto-tuning, a step at a time up to Max) only  *)
(* while its reader keeps up, and each step is asked of the budget first  *)
(* (AllowConnectionWindowIncrease). A share whose receiver stopped        *)
(* reading is stalled: the relay stops reading its sender (Room), so its  *)
(* window never grows. A closed connection gives its window back.         *)
(* Charge: the budget is the relay's box (GOMEMLIMIT less 15 % and its    *)
(* idle RSS) less Reserve, what its admission cap holds for shares on TCP *)
(* (TCPCost each, 1.5 MiB: a share's TCP base and its carrier's keep up  *)
(* to the free floor, its stalled worst case; TFill: a stalled receiver's *)
(* socket takes the floor, charged nowhere else); a connection (a QUIC  *)
(* leg) is charged Init, what it holds at its worst (3.25 MiB: check-     *)
(* scaling's stalled QUIC transfer, 2.83-3.11 MiB with the hop resume's   *)
(* keep in it, rounded up to 256 KiB); win is what it holds.              *)
(* Notice: the relay tells a TCP leg to move to QUIC (NoticeMigrate) only *)
(* when the pool holds one more leg now (QUICCarriers.Room); without room *)
(* the leg is not told and stays on TCP. Keep: what the relay wrote on a *)
(* leg and holds until the party's ACK (the hop resume) past the receiver *)
(* first window (in Init) is asked of the budget before the write;       *)
(* refused, the relay writes no more until an ACK frees some (a stalled  *)
(* receiver sends none). TKeep: a share's TCP carrier's keep past its    *)
(* free floor (tcpKeepFree, the reader's ACK interval), asked of the same *)
(* budget the same way; the carrier's end gives it back. Join: a pool   *)
(* carrier (a 2nd..PoolMax-th TCP connection of a share's end,            *)
(* Carrier-Pool join) is charged PoolCost before its 101, or refused with *)
(* nothing else changed; Leave (its end) gives it back. Units of 256 KiB *)
(* in the model.                                                         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Conns,   \* connection ids
    Box,     \* the relay's box budget
    TCPCost, \* a share's charge on TCP (mutant tcp-cost charges a leg it)
    TBase,   \* what a share on TCP holds without its carrier's keep
    TKeepFree, \* its TCP carrier's keep held uncharged (tcpKeepFree)
    Init,    \* a connection's charge: what a QUIC leg holds at its worst
    Max,     \* the most one connection's window grows to
    KeepMax, \* the most a leg's keep grows past its first window
    TKeepMax, \* the most a TCP carrier's keep grows past its free floor
    PoolMax, \* the most pool carriers a share's end holds beside its first
    PoolCost, \* a pool carrier's charge (its held frame and buffers)
    Mutant   \* "none", or a bug put back (spec/README.md)

VARIABLES
    st,       \* "new", "open", "refused", "closed"
    win,      \* the connection's granted receive window
    stalled,  \* its share's egress is blocked (the relay stopped reading it)
    atStall,  \* its window when it stalled
    granted,  \* the budget's count: windows granted, every connection
    keep,     \* the leg's keep past the receiver's first window, charged
    tkeep,    \* the share's TCP carrier's keep past tcpKeepFree, charged
    tfree,    \* the share's TCP carrier's keep inside tcpKeepFree (in TCPCost)
    told,     \* the relay told the leg's TCP carrier to move (NoticeMigrate)
    toldFull, \* a leg was told while the pool held no room for it
    pool      \* one share's end's pool carriers, each charged PoolCost

vars == <<st, win, stalled, atStall, granted, keep, tkeep, tfree, told, toldFull, pool>>
\* A share's charge on TCP (the bug: its base alone, the keep uncharged).
ShareCost == IF Mutant = "share-tcp-base" THEN TBase ELSE TCPCost
\* The admission cap's reserve: each connection stands for a share too.
Reserve == Cardinality(Conns) * ShareCost
\* The QUIC legs' pool: what the shares' reserve leaves of the box.
Budget == Box - Reserve
\* What Accept charges a leg (the bug: a TCP share's cost).
Charge == IF Mutant = "tcp-cost" THEN TCPCost ELSE Init

RECURSIVE SumOver(_, _)
SumOver(f, S) == IF S = {} THEN 0 ELSE LET c == CHOOSE x \in S : TRUE IN f[c] + SumOver(f, S \ {c})

Open == {c \in Conns : st[c] = "open"}
\* What the pool carriers hold (the bug: joined uncharged).
PoolHeld == pool * PoolCost

TypeOK ==
    /\ st \in [Conns -> {"new", "open", "refused", "closed"}]
    /\ win \in [Conns -> 0..Max]
    /\ stalled \in [Conns -> BOOLEAN]
    /\ atStall \in [Conns -> 0..Max]
    /\ granted \in Nat
    /\ keep \in [Conns -> 0..KeepMax]
    /\ tkeep \in [Conns -> 0..TKeepMax]
    /\ tfree \in [Conns -> {0, TKeepFree}]
    /\ told \in [Conns -> BOOLEAN]
    /\ toldFull \in BOOLEAN
    /\ pool \in 0..PoolMax

Init0 ==
    /\ st = [c \in Conns |-> "new"]
    /\ win = [c \in Conns |-> 0]
    /\ stalled = [c \in Conns |-> FALSE]
    /\ atStall = [c \in Conns |-> 0]
    /\ granted = 0
    /\ keep = [c \in Conns |-> 0]
    /\ tkeep = [c \in Conns |-> 0]
    /\ tfree = [c \in Conns |-> 0]
    /\ told = [c \in Conns |-> FALSE]
    /\ toldFull = FALSE
    /\ pool = 0

\* serveDown's NoticeMigrate to a TCP leg the relay measured bad, asked of
\* QUICCarriers.Room first (the leg dials its QUIC connection after it).
Notice(c) ==
    /\ st[c] = "new" /\ ~told[c]
    /\ granted + Charge <= Budget \/ Mutant = "notice-no-room"
    /\ told' = [told EXCEPT ![c] = TRUE]
    /\ toldFull' = (toldFull \/ granted + Charge > Budget)
    /\ UNCHANGED <<st, win, stalled, atStall, granted, keep, tkeep, tfree, pool>>

\* ServedPeer: the first window out of the budget, or refused.
Accept(c) ==
    /\ st[c] = "new"
    /\ IF granted + Charge <= Budget \/ Mutant = "admit-over"
       THEN /\ st' = [st EXCEPT ![c] = "open"]
            /\ win' = [win EXCEPT ![c] = Init]
            /\ granted' = granted + Charge
       ELSE /\ st' = [st EXCEPT ![c] = "refused"]
            /\ UNCHANGED <<win, granted, tkeep, tfree>>
    /\ UNCHANGED <<stalled, atStall, keep, told, toldFull, tkeep, tfree, pool>>

\* Auto-tuning asks AllowConnectionWindowIncrease for d more.
Grow(c, d) ==
    /\ st[c] = "open"
    /\ ~stalled[c] \/ Mutant = "stalled-grows"
    /\ win[c] + d <= Max
    /\ IF granted + d <= Budget \/ Mutant = "grow-over"
       THEN /\ win' = [win EXCEPT ![c] = win[c] + d]
            /\ granted' = granted + d
       ELSE UNCHANGED <<win, granted, tkeep, tfree>>
    /\ UNCHANGED <<st, stalled, atStall, keep, told, toldFull, tkeep, tfree, pool>>

Stall(c) ==
    /\ st[c] = "open" /\ ~stalled[c]
    /\ stalled' = [stalled EXCEPT ![c] = TRUE]
    /\ atStall' = [atStall EXCEPT ![c] = win[c]]
    /\ UNCHANGED <<st, win, granted, keep, told, toldFull, tkeep, tfree, pool>>

Unstall(c) ==
    /\ stalled[c]
    /\ stalled' = [stalled EXCEPT ![c] = FALSE]
    /\ UNCHANGED <<st, win, atStall, granted, keep, told, toldFull, tkeep, tfree, pool>>

\* The connection ends (done, broken, or the stalled cap closed it).
Close(c) ==
    /\ st[c] = "open"
    /\ st' = [st EXCEPT ![c] = "closed"]
    /\ win' = [win EXCEPT ![c] = 0]
    /\ granted' = IF Mutant = "leak" THEN granted ELSE granted - win[c] - keep[c]
    /\ keep' = [keep EXCEPT ![c] = 0]
    /\ stalled' = [stalled EXCEPT ![c] = FALSE]
    /\ UNCHANGED <<atStall, told, toldFull, tkeep, tfree, pool>>


\* serveDown keeps d more of what it writes on c (keepRoom, keepCharge.fit):
\* granted, or the write waits (backpressure: nothing changes, nothing
\* dropped).
Keep(c, d) ==
    /\ st[c] = "open"
    /\ keep[c] + d <= KeepMax
    /\ granted + d <= Budget \/ Mutant = "keep-unbudgeted"
    /\ keep' = [keep EXCEPT ![c] = keep[c] + d]
    /\ granted' = granted + d
    /\ UNCHANGED <<st, win, stalled, atStall, told, toldFull, tkeep, tfree, pool>>

\* The party's ACK frees d of c's keep; a receiver that stopped reading
\* (stalled) sends none.
KeepAck(c, d) ==
    /\ st[c] = "open" /\ ~stalled[c]
    /\ d <= keep[c]
    /\ keep' = [keep EXCEPT ![c] = keep[c] - d]
    /\ granted' = granted - d
    /\ UNCHANGED <<st, win, stalled, atStall, told, toldFull, tkeep, tfree, pool>>

\* A share's TCP carrier keeps d more of what it writes (keepChargeOf's own
\* grant, keepCharge.fit): granted, or the write waits; any time, beside
\* the share's QUIC leg or without one.
TKeep(c, d) ==
    /\ tfree[c] = TKeepFree
    /\ tkeep[c] + d <= TKeepMax
    /\ granted + d <= Budget \/ Mutant = "tcp-keep-uncharged"
    /\ tkeep' = [tkeep EXCEPT ![c] = tkeep[c] + d]
    /\ granted' = granted + d
    /\ UNCHANGED <<st, win, stalled, atStall, keep, told, toldFull, tfree, pool>>

\* The party's ACK, or the TCP carrier's end (keepCharge.done), frees d.
TKeepAck(c, d) ==
    /\ d <= tkeep[c]
    /\ tkeep' = [tkeep EXCEPT ![c] = tkeep[c] - d]
    /\ granted' = granted - d
    /\ UNCHANGED <<st, win, stalled, atStall, keep, told, toldFull, tfree, pool>>

\* A share's TCP carrier writes its keep's free floor (a stalled
\* receiver's socket takes it: no ACK frees it); the party's ACK or the
\* carrier's end frees it once the charged keep past it is gone.
TFill(c) ==
    /\ tfree[c] = 0
    /\ tfree' = [tfree EXCEPT ![c] = TKeepFree]
    /\ UNCHANGED <<st, win, stalled, atStall, granted, keep, tkeep, told, toldFull, pool>>

TDrain(c) ==
    /\ tfree[c] = TKeepFree /\ tkeep[c] = 0
    /\ tfree' = [tfree EXCEPT ![c] = 0]
    /\ UNCHANGED <<st, win, stalled, atStall, granted, keep, tkeep, told, toldFull, pool>>

\* Carrier-Pool join on the share's end (one share stands for each: the
\* charge is per connection, the same for every share): under PoolMax
\* and within the budget, charged before the 101; else refused (409),
\* nothing changes.
Join ==
    /\ pool < PoolMax \/ Mutant = "pool-uncapped"
    /\ granted + PoolCost <= Budget \/ Mutant = "pool-over"
    /\ pool' = pool + 1
    /\ granted' = IF Mutant = "pool-uncharged" THEN granted ELSE granted + PoolCost
    /\ UNCHANGED <<st, win, stalled, atStall, keep, tkeep, tfree, told, toldFull>>

\* A pool carrier ends (the party closed it, it broke, the share ended).
Leave ==
    /\ pool > 0
    /\ pool' = pool - 1
    /\ granted' = granted - PoolCost
    /\ UNCHANGED <<st, win, stalled, atStall, keep, tkeep, tfree, told, toldFull>>

Next ==
    \/ Join \/ Leave
    \/ \E c \in Conns : Notice(c) \/ Accept(c) \/ Stall(c) \/ Unstall(c) \/ Close(c) \/ TFill(c) \/ TDrain(c)
    \/ \E c \in Conns, d \in 1..Max : Grow(c, d)
    \/ \E c \in Conns, d \in 1..KeepMax : Keep(c, d) \/ KeepAck(c, d)
    \/ \E c \in Conns, d \in 1..TKeepMax : TKeep(c, d) \/ TKeepAck(c, d)

Spec == Init0 /\ [][Next]_vars

\* The relay never grants more than its budget.
WithinBudget == granted <= Budget
\* What the shares on TCP hold (their base and their keeps' free floors)
\* and what the legs hold stay inside the box: no QUIC leg takes room a
\* share on TCP would be admitted to.
WithinBox == Cardinality(Conns) * TBase + SumOver(tfree, Conns) + SumOver(win, Open) + SumOver(keep, Open) + SumOver(tkeep, Conns) <= Box + PoolHeld
\* The count is every open connection's window: nothing leaks.
Accounted == granted = SumOver(win, Open) + SumOver(keep, Open) + SumOver(tkeep, Conns) + PoolHeld
\* A stalled share never gets more credit.
StalledNoGrowth == \A c \in Conns : stalled[c] => win[c] = atStall[c]
\* No leg is told to move to QUIC when the pool cannot hold it.
NoticeWithRoom == ~toldFull

\* Witnesses (non-vacuity): each must be violated (spec.sh).
WitnessFull == granted < Budget
WitnessRefused == \A c \in Conns : st[c] # "refused"
WitnessGrown == \A c \in Conns : win[c] < Max
WitnessStalledHeld == ~\E c \in Conns : stalled[c] /\ win[c] > Init
WitnessKept == \A c \in Conns : keep[c] = 0
WitnessTKept == \A c \in Conns : tkeep[c] = 0
WitnessTFree == \A c \in Conns : tfree[c] = 0
WitnessKeepHeld == ~\E c \in Conns : stalled[c] /\ keep[c] > 0
WitnessTold == \A c \in Conns : ~told[c]
WitnessJoined == pool = 0
WitnessPoolFull == pool < PoolMax
WitnessNoRoom == ~\E c \in Conns : st[c] = "new" /\ ~told[c] /\ granted + Charge > Budget
=============================================================================

----------------------------- MODULE OneShotUse -----------------------------
(***************************************************************************)
(* Which use of a one-shot key (an invite's join, an add code's redeem)   *)
(* the member log takes: the rule every member replays, so it can never   *)
(* be made stricter later (a member that refused an entry the others hold *)
(* would leave the chain there). MemberLog.tla holds who may sign what    *)
(* and the fork choice; here is one chain and the end of a one-shot key:  *)
(* its cancel, its maker's end, its expiry.                               *)
(*                                                                        *)
(* The sequencer (the issuer) refuses a use past the key's expiry by its  *)
(* own clock. A sequencer taken over does not, and a member that reads    *)
(* the log later has no clock to tell. So the rule reads the entries' own *)
(* dates: a use is taken only when it is dated before the key's expiry    *)
(* and no entry since the key's own is dated past it (Skew allowed for    *)
(* the signers' clocks). The honest sequencer takes no entry dated more   *)
(* than Skew ahead of its clock, so an honest use is never refused by a   *)
(* date.                                                                  *)
(*                                                                        *)
(* The attacker holds every one-shot key (a leaked invite) and, once      *)
(* evil, sequences what it likes: it dates a use as it wants and cannot   *)
(* sign for the root or an admin.                                         *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Keys,       \* one-shot keys
    Life,       \* the life each names
    Skew,       \* the allowance for a signer's clock (orglog.MaxEntryAhead)
    MaxTime,
    MaxLen,
    Mutant

Makers == {"root", "admin"}

VARIABLES
    now,        \* the honest sequencer's clock
    chain,      \* the member log: [op, k, by, at, exp, t], t: when it was sequenced (history)
    evil,       \* the sequencer is taken over
    right       \* the chain's length when the honest sequencer's clock was put right (Wrong: it still takes any date)

vars == <<now, chain, evil, right>>
Wrong == MaxLen + 1

E(o, k, b, at, x) == [op |-> o, k |-> k, by |-> b, at |-> at, exp |-> x, t |-> now]
At(p, o, k) == {i \in DOMAIN p : p[i].op = o /\ p[i].k = k}
MadeAt(p, k) == CHOOSE i \in At(p, "make", k) : TRUE
\* The maker was undelegated or rotated out.
Gone(p, b) == \E i \in DOMAIN p : p[i].op = "end" /\ p[i].by = b

\* The rule every member replays: the use of k dated at, on the chain p.
Takes(p, k, at) ==
    /\ At(p, "make", k) # {}
    /\ At(p, "use", k) = {}
    /\ Mutant = "cancel-ignored" \/ At(p, "cancel", k) = {}
    /\ LET m == p[MadeAt(p, k)] IN
       /\ Mutant = "maker-gone-ignored" \/ ~Gone(p, m.by)
       /\ Mutant = "expiry-at-append-only" \/
          /\ at < m.exp + Skew
          /\ Mutant = "own-date-only" \/
             \A i \in DOMAIN p : (Mutant = "dates-before-the-key" \/ i > MadeAt(p, k))
                                  => p[i].at < m.exp + (IF Mutant = "no-allowance" THEN 0 ELSE Skew)

\* An entry's date the honest sequencer takes: any past one, none ahead.
Dates == 0..(MaxTime + Skew + 1)
Dated(at) == evil \/ right = Wrong \/ Mutant = "ahead-taken" \/ at <= now + Skew

Room == Len(chain) < MaxLen
Put(e) == chain' = Append(chain, e) /\ UNCHANGED <<now, evil, right>>

\* The root or an admin makes an invite or a code. (Its life is held to a
\* maximum by the honest sequencer: CodeScope.tla.)
Make(k, b) ==
    /\ Room /\ At(chain, "make", k) = {} /\ ~Gone(chain, b)
    /\ Put(E("make", k, b, now, now + Life))
\* The root or an admin cancels it.
Cancel(k) ==
    /\ Room /\ At(chain, "make", k) # {} /\ At(chain, "cancel", k) = {} /\ At(chain, "use", k) = {}
    /\ Put(E("cancel", k, "root", now, 0))
\* The root undelegates the admin, or a recovery key rotates the root out.
End(b) ==
    /\ Room /\ ~Gone(chain, b)
    /\ Put(E("end", "none", b, now, 0))
\* Any other entry (a machine added, moved, removed), its signer's clock
\* wrong or right. (The entries above are dated by a right clock: one
\* wrong date in the log is this action's.)
Other(at) == Room /\ Dated(at) /\ Put(E("other", "none", "root", at, 0))
\* A use, dated as its signer likes. The honest sequencer holds it to the
\* key's life by its own clock; one taken over sequences what members take.
Use(k, at) ==
    /\ Room /\ Dated(at)
    /\ Takes(chain, k, at)
    /\ evil \/ now < chain[MadeAt(chain, k)].exp
    /\ Put(E("use", k, k, at, 0))
TakeOver == ~evil /\ evil' = TRUE /\ UNCHANGED <<now, chain, right>>
Tick == now < MaxTime /\ now' = now + 1 /\ UNCHANGED <<chain, evil, right>>
\* The sequencer's clock was ahead, so an entry dated ahead is in the log;
\* its owner puts it right.
PutRight == right = Wrong /\ right' = Len(chain) /\ UNCHANGED <<now, chain, evil>>

Init == now = 0 /\ chain = <<>> /\ evil = FALSE /\ right \in {0, Wrong}
Next ==
    \/ \E k \in Keys, b \in Makers : Make(k, b)
    \/ \E k \in Keys : Cancel(k)
    \/ \E b \in Makers : End(b)
    \/ \E at \in Dates : Other(at)
    \/ \E k \in Keys, at \in Dates : Use(k, at)
    \/ TakeOver
    \/ Tick
    \/ PutRight
Spec == Init /\ [][Next]_vars

\* ---- Invariants ----
TypeOK ==
    /\ now \in 0..MaxTime /\ evil \in BOOLEAN /\ right \in 0..Wrong /\ Len(chain) <= MaxLen
    /\ \A i \in DOMAIN chain : chain[i].op \in {"make", "cancel", "end", "other", "use"} /\ chain[i].at \in Dates
Uses == {i \in DOMAIN chain : chain[i].op = "use"}
MakeOf(i) == MadeAt(chain, chain[i].k)

\* No use after its key's cancel, whoever sequences.
NoUseAfterCancel == \A i \in Uses : \A j \in At(chain, "cancel", chain[i].k) : j > i
\* No use after its key's maker ended, whoever sequences.
NoUseAfterMaker ==
    \A i \in Uses : \A j \in 1..(i - 1) : ~(chain[j].op = "end" /\ chain[j].by = chain[MakeOf(i)].by)
\* No use follows, on the chain, an entry dated past its key's expiry: the
\* late use of a sequencer taken over ends at the log's next entry.
NoUseAfterDate ==
    \A i \in Uses : /\ chain[i].at < chain[MakeOf(i)].exp + Skew
                    /\ \A j \in (MakeOf(i) + 1)..(i - 1) : chain[j].at < chain[MakeOf(i)].exp + Skew
\* While the sequencer is honest none is taken past the expiry.
NoLateUse == ~evil => \A i \in Uses : chain[i].t < chain[MakeOf(i)].exp
\* An open key works: whatever the dates of the entries before it (a clock
\* once wrong stops no key made since), a use signed now by a right clock,
\* or one Skew ahead, is taken.
OpenKeyWorks ==
    ~evil => \A k \in Keys :
        (/\ At(chain, "make", k) # {} /\ At(chain, "use", k) = {} /\ At(chain, "cancel", k) = {}
         /\ ~Gone(chain, chain[MadeAt(chain, k)].by)
         /\ MadeAt(chain, k) > right
         /\ now < chain[MadeAt(chain, k)].exp)
        => Takes(chain, k, now) /\ Takes(chain, k, now + Skew)
\* The honest sequencer's dates may be wrong only backwards.
NoneAhead == ~evil => \A i \in (right + 1)..Len(chain) : chain[i].at <= chain[i].t + Skew

\* ---- Witnesses: each must be violated ----
W_Used == Uses = {}
W_EvilUse == ~\E i \in Uses : evil /\ chain[i].t < chain[MakeOf(i)].exp
\* The residual: on a log with no entry dated past the expiry, a sequencer
\* taken over still adds one use of an expired key.
W_QuietLog == ~\E i \in Uses : chain[i].t >= chain[MakeOf(i)].exp + Skew
W_LateRefused == ~\E k \in Keys : /\ At(chain, "make", k) # {} /\ At(chain, "use", k) = {} /\ At(chain, "cancel", k) = {}
                                  /\ ~Gone(chain, chain[MadeAt(chain, k)].by) /\ evil
                                  /\ ~Takes(chain, k, 0)
\* A key made after an entry dated far ahead is used.
W_UsedAfterWrongDate == ~\E i \in Uses : ~evil /\ \E j \in 1..(MakeOf(i) - 1) : chain[j].at >= chain[MakeOf(i)].exp + Skew
W_SecondKeyUsed == ~\E i, j \in Uses : i # j
=============================================================================

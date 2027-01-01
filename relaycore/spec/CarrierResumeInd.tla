-------------------------- MODULE CarrierResumeInd --------------------------
(***************************************************************************)
(* An inductive invariant for CarrierResume.tla's resume/commit property   *)
(* Kept (what the consumer took is 1..n in order) and NoSilentGap, by Apalache for *)
(* every N, K and MaxCuts and every offset (acc, base, pos, rcv, skip,     *)
(* held and the frames' numbers are unbounded integers), not TLC's few    *)
(* (spec/README.md "CarrierResume.tla: the inductive invariant"; make     *)
(* spec-apalache). Apalache only: Gen is its operator.                   *)
(*                                                                         *)
(* IndInv holds initially and every step keeps it (each checked for one  *)
(* step from every state IndInv allows); with KeptInd (the consumer's    *)
(* frames) it implies Kept. The one bound left: Apalache's sequences have *)
(* a fixed capacity, so the carrier's frames, its ACKs and the consumer's *)
(* frames are at most Cap long in the states the step is checked from     *)
(* (IndInv is about neighbouring frames only; Cap = 4).                   *)
(***************************************************************************)
EXTENDS CarrierResume, Apalache

Cap == 4

ConstBase == N \in Nat /\ N >= 1 /\ K \in Nat /\ K >= 1 /\ MaxCuts \in Nat
ConstInit == ConstBase /\ Mutant = "none"

\* What the reader read and keeps (held: read, not yet taken).
R == rcv + (IF held # 0 THEN 1 ELSE 0)
\* The number of the next data frame the reader reads: the carrier's head
\* or, with nothing on it, the writer's next.
NextData == IF wire = <<>> THEN pos ELSE wire[1].v

IndInv ==
    /\ acc >= 0 /\ base >= 0 /\ pos >= 1 /\ rcv >= 0 /\ skip >= 0 /\ held >= 0
    /\ \A i \in DOMAIN wire : wire[i].k \in {"from", "data"} /\ wire[i].v >= 0
    \* the held frame is the next one, and nothing is skipped while held
    /\ held # 0 => held = rcv + 1 /\ skip = 0
    \* a cut carrier holds nothing and the reader holds nothing
    /\ ~on => wire = <<>> /\ held = 0
    \* FROM only at the carrier's head; then consecutive frames up to pos - 1
    /\ \A i \in DOMAIN wire : wire[i].k = "from" => i = 1
    /\ \A i \in DOMAIN wire : i > 1 => wire[i].k = "data" /\ wire[i].v = wire[i - 1].v + 1
    /\ wire # <<>> => wire[Len(wire)].v = pos - 1
    \* the reader's next data frame, skip duplicates first, is R + 1
    /\ (on /\ ~gap /\ (wire = <<>> \/ wire[1].k = "data")) => NextData = R + 1 - skip
    \* a relay that does not drain: no resume, so no skip, the reader never
    \* ahead of the writer, and only the first carrier's FROM(0)
    /\ ~drains => /\ skip = 0 /\ R <= pos - 1
                  /\ (wire # <<>> /\ wire[1].k = "from") => wire[1].v = 0 /\ R = 0
    \* NoSilentGap: a gap only after a drop or an unresumed cut; until one,
    \* nothing the writer forgot (base) or will resume from is past rcv
    /\ NoSilentGap
    /\ (~dropped /\ ~ucut) =>
          /\ base <= rcv
          /\ \A i \in DOMAIN acks : acks[i] <= rcv
          /\ (wire # <<>> /\ wire[1].k = "from") => wire[1].v <= rcv

\* The consumer's frames: Kept (over DOMAIN got, which is 1..Len(got):
\* Apalache takes no 1..Len(got)), and as many as the reader counted.
KeptD == \A i \in DOMAIN got : got[i] = i
KeptInd == IndInv /\ Len(got) = rcv /\ KeptD

\* Mutants (make spec-apalache): each bug put back must break IndInv's
\* step: the reader does not skip what was resent (Kept), the writer
\* resends from where it was (NoSilentGap), a frame counted when read
\* (Kept), forgotten once written (NoSilentGap), an unresumed cut not
\* made loud (Kept).
ConstNoSkip == ConstBase /\ Mutant = "no-skip"
ConstNoResend == ConstBase /\ Mutant = "no-resend"
ConstCountAtRead == ConstBase /\ Mutant = "count-at-read"
ConstTrimOnWrite == ConstBase /\ Mutant = "trim-on-write"
ConstSilentGap == ConstBase /\ Mutant = "silent-gap"

\* Any state of the variables' types (sequences up to Cap) where Inv holds.
AnyState(Inv) ==
    /\ acc = Gen(1) /\ base = Gen(1) /\ pos = Gen(1)
    /\ wire = Gen(Cap) /\ acks = Gen(Cap)
    /\ rcv = Gen(1) /\ skip = Gen(1) /\ held = Gen(1) /\ got = Gen(Cap)
    /\ on \in BOOLEAN /\ cuts = Gen(1) /\ gap \in BOOLEAN
    /\ dropped \in BOOLEAN /\ duped \in BOOLEAN /\ hcut \in BOOLEAN
    /\ drains \in BOOLEAN /\ why \in {"none", "drain", "silence"}
    /\ resumed \in BOOLEAN /\ ucut \in BOOLEAN
    /\ Inv

IndInit == AnyState(IndInv)
KeptInit == AnyState(KeptInd)
=============================================================================

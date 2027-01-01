----------------------------- MODULE RulesFloor -----------------------------
(* The member log's checkpoint names the version of the rules and members   *)
(* the root signed (README.md "RulesFloor.tla").                            *)
(*                                                                          *)
(* The root signs numbered lists: the access rules (carried in the issuer's *)
(* status) and, where the relay renews machines, the version of rules and   *)
(* members (carried by the relay). Who carries a list also says, with a key *)
(* of its own, that it is the newest: the issuer's status, the relay's      *)
(* stamp. So a carrier that lies kept a removed rule working. The           *)
(* checkpoint is signed by the root or an admin and by no carrier:          *)
(*  - it names the newest number its signer holds the root's signature of,  *)
(*    never a number only a carrier said;                                   *)
(*  - a member keeps, on disk, the highest number it saw in a checkpoint or *)
(*    in a list the root signed (fl), and goes by no older list;            *)
(*  - a carrier's word raises no such floor: a false high one refuses while *)
(*    it is the newest word, and no longer;                                 *)
(*  - a checkpoint that names no number is refused.                         *)
(* The two numbers follow the same rule and are kept apart; the model has   *)
(* one. The checkpoint's signer, its log head and its other checks are      *)
(* MemberLog.tla's: here every checkpoint is an honest signer's.            *)
(* Prior art: TUF's snapshot role, which names the version of every list;   *)
(* its client keeps the highest it saw (rollback attack).                   *)
EXTENDS Naturals, Integers, FiniteSets

CONSTANTS Life,     \* a checkpoint's life (7 days)
          WordLife, \* a carrier's word's (an hour, a day)
          MaxT, MaxV,
          OnRoot,   \* TRUE: the root's own machine signs the checkpoints; FALSE: an admin machine too, which learns the numbers from the carriers
          Repairs,  \* TRUE: the liar is replaced in the end, and an honest carrier's lists and checkpoints are followed (the live config)
          Mutant

ASSUME WordLife <= Life

V == 1..MaxV
High == MaxV + 1            \* a number the root never signed
None == [v |-> 0, at |-> -9]
CpT == [v : 0..High, at : 0..MaxT]

VARIABLES t,
          last,     \* the number of the root's newest list
          base,     \* the number the root's machine counts on from
          rem,      \* the first list without the rule (0: not removed)
          remAt,    \* when the root signed it
          told,     \* when the signer of checkpoints held it
          iss,      \* the list an honest carrier hands out
          adm,      \* the newest number the signer (OnRoot = FALSE: the admin machine) holds the root's signature of
          cps,      \* the checkpoints signed
          box,      \* those an honest carrier hands out (a moved issuer starts with none)
          lies,     \* the carriers lie
          pv,       \* the list the member holds (0: none)
          word,     \* the newest word of a carrier it took
          cp,       \* the checkpoint it holds
          fl,       \* its floor, on disk
          saw,      \* ground truth: the highest number a checkpoint or signed list showed it
          back      \* a backup was restored (once)

vars == <<t, last, base, rem, remAt, told, iss, adm, cps, box, lies, pv, word, cp, fl, saw, back>>
root == <<last, base, rem, remAt, told, adm, back>>
member == <<pv, word, cp, fl, saw>>
Max(a, b) == IF a > b THEN a ELSE b
Has(v) == rem = 0 \/ v < rem

TypeOK ==
    /\ t \in 0..MaxT /\ last \in V /\ base \in V /\ rem \in 0..MaxV
    /\ remAt \in -1..MaxT /\ told \in -1..MaxT /\ iss \in V /\ adm \in 0..High
    /\ cps \subseteq CpT /\ box \subseteq cps /\ lies \in BOOLEAN /\ back \in BOOLEAN
    /\ pv \in 0..MaxV /\ word \in CpT \cup {None} /\ cp \in CpT \cup {None}
    /\ fl \in 0..High /\ saw \in 0..High

\* The organisation starts with list 1, and the root's checkpoint of it.
Init ==
    /\ t = 0 /\ last = 1 /\ base = 1 /\ rem = 0 /\ remAt = -1 /\ told = -1
    /\ iss = 1 /\ adm = 1 /\ cps = {[v |-> 1, at |-> 0]} /\ box = cps
    /\ lies = TRUE /\ back = FALSE
    /\ pv = 1 /\ word = [v |-> 1, at |-> 0] /\ cp = [v |-> 1, at |-> 0] /\ fl = 1 /\ saw = 1

Tick == t < MaxT /\ t' = t + 1 /\ UNCHANGED <<root, iss, cps, box, lies, member>>

\* nfltr access allow or remove: the next list. The root's machine keeps its
\* number before any carrier has it (mutant root-not-recorded: it waits for
\* the carriers to say so, as any other machine).
RootSign(remove) ==
    /\ base < MaxV /\ (remove => rem = 0 /\ ~Repairs) \* the live config asks which list, not whose rule
    /\ base' = base + 1 /\ last' = base + 1
    /\ rem' = IF remove THEN base + 1 ELSE rem
    /\ remAt' = IF remove THEN t ELSE remAt
    /\ LET knows == OnRoot /\ Mutant # "root-not-recorded" IN
         /\ adm' = IF knows THEN Max(adm, base + 1) ELSE adm
         /\ told' = IF remove /\ OnRoot THEN t ELSE told
    /\ UNCHANGED <<t, iss, cps, box, lies, member, back>>

\* The carriers have it; the signer learns it from them: a liar shows any
\* list the root signed, or none.
Put == Repairs /\ iss < last /\ iss' = last /\ UNCHANGED <<t, root, cps, box, lies, member>>
SignerLearns(v) ==
    /\ v > adm /\ v <= last /\ (lies \/ v = iss)
    /\ adm' = v
    /\ told' = IF told = -1 /\ rem # 0 /\ v >= rem THEN t ELSE told
    /\ UNCHANGED <<t, last, base, rem, remAt, back, iss, cps, box, lies, member>>

\* The signer signs at any time, also while the root signs the next list:
\* the number and the time are one reading (mutant signs-the-word: it names
\* what a carrier said to it, a liar's too).
Sign ==
    /\ \E n \in (IF OnRoot THEN {adm} ELSE {adm, base}) \cup (IF Mutant = "signs-the-word" /\ lies THEN {High} ELSE {}) :
         LET c == [v |-> n, at |-> t] IN c \notin cps /\ cps' = cps \cup {c} /\ box' = IF Repairs THEN box \cup {c} ELSE box
    /\ UNCHANGED <<t, root, iss, lies, member>>
\* An admin machine not yet updated signs the old form, which names no
\* number: with a liar there is always one of now.
Old == IF lies THEN {[v |-> 0, at |-> t]} ELSE {}

\* The issuer moves to another machine: it carries no checkpoint until the
\* next is signed; the lists go with it (not at the last tick: time goes on
\* after a move, and the signer signs again).
Move == Repairs /\ t < MaxT /\ box # {} /\ box' = {} /\ UNCHANGED <<t, root, iss, cps, lies, member>>

\* The root's and issuer's machine comes back from a backup of any age. The
\* restore takes the root's newest list from what was last published (mutant
\* restore-keeps-old: it counts on from the backup's).
Restore(k) ==
    /\ ~back /\ back' = TRUE /\ k <= last
    /\ LET n == IF Mutant = "restore-keeps-old" THEN k ELSE last IN
         /\ base' = n /\ iss' = IF Repairs THEN n ELSE iss
         /\ adm' = IF OnRoot THEN n ELSE adm
    /\ UNCHANGED <<t, last, rem, remAt, told, cps, box, lies, member>>

\* The liar is found and replaced.
Repair == Repairs /\ lies /\ lies' = FALSE /\ UNCHANGED <<t, root, iss, cps, box, member>>

\* The member takes a list the root signed: never one below its floor
\* (mutant older-rules).
TakeList(v) ==
    /\ v # pv /\ v <= last /\ (lies \/ v = iss)
    /\ v >= fl \/ Mutant = "older-rules"
    /\ pv' = v
    /\ fl' = IF Mutant = "list-no-floor" THEN fl ELSE Max(fl, v)
    /\ saw' = Max(saw, v)
    /\ UNCHANGED <<t, root, iss, cps, box, lies, word, cp>>

\* A carrier's word: a liar's names any number, now (not at the last tick:
\* time goes on after a lie). It raises no floor (mutant word-is-floor).
TakeWord(n) ==
    /\ IF lies THEN n \in (IF Repairs THEN {1, High} ELSE 1..High) /\ t < MaxT ELSE n = iss
    /\ [v |-> n, at |-> t] # word
    /\ t > word.at \/ n > word.v
    /\ word' = [v |-> n, at |-> t]
    /\ fl' = IF Mutant = "word-is-floor" THEN Max(fl, n) ELSE fl
    /\ UNCHANGED <<t, root, iss, cps, box, lies, pv, cp, saw>>

\* Any checkpoint signed may reach the member, late or never. Its number
\* counts also when a later one is held (mutant newest-cp-only), the
\* checkpoint itself replaces an earlier one only.
SeeCp(c) ==
    /\ c \in (IF lies THEN cps ELSE box) \cup Old
    /\ c.v > 0 \/ Mutant = "no-number-taken"
    /\ LET newer == c.at > cp.at IN
         /\ newer \/ c.v > fl
         /\ cp' = IF newer THEN c ELSE cp
         /\ fl' = IF newer \/ Mutant # "newest-cp-only" THEN Max(fl, c.v) ELSE fl
    /\ saw' = Max(saw, c.v)
    /\ UNCHANGED <<t, root, iss, cps, box, lies, pv, word>>

\* A restart keeps the checkpoint and the floor, which are on disk (mutant
\* floor-in-memory: only the checkpoint held); its list may be gone (a
\* status that lapsed, a file lost).
Restart ==
    /\ pv # 0 /\ pv' = 0 /\ word' = None
    /\ fl' = IF Mutant = "floor-in-memory" THEN Max(cp.v, 0) ELSE fl
    /\ UNCHANGED <<t, root, iss, cps, box, lies, cp, saw>>

Fresh == t < cp.at + Life
Goes ==                         \* the member goes by the list it holds
    /\ pv # 0 /\ Fresh
    /\ t < word.at + WordLife /\ word.v <= pv
    /\ pv >= fl \/ Mutant = "older-rules"
Admits == Goes /\ Has(pv)

Next ==
    \/ Tick
    \/ \E remove \in BOOLEAN : RootSign(remove)
    \/ Put
    \/ Sign
    \/ Move
    \/ Repair
    \/ Restart
    \/ \E v \in V : SignerLearns(v)
    \/ \E v \in V : Restore(v)
    \/ \E v \in V : TakeList(v)
    \/ \E n \in 1..High : TakeWord(n)
    \/ \E c \in cps \cup Old : SeeCp(c)

Spec == Init /\ [][Next]_vars
\* Time goes on, the liar is replaced, and what is honest happens.
LiveSpec ==
    /\ Spec /\ WF_vars(Tick) /\ WF_vars(Repair) /\ WF_vars(Put) /\ WF_vars(Sign)
    /\ WF_vars(\E v \in V : SignerLearns(v)) /\ WF_vars(\E v \in V : TakeList(v))
    /\ WF_vars(\E n \in 1..High : TakeWord(n))
    /\ WF_vars(\E c \in cps : SeeCp(c) /\ c.at > cp.at)

\* A member goes by no list older than the newest it was shown.
NoOlder == Goes => pv >= saw
\* Whatever the carriers sign and withhold: a Life after the signer of
\* checkpoints held the removal, the rule admits no one; on the root's own
\* machine, a Life after the removal.
Bound == told >= 0 /\ Admits => t < told + Life
RootBound == OnRoot /\ remAt >= 0 /\ Admits => t < remAt + Life
\* No floor is above the root's newest list: whatever was said, that list is
\* one every member takes.
RootStands == fl <= last
\* Once the liar is gone, every member goes by the root's newest list, again
\* after each restart, whatever the liar had said.
Recovers == []<>(Goes /\ pv = last)

\* Witnesses (each must be violated).
W_Window == ~(remAt >= 0 /\ Admits /\ t > remAt)                    \* the window is real
W_CpEnds == ~(pv # 0 /\ Fresh /\ word.v <= pv /\ pv < fl)           \* only the floor refuses
W_Lapsed == ~(pv # 0 /\ ~Fresh /\ t < word.at + WordLife)           \* a withheld checkpoint: fail closed
W_FalseHigh == ~(word.v > last /\ pv = last)                        \* a false high word refuses, for now
W_LaterLower == ~(cp.v < fl /\ cp.at > 0 /\ fl > pv)                \* a later checkpoint names less than one seen
W_DarkSigner == ~(remAt >= 0 /\ Admits /\ t >= remAt + Life)        \* a signer the carriers keep in the dark (OnRoot = FALSE)
W_Restored == ~(back /\ last > 2 /\ Goes /\ pv = last)
=============================================================================

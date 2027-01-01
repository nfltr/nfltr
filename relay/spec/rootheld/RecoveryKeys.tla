---------------------------- MODULE RecoveryKeys ----------------------------
(***************************************************************************)
(* The three keys that decide an organisation (the model                         *)
(* behind them): its root and its two recovery keys, and the       *)
(* member log's entries that change them. Two of the three change the      *)
(* third; an organisation made before that rule lets one recovery key      *)
(* replace the root, until its first entry signed by two.                  *)
(*                                                                         *)
(* MemberLog.tla holds who admits a machine and the fork choice; here is   *)
(* only who may change a key, on which branch, and what a holder that was  *)
(* off or was restored takes. The relay and the issuer are the thief's: a  *)
(* member is shown any chain that anybody could sign, in any order, and    *)
(* goes by any of them the rule lets it (whatever a checkpoint names).     *)
(*                                                                         *)
(* The thief steals live keys one at a time: the next only when the owner  *)
(* has replaced the last (two live keys at once are the owner's own power, *)
(* and no rule holds against them: W_TwoKeys). A replaced key stays with   *)
(* the thief.                                                              *)
(*                                                                         *)
(* With Twice the owner replaces a recovery key on a head that has moved,  *)
(* and so again on the new one: the same change, of the same keys, by the  *)
(* same signers, on two heads. The first copy exists, and whoever carried  *)
(* it hands it on. (A new root is made anew each time: no two are one.)    *)
(* Other entries move the head: a removal (rm) stands for     *)
(* each of them, and the root signs it.                                    *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Joint0,     \* the genesis says two keys replace the root (FALSE: made before the rule)
    MaxOwn,     \* the owner's key changes
    MaxForge,   \* the thief's entries
    MaxSteal,
    Restores,   \* restores from an old copy (a member's, the issuer's)
    TwoLive,    \* the thief may hold two live keys (the witness's config)
    Twice,      \* the owner may sign a change twice
    MaxPlain,   \* the owner's other entries
    Mutant

None == "none"
OwnNew == <<"o1", "o2", "o3">>     \* what the owner makes, in order
ThiefNew == <<"x1", "x2", "x3">>
Own == {"r0", "a0", "b0"} \cup {OwnNew[i] : i \in DOMAIN OwnNew}

VARIABLES
    log,        \* the owner's log: its key-changing entries, in order
    forged,     \* the chains the thief made
    stolen,     \* the owner's keys the thief has
    took,       \* the chains the member was handed, in order
    early,      \* the lines it was handed without the chain before them: [c: the chain a line ends, at: Len(took) then]
    first,      \* the first copies of the owner's changes that no issuer took: chains
    again,      \* the change the owner has still to sign again: none or one
    exposed,    \* the thief once had the keys to change one at a state of the log not before the member's (history)
    restores

vars == <<log, forged, stolen, took, early, first, again, exposed, restores>>

(***************************************************************************)
(* An entry: rot1 (one recovery key replaces the root), rot2 (both do),    *)
(* keys (the root and the recovery key that stays replace the other one:   *)
(* out). by: who signed it. rm is any other entry, the root's: it changes  *)
(* no key.                                                                 *)
(***************************************************************************)
E(op, by, out, new) == [op |-> op, by |-> by, out |-> out, new |-> new]
Changes(e) == e.op # "rm"

\* hand: the recovery key that alone made the root.
S0 == [root |-> "r0", rec |-> {"a0", "b0"}, joint |-> Joint0, hand |-> None, dead |-> {}, used |-> {"r0", "a0", "b0"}]
RuleOK(st, e) ==
    IF ~Changes(e) THEN e.by = {st.root} ELSE
    /\ e.new \notin st.used
    /\ CASE e.op = "rot1" ->
              /\ ~st.joint \/ Mutant = "one-key-rotates"
              /\ \E k \in st.rec : e.by = {k}
              /\ e.out = st.root
         [] e.op = "rot2" ->
              /\ e.by \subseteq st.rec \cup (IF Mutant = "replaced-key-signs" THEN st.dead ELSE {})
              /\ Cardinality(e.by) = 2 /\ e.out = st.root
         [] e.op = "keys" ->
              \E stay \in st.rec :
                  /\ e.out \in st.rec \ {stay}
                  /\ CASE Mutant = "other-key-alone" -> e.by = {stay}
                       [] Mutant = "root-alone" -> e.by = {st.root}
                       [] OTHER -> e.by = {st.root, stay}
                  /\ stay # st.hand \/ Mutant = "own-hand-counts"
Apply(st, e) ==
    IF ~Changes(e) THEN st
    ELSE IF e.op = "keys"
    THEN [st EXCEPT !.rec = (@ \ {e.out}) \cup {e.new}, !.joint = TRUE, !.dead = @ \cup {e.out}, !.used = @ \cup {e.new},
                    !.hand = IF @ = e.out THEN None ELSE @]
    ELSE [st EXCEPT !.root = e.new, !.joint = @ \/ (e.op = "rot2" /\ Mutant # "two-sign-no-switch"), !.dead = @ \cup {e.out}, !.used = @ \cup {e.new},
                    !.hand = IF e.op = "rot1" THEN CHOOSE k \in e.by : TRUE ELSE None]
RECURSIVE St(_)
St(c) == IF c = <<>> THEN S0 ELSE Apply(St(SubSeq(c, 1, Len(c) - 1)), c[Len(c)])

Pre(c, n) == SubSeq(c, 1, n)
Prefixes(c) == {Pre(c, n) : n \in 0..Len(c)}
OnChain(p, c) == Len(p) <= Len(c) /\ Pre(c, Len(p)) = p   \* the entry that ends p is on c
Beside(p, q) == ~OnChain(p, q) /\ ~OnChain(q, p)
\* The key changes of c, in order. Two chains with the same ones are two
\* copies of one history: each change of the same recovery key to the same key
\* by the same signers, after the same ones; a new root's entry is itself alone
\* (at: its chain).
Hist(c) == LET Key(n) == Changes(c[n])
               Same(n) == [e |-> IF Mutant = "copy-by-anyone" THEN [c[n] EXCEPT !.op = "x", !.by = {}] ELSE c[n],
                           at |-> IF c[n].op = "keys" \/ Mutant \in {"root-copies", "copy-by-anyone"} THEN <<>> ELSE Pre(c, n)]
               k == SelectSeq([n \in DOMAIN c |-> n], Key) IN [i \in DOMAIN k |-> Same(k[i])]
\* c holds every key change of p, itself or a copy of it (before: itself).
Holds(p, c) == IF Mutant = "copy-is-void" THEN OnChain(p, c) ELSE OnChain(Hist(p), Hist(c))
KeyPre(c) == {p \in Prefixes(c) \ {<<>>} : Changes(p[Len(p)])}

(***************************************************************************)
(* A holder's log. An entry is named by the chain that ends with it. The   *)
(* key changes a holder took stand in the order it took them: another one  *)
(* beside one it took before is void, and revokes nothing. A second copy   *)
(* of one that stands is no other one: it is in force already. It revokes  *)
(* nobody either, and what is signed on it counts; the first one a holder  *)
(* took stands until a later change is signed on a copy, which vouches for *)
(* that copy's chain.                                                      *)
(***************************************************************************)
Top(f) == IF f = {} THEN <<>> ELSE CHOOSE c \in f : \A d \in f : Len(d) <= Len(c)
RECURSIVE Fix(_)
Fix(t) ==
    IF t = <<>> THEN {}
    ELSE LET f == Fix(Pre(t, Len(t) - 1))
             n == Top(KeyPre(t[Len(t)])) IN
         IF Mutant = "first-does-not-stand" THEN f \cup KeyPre(t[Len(t)])
         ELSE IF n # <<>> /\ Holds(Top(f), n) /\ ~Holds(n, Top(f)) THEN KeyPre(n)
         ELSE f
Whole(t) == {<<>>} \cup UNION {Prefixes(t[i]) : i \in DOMAIN t}   \* the chains of t it holds from the first entry on
\* The chains a holder may go by, whatever names one (a checkpoint, the
\* order of arrival): those that hold every key change that stands.
Views(t) ==
    LET f == Fix(t) IN
    {c \in Whole(t) : \/ Mutant = "first-does-not-stand"
                      \/ Holds(Top(f), c) /\ Holds(c, IF Mutant = "copy-is-void" THEN c ELSE Top(f))
                      \/ Mutant = "standing-off-chain" /\ OnChain(c, Top(f))}
\* The holder's own state: at its last key change.
Now(t) == CHOOSE c \in Views(t) : \A d \in Views(t) : Len(d) <= Len(c)
\* The entry that ends p, one that changes no key, counts for the holder: no key change on
\* the way is void, and a key that was replaced signed it only before the
\* replacement that stands.
Counts(t, p) ==
    LET f == Fix(t) IN
    /\ Holds(Top(f), p) \/ Holds(p, Top(f))
    /\ \A q \in f : q[Len(q)].out \in p[Len(p)].by => OnChain(p, q)

(***************************************************************************)
(* The thief.                                                              *)
(***************************************************************************)
Thief == stolen \cup {ThiefNew[i] : i \in DOMAIN ThiefNew}
Live(k, st) == k = st.root \/ k \in st.rec
\* The thief can change a key at st by itself (the rule as designed).
Controls(st) ==
    \/ st.rec \subseteq Thief
    \/ ~st.joint /\ st.rec \cap Thief # {}
    \/ st.root \in Thief /\ \E k \in st.rec \cap Thief : k # st.hand
Signable(st) ==
    {E("rot1", {k}, st.root, None) : k \in Thief \cap (st.rec \cup st.dead)}
    \cup {E("rot2", ks, st.root, None) : ks \in {s \in SUBSET (Thief \cap (st.rec \cup st.dead)) : Cardinality(s) = 2}}
    \cup {E("rm", {k}, None, None) : k \in (IF MaxPlain > 0 THEN Thief \cap {st.root} ELSE {})}
    \cup {E("keys", by, out, None) : by \in {s \in SUBSET (Thief \cap (st.rec \cup {st.root})) : s # {} /\ Cardinality(s) <= 2}, out \in st.rec}
Forge ==
    /\ Cardinality(forged) < MaxForge
    /\ \E p \in Prefixes(log) \cup forged :
         \E e \in Signable(St(p)) :
            LET n == IF Changes(e) THEN [e EXCEPT !.new = ThiefNew[Cardinality(forged) + 1]] ELSE e IN
            /\ RuleOK(St(p), n)
            /\ forged' = forged \cup {Append(p, n)}
    /\ UNCHANGED <<log, stolen, took, early, first, again, exposed, restores>>
\* The thief signs a change of the owner's again, elsewhere: with keys it has.
ForgeCopy ==
    /\ Twice /\ Cardinality(forged) < MaxForge
    /\ \E p \in Prefixes(log) \cup forged, c \in KeyPre(log) \cup first :
         LET e == c[Len(c)] IN
         \E by \in {s \in SUBSET Thief : Cardinality(s) \in {1, 2}}, op \in {"rot1", "rot2", "keys"} :
            LET n == [e EXCEPT !.by = by, !.op = op] IN
            /\ RuleOK(St(p), n) /\ Append(p, n) \notin Prefixes(log) \cup first
            /\ forged' = forged \cup {Append(p, n)}
    /\ UNCHANGED <<log, stolen, took, early, first, again, exposed, restores>>
Steal(k) ==
    /\ Cardinality(stolen) < MaxSteal
    /\ k \notin stolen /\ Live(k, St(log))
    /\ TwoLive \/ \A s \in stolen : ~Live(s, St(log))
    /\ stolen' = stolen \cup {k}
    /\ UNCHANGED <<log, forged, took, early, first, again, exposed, restores>>

\* Every key of the state is one the owner made.
Safe0(st) == st.root \in Own /\ st.rec \subseteq Own

(***************************************************************************)
(* The owner: holds every key it made, and changes one.                    *)
(***************************************************************************)
Made == Cardinality({k \in St(log).used \cup UNION {St(c).used : c \in first} : k \in {OwnNew[i] : i \in DOMAIN OwnNew}})
Change(e) ==
    /\ Made < MaxOwn /\ again = {}
    /\ Safe0(St(log))
    /\ LET n == [e EXCEPT !.new = OwnNew[Made + 1]] IN
       /\ RuleOK(St(log), n)
       /\ \/ log' = Append(log, n) /\ UNCHANGED <<first, again>>
          \* On a head that has moved, or one the relay made up: no issuer takes it.
          \/ /\ Twice /\ e.op = "keys"
             /\ \E h \in {log} \cup {c \in forged : Hist(c) = Hist(log)} : first' = first \cup {Append(h, n)}
             /\ again' = {n} /\ log' = log
    /\ UNCHANGED <<forged, stolen, took, early, exposed, restores>>
Again ==
    /\ \E e \in again :
         /\ RuleOK(St(log), e) /\ Append(log, e) \notin first
         /\ log' = Append(log, e)
    /\ again' = {}
    /\ UNCHANGED <<forged, stolen, took, early, first, exposed, restores>>
Plain ==
    /\ Cardinality({n \in DOMAIN log : ~Changes(log[n])}) < MaxPlain
    /\ log' = Append(log, E("rm", {St(log).root}, None, None))
    /\ UNCHANGED <<forged, stolen, took, early, first, again, exposed, restores>>
ReplaceKey(out) == LET st == St(log) IN out \in st.rec /\ Change(E("keys", {st.root} \cup (st.rec \ {out}), out, None))
ReplaceRoot == Change(E("rot2", St(log).rec, St(log).root, None))
ReplaceRootAlone(k) == ~St(log).joint /\ k \in St(log).rec /\ Change(E("rot1", {k}, St(log).root, None))

(***************************************************************************)
(* The member is handed a chain by whoever carries it.                     *)
(***************************************************************************)
Parent(c) == Pre(c, Len(c) - 1)
\* A line without the chain before it is kept and has no place: it takes one
\* when that chain is here, after everything that came before that. Mutant
\* place-on-arrival: it has the place it came at all along.
Placed(t, w) ==
    IF w = {} THEN t
    ELSE LET x == CHOOSE y \in w : TRUE IN
         IF Mutant = "place-on-arrival" THEN SubSeq(t, 1, x.at) \o <<x.c>> \o SubSeq(t, x.at + 1, Len(t))
         ELSE Append(t, x.c)
Plant(c) ==
    /\ early = {}                       \* one at a time
    /\ Len(c) > 1 /\ Parent(c) \notin Whole(took)
    /\ early' = {[c |-> c, at |-> Len(took)]}
    /\ UNCHANGED <<log, forged, stolen, took, first, again, exposed, restores>>
Show(c) ==
    /\ \A i \in DOMAIN took : took[i] # c
    /\ Twice => c \notin Whole(took)       \* it brings nothing
    /\ Len(took) < MaxOwn + MaxForge + (IF Twice THEN 1 ELSE 0)
    /\ LET t == Append(took, c)
           w == {x \in early : Parent(x.c) \in Whole(t)} IN
       /\ took' = Placed(t, {x \in w : x.c \notin Whole(t) \/ Mutant = "place-on-arrival"})
       /\ early' = early \ w
    /\ exposed' = (exposed \/ \E p \in Prefixes(log) \cup first : OnChain(Hist(Now(took)), Hist(p)) /\ Controls(St(p)))
    /\ UNCHANGED <<log, forged, stolen, first, again, restores>>
\* The member's directory comes back from a copy of before: what it took
\* since is gone.
RestoreMember(n) ==
    /\ restores < Restores
    /\ n < Len(took)
    /\ took' = Pre(took, n) /\ restores' = restores + 1
    /\ early' = {x \in early : x.at <= n}
    /\ UNCHANGED <<log, forged, stolen, first, again, exposed>>
\* The issuer comes back from a copy of before, with what the relay (any
\* chain) and one member hold: it goes on from the longest that goes on from
\* its copy, and not at all when the two part at a key change. (The member
\* asked is one that holds the log: spec/orgmove's IssuerNotBehindFleet, by
\* the newest revocation list's number.)
RestoreIssuer(n, relay) ==
    /\ restores < Restores
    /\ log = Now(took)
    /\ OnChain(Pre(log, n), relay)
    /\ LET mine == Now(took)
           best == IF Len(relay) > Len(mine) THEN relay ELSE mine IN
       /\ log' = IF Mutant = "restore-takes-the-copy" THEN Pre(log, n)
                 ELSE IF Mutant = "restore-takes-the-longest" THEN (IF Len(relay) >= Len(mine) THEN relay ELSE mine)
                 ELSE IF Beside(relay, mine) THEN log
                 ELSE best
    /\ restores' = restores + 1
    /\ UNCHANGED <<forged, stolen, took, early, first, again, exposed>>

Init ==
    /\ log = <<>> /\ forged = {} /\ stolen = {} /\ took = <<>> /\ early = {}
    /\ first = {} /\ again = {}
    /\ exposed = FALSE /\ restores = 0
Next ==
    \/ Forge
    \/ ForgeCopy
    \/ Again
    \/ Plain
    \/ \E k \in Own : Steal(k)
    \/ \E k \in Own : ReplaceKey(k)
    \/ ReplaceRoot
    \/ \E k \in Own : ReplaceRootAlone(k)
    \/ \E c \in Prefixes(log) \cup forged \cup first : Show(c)
    \/ \E c \in forged \cup (IF Twice THEN Prefixes(log) \cup first ELSE {}) : Plant(c)
    \/ \E n \in 0..MaxOwn + MaxForge : RestoreMember(n)
    \/ \E n \in 0..Len(log), c \in Prefixes(log) \cup forged : RestoreIssuer(n, c)
Spec == Init /\ [][Next]_vars

\* ---- Invariants ----
TypeOK ==
    /\ stolen \subseteq Own /\ exposed \in BOOLEAN /\ restores \in 0..Restores
    /\ Len(log) <= MaxOwn + MaxForge + MaxPlain /\ Cardinality(forged) <= MaxForge
\* A member goes by a chain the thief changed a key on only if the thief had
\* two keys (or, before the rule, one) of a state the member held then, or
\* had still to learn was over.
OnlyByTwo == \A c \in Views(took) : Safe0(St(c)) \/ exposed
\* What the owner's log says, a member that holds it keeps: nobody with one
\* live key, and any number of replaced ones, moves it.
UpToDate == (Joint0 \/ \E n \in DOMAIN log : log[n].op \in {"rot2", "keys"}) /\ (Hist(log) = <<>> \/ \E q \in Fix(took) : Hist(q) = Hist(log))
OneKeyNeverWins == (UpToDate /\ ~TwoLive) => \A c \in Views(took) : Safe0(St(c))
\* Once a member saw a key replaced, no entry that counts, beside or after,
\* is signed by it, but for a copy of a change that stands anyway.
ReplacedKeyDead ==
    /\ \A c \in Views(took) : \A n \in 1..Len(c) : \A q \in Fix(took) :
          (Changes(c[n]) /\ q[Len(q)].out \in c[n].by) => OnChain(Pre(c, n), q) \/ \E s \in Fix(took) : s # Pre(c, n) /\ Hist(s) = Hist(Pre(c, n))
    /\ \A p \in Whole(took) \ {<<>>} : \A q \in Fix(took) :
          (~Changes(p[Len(p)]) /\ q[Len(q)].out \in p[Len(p)].by /\ Counts(took, p)) => OnChain(p, q)
\* A removal of the owner's log counts at every member that has it, whatever
\* else it was handed and in whatever order: its signer is the root still, or
\* signed it on the way to what stands.
RemovalHolds ==
    ~exposed => \A p \in Whole(took) \cap Prefixes(log) :
        (p # <<>> /\ ~Changes(p[Len(p)]) /\ (p[Len(p)].by = {St(Top(Fix(took))).root} \/ OnChain(p, Top(Fix(took))))) => Counts(took, p)
\* A member that has the owner's log goes by it once a checkpoint names it: it
\* is locked out by no entry of the owner's.
LogTaken == (~exposed /\ again = {} /\ log \in Whole(took)) => log \in Views(took)
\* What stands is in force: a key a member saw replaced is no key of the
\* organisation in anything it goes by.
StandingInForce == \A c \in Views(took) : \A q \in Fix(took) : ~Live(q[Len(q)].out, St(c))
\* What the owner's log holds on the way to a change that stands counts for good,
\* whatever is signed on another branch after it: a removed machine stays out.
RemovalStays == [][\A p \in Prefixes(log) \cap Prefixes(Top(Fix(took))) :
                     (p # <<>> /\ ~Changes(p[Len(p)]) /\ Counts(took, p)) => Counts(took', p)]_vars
\* What stands goes on standing, until a restore from an old copy.
StandsKept == [][restores' = restores => \A q \in Fix(took) : \E s \in Fix(took') : Hist(s) = Hist(q)]_vars
\* One stolen key throws no other key out of the recovery keys, under either
\* rule: the owner keeps two and takes the organisation back.
OneKeyEvictsNone == Cardinality(stolen) <= 1 => \A c \in forged : St(c).rec \subseteq Own
\* The issuer goes on after what the member holds, whatever copy it came
\* back from: a restore brings no replaced key back.
RestoreKeeps == (~exposed /\ again = {}) => \A q \in Fix(took) : OnChain(Hist(q), Hist(log))
\* The owner's log is the owner's.
LogSafe == (~TwoLive /\ Joint0) => Safe0(St(log))

\* ---- Witnesses: each must be violated ----
W_TwoKeys == \A c \in Views(took) : Safe0(St(c))
W_Replaced == ~(UpToDate /\ took # <<>> /\ \E n \in DOMAIN log : log[n].op = "keys")
W_ReplacedBoth == ~(UpToDate /\ took # <<>> /\ Cardinality({n \in DOMAIN log : log[n].op = "keys"}) = 2)
W_OneAlone == ~(\E n \in DOMAIN log : log[n].op = "rot1")
W_Switched == ~(St(log).joint /\ ~Joint0 /\ \E c \in forged : c[Len(c)].op = "rot1")
\* A member that was off, or came back from an old copy, is misled by a
\* replaced key and a live one.
W_BehindMisled == ~(~TwoLive /\ exposed /\ \E c \in Views(took) : ~Safe0(St(c)))
W_ForkRefused == ~(UpToDate /\ \E i \in DOMAIN took : took[i] \in forged)
\* A line handed without its chain waits, a key is replaced, and the chain comes.
W_Planted == ~(early # {} /\ log # <<>> /\ log \in Fix(took) /\ \E x \in early : Parent(x.c) \in forged /\ Beside(x.c, log))
W_Restored == ~(restores > 0 /\ log # <<>> /\ took # <<>>)
\* The first copy stands, the member holds the owner's log with the second, and
\* a removal after it.
W_Twice == ~(\E q \in Fix(took) : q \in first /\ log \in Whole(took) /\ Hist(q) = Hist(log) /\ log[Len(log)].op = "rm")
\* A later change on the second copy takes the first one's place.
W_CopyGoesOn == ~(\E i \in DOMAIN took : took[i] \in first /\ \E q \in Fix(took) : Len(Hist(q)) = 2 /\ Hist(took[i]) = Pre(Hist(q), 1) /\ ~OnChain(took[i], q))
=============================================================================

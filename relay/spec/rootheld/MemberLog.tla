----------------------------- MODULE MemberLog -----------------------------
(***************************************************************************)
(* The root-held member log (design). Every fact that                      *)
(* admits a machine key is an entry of an append-only, hash-chained log    *)
(* signed by the root, by an admin key the root delegated in the log, or   *)
(* by a one-shot key (an invite or an add code) a root or admin entry      *)
(* authorised. The attacker owns the relay AND the issuer: it carries,     *)
(* orders, withholds and replays every entry, signs anything with the      *)
(* issuer key, its own key X and every key it stole (admin keys, the old   *)
(* root, one-shot keys), and forks the log at any prefix. Honest: the      *)
(* recovery key, the root, the admins it did not steal (they sign only on  *)
(* the head their own copy holds; a stale copy signs a fork, the stale     *)
(* stale-head case), the verifiers (serving machines).                     *)
(*                                                                         *)
(* An entry is <<prefix, item>>: the hash chain binds an item to its whole *)
(* prefix (prev = the head's hash), so two entries on one prefix are a     *)
(* fork. A verifier's copy is the chain the sequencer names: the entries   *)
(* the sequencer's channel (the issuer's mailbox, an enrolment's answer)   *)
(* handed it, in the order they arrived (at each entry its valid child     *)
(* that arrived first: a competing entry that comes later is refused, and  *)
(* never chosen), and before those the chain of the newest valid           *)
(* checkpoint it took (the root or an admin names the chain; no rank of    *)
(* signer or entry id chooses between two branches). An entry a session    *)
(* peer hands it (head exchange) is held and never chosen until the        *)
(* sequencer's channel or a checkpoint names it. An addition admits only   *)
(* from that copy; a removal or undelegation takes effect from any valid   *)
(* entry seen, on any branch: the root's and an admin's always, a member's *)
(* only where the machine it removes was added by the same signer          *)
(* (Counts): a member removes machines of its own person alone, and on an  *)
(* old branch it can add any key it knows as one of them.                  *)
(*                                                                         *)
(* Added (client/orglog): rotate (the recovery key names a new root; *)
(* the old root becomes a revoked signer by the same position rule as an   *)
(* undelegated admin), invites and add codes as one kind of one-shot       *)
(* signer (inv authorises it, use is its one machine add: once per chain;  *)
(* the code's extra authority, a machine of the person, and the person and *)
(* groups the use inherits are client/orglog's table tests), and expiry: the  *)
(* honest sequencer (orglog.Log.Append, the issuer) refuses a use past its *)
(* one-shot key's expiry; a verifier checks no clock, so a hostile issuer  *)
(* holding a stolen, expired, unused one-shot key can still admit one key  *)
(* for that person (the design's residual, its section 4).                 *)
(*                                                                         *)
(* Abstracted: time beyond expiry, the issuer's CRL and status (it can     *)
(* only deny), groups and persons (an add item stands for the whole (key,  *)
(* machine, person, groups) fact it signs), the signatures                 *)
(* (spec/proverif/rootheld.pv), a second rotation and the second recovery  *)
(* key (either one signs; one stands for both).                            *)
(*                                                                         *)
(* A checkpoint (7 days), signed by the root or a delegated                *)
(* admin, names a head of the log, whether the root's CRL of issuers has   *)
(* revoked the issuer, the time it was issued at, and its life. A verifier *)
(* takes one only when it holds what it names (the head's entries, the     *)
(* CRL of issuers) and admits nothing once its newest valid checkpoint has *)
(* lapsed, by its own clock: the only clock in the verifier's rule, and    *)
(* fail closed (a clock set forward stops it early, one set back extends   *)
(* the bound by as much). Time is the clock's ticks; Life of them is the  *)
(* 7 days. Abstracted: the CRL of issuers is one root act revoking the one *)
(* issuer (every leaf is its own, so a verifier holding it admits no one   *)
(* until a new issuer, which is not modelled).                             *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Keys,       \* machine keys an entry may add or remove
    Admins,     \* admin device keys the root may delegate
    Members,    \* the attacker's machines, which make codes for their person and remove the machines those add (MemberLogMember.cfg, with no cancel, expiry or broken copy; {}: none does)
    OneShot,    \* invite and add-code keys
    V,          \* verifiers
    Names,      \* a sequence of every subject and signer: the fork choice's order
    MaxLen,     \* the longest chain anyone signs on
    MaxForge,   \* entries the attacker signs
    ForgeOps,   \* the ops the attacker signs
    Rotation,   \* TRUE: the recovery key may rotate (its configs: MemberLogRotate.cfg)
    Checkpoints, \* TRUE: checkpoints, the clock and the CRL of issuers (MemberLogCheckpoint.cfg)
    Life,       \* a checkpoint's life in ticks (the 7 days)
    MaxTime,    \* the last tick
    HonestRelay, \* TRUE: the relay and the issuer are honest (the attacker is a member: it signs with the keys it holds and hands entries to session peers; MemberLogFork.cfg)
    Mutant      \* "none" or a bug put back (scripts/spec-rootheld.sh mutants)

R0 == "r0"      \* the genesis root
R1 == "r1"      \* the root a rotate names
Rec == "rec"    \* a recovery key named in genesis (honest)
Iss == "iss"
M1 == "m1"      \* a member's machine (Members)
X == "x"        \* the attacker's own key (it may delegate it: MemberLogDlg.cfg)
Roots == {R0, R1}
Signers == Roots \cup {Rec, Iss, X} \cup Admins \cup OneShot \cup Members

VARIABLES
    log,        \* the canonical log: what the honest issuer sequenced
    signed,     \* every entry anyone signed (the attacker sees them all)
    stolen,     \* keys the attacker holds: admins, the old root, one-shot keys
    forged,     \* entries the attacker signed
    stale,      \* an honest signer signed on a stale copy (once)
    expiry,     \* the canonical length at which each one-shot key expired
    seen,       \* the entries each verifier has received
    bad,        \* the entries of which each verifier keeps a copy whose signature does not verify (none: it checks before it keeps)
    seqd,       \* of those, the ones the sequencer's channel handed it or a checkpoint it took named, each with its rank on its prefix
    copy,       \* each verifier's chosen chain
    sess,       \* the keys each verifier holds a session open for
    clock,      \* now (every verifier's clock: one is set wrong only by its owner)
    cps,        \* every checkpoint anyone signed
    renewed,    \* the checkpoints honest signers signed (the ground truth for CheckpointBound)
    hcp,        \* the newest checkpoint each verifier took (NoCp: none)
    irevAt,     \* when the root revoked the issuer (its CRL of issuers); NoTime: not
    rmAt,       \* when each key's removal entered the canonical log (ground truth); NoTime: never
    icrl,       \* each verifier holds that CRL of issuers
    newroot,    \* each verifier trusts the new root's certificate (TakeRoot); FALSE: the genesis root's
    cancelled,  \* the add codes a cancel redeemed (CancelStart)
    tk          \* each code's throwaway key, the one its cancel redeemed (NoKey: none)

vars == <<log, signed, stolen, forged, stale, expiry, seen, bad, seqd, copy, sess, clock, cps, renewed, hcp, irevAt, icrl, rmAt, newroot, cancelled, tk>>
cpVars == <<clock, cps, renewed, hcp, irevAt, icrl, rmAt>>

\* Set by two configs alone. Uses: the machines a one-shot key enrols (a code
\* for several: MemberLogCode.cfg). HonestMember: Members are honest, sequence
\* their codes and removals, and the attacker is a machine they removed, which
\* holds the codes (MemberLogOwn.cfg).
Uses == 1 \* more: machines come by a code alone (no add), which keeps the states few
Several == 2
HonestMember == FALSE
Yes == TRUE
\* Set by the configs of a revocation signed twice (MemberLogTwice.cfg,
\* MemberLogTwiceCp.cfg). Twice: the root signs an undelegation on a head that
\* has moved, too (StaleUndelegate). Parts: the relay hands over any single entry,
\* without those before it (Part).
Twice == FALSE
Parts == FALSE

Never == MaxLen + 1
NoTime == MaxTime + 1
NoKey == "nokey"
irev == irevAt < NoTime
Item(o, s, b) == [op |-> o, subj |-> s, by |-> b]
Items ==
    {Item(o, s, b) : o \in {"add", "rm", "use"}, s \in Keys, b \in Signers}
    \cup {Item(o, s, b) : o \in {"dlg", "undlg"}, s \in Admins \cup {X}, b \in Signers}
    \cup {Item("inv", s, b) : s \in OneShot, b \in Signers}
    \cup {Item("rot", R1, b) : b \in Signers}
Entry(p, i) == [log |-> p, it |-> i]
Range(s) == {s[i] : i \in DOMAIN s}
Take(s, n) == SubSeq(s, 1, n)
IsPrefix(p, s) == Len(p) <= Len(s) /\ Take(s, Len(p)) = p
\* The entries a chain consists of.
EntriesOf(c) == {Entry(Take(c, i - 1), c[i]) : i \in 1..Len(c)}
Has(p, o, s) == \E i \in DOMAIN p : p[i].op = o /\ p[i].subj = s

\* The root on prefix p in truth (the recovery key is honest, so every rot
\* entry is its own) ...
TrueRoot(p) == IF \E i \in DOMAIN p : p[i].op = "rot" /\ p[i].by = Rec THEN R1 ELSE R0
\* ... and by the verifier's rule. The root on prefix p: the genesis root until a rotate (mutant
\* old-root-signs: the verifier ignores the rotate).
Rotated(p) == \E i \in DOMAIN p : p[i].op = "rot"
Root(p) == IF Rotated(p) /\ Mutant # "old-root-signs" THEN R1 ELSE R0

\* a is delegated on prefix p (whose entries are valid): a dlg, no undlg.
Delegated(p, a) ==
    /\ Has(p, "dlg", a)
    /\ (Mutant = "undelegate-ignored" \/ ~Has(p, "undlg", a))

\* m is a machine of p (M1: one since before the first entry of the model). The signers of k's additions on p. k is a machine
\* of member m's person on p: m itself, or a code m made added it (its person: the
\* model's one member stands for all machines of it), or the code that added m.
MemberOn(p, m) == (m = M1 \/ Has(p, "add", m) \/ Has(p, "use", m)) /\ ~Has(p, "rm", m)
AddersOf(p, k) == {p[i].by : i \in {j \in DOMAIN p : p[j].op \in {"add", "use"} /\ p[j].subj = k}}
MadeBy(p, m, k) == \E i \in DOMAIN p : p[i].op = "inv" /\ p[i].by = m /\ p[i].subj \in AddersOf(p, k)
OwnOf(p, m, k) == k = m \/ MadeBy(p, m, k) \/ AddersOf(p, m) \cap AddersOf(p, k) \cap OneShot # {}
UsesOf(p, j) == Cardinality({i \in DOMAIN p : p[i].op = "use" /\ p[i].by = j})

\* The verifier's rule: who may sign item i on prefix p. The root signs
\* every op but rot; a delegated admin adds, removes and invites (never
\* delegates); a recovery key rotates, once; a one-shot key adds one key,
\* once on its chain, after an inv for it; a member makes codes and removes
\* what they added; nothing else (the issuer signs no entry).
Authorised(p, i) ==
    \/ i.by = Root(p) /\ i.op \in {"add", "rm", "dlg", "undlg", "inv"}
    \/ /\ i.by \in Admins /\ Delegated(p, i.by)
       /\ i.op \in {"add", "rm", "inv"} \cup (IF Mutant = "admin-delegates" THEN {"dlg"} ELSE {})
    \/ i.by = Rec /\ i.op = "rot" /\ ~Rotated(p)
    \/ /\ i.by \in OneShot /\ i.op = "use" /\ Has(p, "inv", i.by)
       /\ Members = {} \/ AddersOf(p, i.subj) = {} \* a key is added once on its chain (State.fresh; the other configs' keys are few)
       /\ (Mutant = "join-twice" \/ UsesOf(p, i.by) < Uses)
    \/ i.by \in Members /\ MemberOn(p, i.by) /\ (i.op = "inv" \/ (i.op = "rm" /\ OwnOf(p, i.by, i.subj)))
    \/ Mutant = "issuer-member" /\ i.by = Iss /\ i.op = "add"

\* u revokes signer b: the root's undelegation of admin b, a rotate (it
\* revokes the old root), or the root's or an admin's removal of member b.
Revokes(u, b) ==
    \/ b \in Members /\ u.it.op = "rm" /\ u.it.subj = b /\ u.it.by \in Roots \cup Admins
    \/ b \in Admins /\ u.it.op = "undlg" /\ u.it.subj = b
    \/ b = R0 /\ u.it.op = "rot" /\ Mutant # "old-root-signs"

\* An entry of a revoked signer is refused once the revocation is seen
\* anywhere, unless the entry lies in that revocation's own prefix (signed
\* before it, on the chain it extends): a fork a stolen key signs behind
\* its undelegation, or the old root behind the rotate, is refused
\* retroactively.
NotRevoked(S, e) ==
    \/ ~\E u \in S : Revokes(u, e.it.by)
    \/ e.it.by \in Admins /\ Mutant \in {"revoke-not-retroactive", "undelegate-ignored"}
    \/ \A u \in S : Revokes(u, e.it.by) => IsPrefix(Append(e.log, e.it), u.log)

\* c is a chain of entries S holds that the rule takes where they stand, each
\* on the entries before it, whatever other branches say.
OwnChain(S, c) ==
    \A i \in 1..Len(c) : Entry(Take(c, i - 1), c[i]) \in S /\ Authorised(Take(c, i - 1), c[i])
\* ... and that no revocation held refuses.
ValidChain(S, c) == OwnChain(S, c) /\ \A i \in 1..Len(c) : NotRevoked(S, Entry(Take(c, i - 1), c[i]))
\* What the chain c says to a verifier holding S. An entry refused for a
\* revocation on another branch, or for want of an entry refused before it, is
\* passed over: it stays in the chain, the entries after it are read without
\* it, and it adds nothing (Skip). What it takes away it takes away only on the
\* chain a checkpoint names (Away). Mutant passed-over-adds: it counts after all.
Skip == Item("skip", NoKey, "none")
RECURSIVE Says(_, _)
Says(S, c) ==
    IF \A i \in 1..Len(c) : NotRevoked(S, Entry(Take(c, i - 1), c[i])) THEN c \* nothing refused
    ELSE LET p == Take(c, Len(c) - 1)
             i == c[Len(c)]
             q == Says(S, p)
         IN Append(q, IF \/ NotRevoked(S, Entry(p, i)) /\ Authorised(q, i)
                         \/ Mutant = "passed-over-adds"
                      THEN i ELSE Skip)
\* e counts on every branch. Mutant refused-stops, the rule before: a refused
\* entry ends its chain, so every entry after it is refused too, a removal
\* the root signed as well.
Valid(S, e) ==
    IF Mutant = "refused-stops" THEN ValidChain(S, Append(e.log, e.it))
    ELSE OwnChain(S, Append(e.log, e.it)) /\ NotRevoked(S, e) /\ Authorised(Says(S, e.log), e.it)

\* Mutant lowest-id-choice, the rule before: a fork choice over every entry
\* held, whoever handed it. On one prefix the root's and the recovery
\* key's items beat the others'; then the lower rank (the item's hash).
\* The configs' order (TLC configs take no sequence literal).
CfgNames == <<"a1", "j1", "x", "k1", "r1", "k2">>
Idx(x) == CHOOSE i \in 1..Len(Names) : Names[i] = x
OpRank(o) == CASE o = "rot" -> 0 [] o = "dlg" -> 1 [] o = "undlg" -> 2 [] o = "inv" -> 3
                [] o = "add" -> 4 [] o = "rm" -> 5 [] o = "use" -> 6
SignerRank(b) == IF b \in Roots \cup {Rec} THEN 0 ELSE IF b = Iss THEN 9 ELSE Idx(b)
Rank(i) == SignerRank(i.by) * 100 + OpRank(i.op) * 10 + Idx(i.subj)
Best(C) == CHOOSE e \in C : \A f \in C : Rank(e.it) <= Rank(f.it)

RECURSIVE ChainFrom(_, _)
ChainFrom(S, p) ==
    LET C == {e \in S : e.log = p /\ Authorised(p, e.it) /\ NotRevoked(S, e)}
    IN IF C = {} THEN p ELSE ChainFrom(S, Append(p, Best(C).it))

\* The verifier's chain: from genesis, at each entry its valid child that
\* comes first in q, the entries the sequencer's channel handed it, each
\* with its rank among the entries on its prefix (r: 1 arrived first), a
\* checkpoint's chain put before them (Promote). An entry only a peer
\* handed it is in S and not in q: never chosen. (Only the order among the
\* entries on one prefix matters, so q holds no more than that.) An entry
\* passed over is taken in two cases. It is on the way to h, the head the
\* checkpoint the verifier took names (HeadOf). Or no valid entry is on its
\* prefix, and it alone has a valid one of q after it: of two such, only a
\* checkpoint tells. Mutants: valid-before-named (a
\* revocation signed twice keeps the verifier off the named chain),
\* arrival-alone (a refused entry that came first keeps a valid one out),
\* passed-over-last (one with nothing valid after it is taken too). No config
\* here is long enough for two that lead on: client/orglog's
\* TestTwoWaysPastARefusedEntryAreNone is that rule's check.
Seqd(q) == {x.e : x \in q}
Leads(S, q, e) == \E y \in q : IsPrefix(Append(e.log, e.it), y.e.log) /\ Valid(S, y.e)
RECURSIVE Grow(_, _, _, _)
Grow(S, q, h, p) ==
    LET C == {x \in q : x.e.log = p /\ Authorised(p, x.e.it)}
        W == {x \in C : Valid(S, x.e)}
        N == {x \in C : Mutant \notin {"valid-before-named", "refused-stops"} /\ IsPrefix(Append(p, x.e.it), h)}
        L == {x \in C : Mutant = "passed-over-last" \/ Leads(S, q, x.e)}
        I == CASE N # {} -> N
               [] Mutant = "refused-stops" -> W
               [] Mutant = "arrival-alone" -> W \cup L
               [] W # {} -> W
               [] Cardinality(L) = 1 \/ Mutant = "passed-over-last" -> L
               [] OTHER -> {}
    IN IF I = {} THEN p ELSE Grow(S, q, h, Append(p, (CHOOSE x \in I : \A y \in I : x.r <= y.r).e.it))
ChainOf(S, q, h) == IF Mutant = "lowest-id-choice" THEN ChainFrom(S, <<>>) ELSE Grow(S, q, h, <<>>)
\* q after the sequencer's channel handed chain c: its entries q lacks,
\* each behind the entries q holds on its prefix ...
Arrive(q, c) ==
    q \cup {[e |-> e, r |-> Cardinality({x \in q : x.e.log = e.log}) + 1] : e \in EntriesOf(c) \ Seqd(q)}
\* ... and after a checkpoint of chain c was taken: c's entries first on
\* their prefixes (the checkpoint names the chain, whatever arrived
\* before; mutant cp-off-chain: the checkpoint is taken and the chain
\* stays where the arrivals put it).
Promote(q, c) ==
    IF Mutant = "cp-off-chain" THEN q
    ELSE LET on(x) == Len(x.e.log) < Len(c) /\ Take(c, Len(x.e.log)) = x.e.log \* x is on a prefix of c
             was(x) == LET m == {y \in q : y.e = Entry(x.e.log, c[Len(x.e.log) + 1])} \* the rank c's entry there had
                       IN IF m = {} THEN Cardinality(q) + 1 ELSE (CHOOSE y \in m : TRUE).r
         IN {[e |-> e, r |-> 1] : e \in EntriesOf(c)}
            \cup {[e |-> x.e, r |-> IF on(x) /\ x.r < was(x) THEN x.r + 1 ELSE x.r] : x \in {y \in q : y.e \notin EntriesOf(c)}}
AddsIn(c) == {c[i].subj : i \in {j \in DOMAIN c : c[j].op \in {"add", "use"}}}
\* The valid removal e counts for a verifier on chain c: the root's and an
\* admin's on every chain (they may remove any machine of any), a member's
\* where the key is its own or came by a code it made, and where the signer
\* that added the key on c is the one that added it on e's own branch: that
\* addition itself, or the same signer's again, signed on another head
\* (StaleSign). The key of a code is no one signer: whoever was shown it
\* enrols a fresh machine and the key it wants out on an old head, so beside
\* that addition itself its signer has to be a machine of c that may remove
\* the key there (OwnOf; the cancel of a code, which ends what came through it
\* off the chain, is client/orglog's test alone). Mutants: old-branch-shuts-out, the rule before
\* (every removal counts, so a member adds a machine it knows the key of on
\* an old branch, removes it there, and it is out for good), and
\* one-addition-only (every removal counts for the one entry that added the
\* key: a relay hands a verifier the admin's stale addition of a machine the
\* root removed), own-code-readmits (a machine comes back by another code of
\* the member that removed it), shared-code-shuts-out (a code's key is
\* taken for one signer), shared-code-any-machine (any machine of c will do).
Additions(S, c, k) == {Entry(Take(c, i - 1), c[i]) : i \in {j \in DOMAIN c : Says(S, c)[j].op \in {"add", "use"} /\ c[j].subj = k}}
CountsOn(S, e, c, says, elog) ==
    CASE Mutant = "old-branch-shuts-out" -> TRUE
      [] Mutant = "one-addition-only" ->
            Additions(S, e.log, e.it.subj) \cap Additions(S, c, e.it.subj) # {}
      [] OTHER ->
            \/ e.it.by \in Roots \cup Admins
            \/ Mutant # "own-code-readmits" /\ (e.it.by = e.it.subj \/ MadeBy(says, e.it.by, e.it.subj))
            \/ /\ AddersOf(elog, e.it.subj) \cap AddersOf(says, e.it.subj) # {}
               /\ \/ AddersOf(says, e.it.subj) \cap OneShot = {} \/ Mutant = "shared-code-shuts-out"
                  \/ Additions(S, e.log, e.it.subj) \cap Additions(S, c, e.it.subj) # {}
                  \/ MemberOn(says, e.it.by) /\ (OwnOf(says, e.it.by, e.it.subj) \/ Mutant = "shared-code-any-machine")
Counts(S, e, c) == CountsOn(S, e, c, Says(S, c), Says(S, e.log))
\* A checkpoint: the head it names (a chain), whether
\* the CRL of issuers it saw revokes the issuer, when it was issued, and
\* its signer.
Cp(h, r, t, b) == [head |-> h, iss |-> r, at |-> t, by |-> b]
NoCp == Cp(<<>>, FALSE, 0, "none")
\* Who may sign one, judged on the head it names: the root, or an admin
\* delegated there (mutant cp-any-signer: any key) ...
CpAuthorisedOn(p, c) ==
    \/ c.by = Root(p)
    \/ c.by \in Admins /\ Delegated(p, c.by)
    \/ Mutant = "cp-any-signer"
CpAuthorised(c) == CpAuthorisedOn(c.head, c)
\* ... and not revoked by any valid entry the verifier holds (an undelegated
\* admin's or the rotated-out root's checkpoints are all refused), and the
\* head it names is a chain of entries the verifier holds, valid or passed
\* over: taking it makes that chain the verifier's (Promote).
CpValid(S, c) ==
    /\ CpAuthorised(c) /\ CpAuthorisedOn(Says(S, c.head), c)
    /\ ~\E u \in S : Revokes(u, c.by) /\ Valid(S, u)
    /\ IF Mutant = "refused-stops" THEN ValidChain(S, c.head) ELSE OwnChain(S, c.head)
\* The head c names, for a verifier that took it: none once c is not valid, as
\* when its signer was revoked since (mutant named-for-good: a stolen admin
\* key's checkpoint keeps the verifier on the thief's branch).
HeadOf(S, c) == IF c # NoCp /\ (CpValid(S, c) \/ Mutant = "named-for-good") THEN c.head ELSE <<>>
\* A key is removed for v by any valid removal it has seen, on any branch,
\* that counts for its chain.
Removed(v, k) ==
    IF Mutant = "rm-in-copy-only"
    THEN Has(copy[v], "rm", k)
    ELSE \/ Has(HeadOf(seen[v], hcp[v]), "rm", k) /\ Mutant # "passed-removal-lost" \* Away
         \/ Mutant = "passed-removal-everywhere" /\ Has(copy[v], "rm", k)
         \/ \E e \in seen[v] : e.it.op = "rm" /\ e.it.subj = k /\ Counts(seen[v], e, copy[v]) /\ Valid(seen[v], e)

\* A rotation reaches a verifier twice, apart: the new root's certificate
\* (TakeRoot: what it trusts for certificate chains) and the log's rotate
\* entry. v uses a chain only when the root it trusts is a root of that
\* chain: once it trusts the new root, a chain without the rotate is the
\* old root's to sign (the stolen key the rotation answers), and admits
\* nothing and supports no checkpoint (mutant rotation-not-tied: the log
\* is tied to the root only when first pinned). A chain ahead of the
\* certificate (the rotate held, the old root still trusted) is used: the
\* old root signs nothing on it (RevokedRootRefused).
Tied(v, p) == newroot[v] => Rotated(p) \/ Mutant = "rotation-not-tied"
\* v takes a checkpoint only when it holds what it names, and keeps only
\* its newest (a later issue, or any valid one in place of one no longer
\* valid: an undelegated signer's), never one dated after its own clock:
\* that one would lapse a Life after its date, not after now, and until
\* then no honest renewal is newer (mutant cp-future-taken).
CpTakes(v, c) ==
    /\ c # hcp[v]
    /\ c.at <= clock \/ Mutant = "cp-future-taken"
    /\ Tied(v, c.head)
    /\ hcp[v] = NoCp \/ c.at > hcp[v].at \/ ~CpValid(seen[v], hcp[v])
    /\ CpValid(seen[v], c)
    /\ EntriesOf(c.head) \subseteq seen[v]
    /\ (c.iss => icrl[v])
Lapsed(c) == clock >= c.at + Life
\* v's newest checkpoint is valid and has not lapsed (mutant ignore-lapse:
\* however old).
Fresh(v) == hcp[v] # NoCp /\ CpValid(seen[v], hcp[v]) /\ Tied(v, hcp[v].head) /\ (~Lapsed(hcp[v]) \/ Mutant = "ignore-lapse")

\* The keys v admits now (the issuer's CRL and status may only shrink this).
LogAdmit(v) ==
    IF ~Tied(v, copy[v]) THEN {}
    ELSE IF Mutant = "admit-from-seen"
    THEN {k \in Keys : (\E e \in seen[v] : e.it.op \in {"add", "use"} /\ e.it.subj = k /\ Valid(seen[v], e)) /\ ~Removed(v, k)}
    ELSE {k \in AddsIn(Says(seen[v], copy[v])) : ~Removed(v, k)}
\* Under checkpoints: nothing while v's newest checkpoint has lapsed (or it
\* holds none), nothing once it holds the CRL of issuers (every leaf is
\* the revoked issuer's). A verifier holding no log admits no one (every
\* organisation has its log from nfltr org init). Mutant: nolog-admits
\* puts back admission by the issuer's certificates without a log.
Admit(v) ==
    IF Mutant = "nolog-admits" /\ copy[v] = <<>> THEN Keys
    ELSE IF ~Checkpoints THEN LogAdmit(v)
    ELSE IF Fresh(v) /\ ~icrl[v] THEN LogAdmit(v) ELSE {}

TypeOK ==
    /\ log \in Seq(Items)
    /\ signed \subseteq [log : Seq(Items), it : Items]
    /\ stolen \subseteq Admins \cup OneShot \cup {R0} \cup Members
    /\ forged \in 0..MaxForge
    /\ stale \in BOOLEAN
    /\ expiry \in [OneShot -> 0..Never]
    /\ seen \in [V -> SUBSET signed]
    /\ bad \in [V -> SUBSET signed]
    /\ \A v \in V : Seqd(seqd[v]) \subseteq seen[v] /\ Cardinality(seqd[v]) = Cardinality(Seqd(seqd[v]))
    /\ \A v \in V : copy[v] = ChainOf(seen[v], seqd[v], HeadOf(seen[v], hcp[v]))
    /\ copy \in [V -> Seq(Items)]
    /\ sess \in [V -> SUBSET Keys]
    /\ clock \in 0..MaxTime
    /\ cps \subseteq [head : Seq(Items), iss : BOOLEAN, at : 0..MaxTime, by : Signers]
    /\ renewed \subseteq cps
    /\ hcp \in [V -> cps \cup {NoCp}]
    /\ irevAt \in 0..NoTime
    /\ rmAt \in [Keys -> 0..NoTime]
    /\ icrl \in [V -> BOOLEAN]
    /\ newroot \in [V -> BOOLEAN]
    /\ cancelled \subseteq OneShot
    /\ tk \in [OneShot -> Keys \cup {NoKey}]

Init ==
    /\ log = <<>>
    /\ signed = {}
    /\ stolen = IF Members = {} THEN {} ELSE OneShot \cup (IF HonestMember THEN {} ELSE Members) \* the attacker is the member, and holds its codes
    /\ forged = 0
    /\ stale = FALSE
    /\ expiry = [j \in OneShot |-> Never]
    /\ seen = [v \in V |-> {}]
    /\ bad = [v \in V |-> {}]
    /\ seqd = [v \in V |-> {}]
    /\ copy = [v \in V |-> <<>>]
    /\ sess = [v \in V |-> {}]
    /\ clock = 0
    /\ cps = {}
    /\ renewed = {}
    /\ hcp = [v \in V |-> NoCp]
    /\ irevAt = NoTime
    /\ rmAt = [k \in Keys |-> NoTime]
    /\ icrl = [v \in V |-> FALSE]
    /\ newroot = [v \in V |-> FALSE]
    /\ cancelled = {}
    /\ tk = [j \in OneShot |-> NoKey]

\* An honest signer appends i to the canonical log (it held the head; the
\* honest issuer's compare-and-set took it, and refuses a use past its
\* one-shot key's expiry: mutant redeem-after-expiry).
Seq1(i) ==
    /\ Len(log) < MaxLen
    /\ Authorised(log, i)
    /\ (i.op = "use" /\ Mutant # "redeem-after-expiry" => Len(log) < expiry[i.by])
    /\ signed' = signed \cup {Entry(log, i)}
    /\ log' = Append(log, i)
    /\ rmAt' = IF i.op = "rm" THEN [rmAt EXCEPT ![i.subj] = clock] ELSE rmAt
    /\ UNCHANGED <<clock, cps, renewed, hcp, irevAt, icrl, stolen, forged, stale, expiry, seen, seqd, copy, sess, bad, newroot>>
Append1(i) == Seq1(i) /\ UNCHANGED <<newroot, cancelled, tk, bad>>

Once(i) == i \notin Range(log)
Added(k) == Has(log, "add", k) \/ Has(log, "use", k)
Delegate(a) == Once(Item("dlg", a, TrueRoot(log))) /\ Append1(Item("dlg", a, TrueRoot(log)))
Undelegate(a) ==
    /\ Has(log, "dlg", a)
    /\ ~Has(log, "undlg", a)
    /\ Append1(Item("undlg", a, TrueRoot(log)))
\* The recovery key's holder names the new root.
Rotate == Rotation /\ Append1(Item("rot", R1, Rec))
\* s: the root or an admin (honest, or its owner before it was stolen).
Add(s, k) == ~Added(k) /\ Append1(Item("add", k, s))
Remove(s, k) ==
    /\ Added(k)
    /\ ~Has(log, "rm", k)
    /\ Append1(Item("rm", k, s))
Invite(s, j) == ~Has(log, "inv", j) /\ Append1(Item("inv", j, s))
\* The device holding one-shot key j adds its own key k.
Join(j, k) == ~Added(k) /\ Append1(Item("use", k, j))
\* Time passes past j's expiry (the canonical log's length then).
Expire(j) ==
    /\ expiry[j] = Never
    /\ Has(log, "inv", j)
    /\ expiry' = [expiry EXCEPT ![j] = Len(log)]
    /\ UNCHANGED <<newroot, cancelled, tk, cpVars, log, signed, stolen, forged, stale, seen, seqd, copy, sess, bad>>

\* Cancel an unused add code j (nfltr orgcli cancelcode.go): the member
\* machine that made j signs, with j's one-shot key, a use of j for a
\* throwaway key k (derived in memory from j, never stored, so no real
\* machine holds it: it is not yet added) ... The honest sequencer takes it
\* only while j is unused (Authorised: once per chain); when a joiner's use
\* came first, cancel reports "used" and marks nothing. Mutants:
\* cancel-local-only marks j cancelled without redeeming it (a cancel that
\* only forgets the code); cancel-used marks j cancelled though a joiner
\* used it (reports "cancelled" on the sequencer's refusal).
Used(j) == \E i \in DOMAIN log : log[i].op = "use" /\ log[i].by = j
CancelStart(j, k) ==
    /\ j \notin cancelled
    /\ Has(log, "inv", j)
    /\ ~Added(k)
    /\ cancelled' = cancelled \cup {j}
    /\ tk' = [tk EXCEPT ![j] = k]
    /\ IF Mutant = "cancel-local-only" \/ (Mutant = "cancel-used" /\ Used(j))
       THEN UNCHANGED <<newroot, log, signed, stolen, forged, stale, expiry, seen, seqd, copy, sess, clock, cps, renewed, hcp, irevAt, icrl, rmAt, bad>>
       ELSE Seq1(Item("use", k, j))
\* ... then removes the throwaway machine (the issuing person's machine-remove).
\* A crash between the two leaves j cancelled and k added: the re-run
\* finishes it (CancelFinish stays enabled until k's removal is logged).
CancelFinish(s, j) ==
    /\ j \in cancelled
    /\ Remove(s, tk[j])

\* An honest signer whose copy is stale signs i on an older prefix; the
\* honest issuer refuses it (the head moved) and the signer re-signs on the
\* head it is sent, but the entry exists and the attacker may carry it.
StaleItem(i, n) ==
    /\ ~stale
    /\ n < Len(log)
    /\ Authorised(Take(log, n), i)
    /\ signed' = signed \cup {Entry(Take(log, n), i)}
    /\ stale' = TRUE
    /\ UNCHANGED <<newroot, cancelled, tk, cpVars, log, stolen, forged, expiry, seen, seqd, copy, sess, bad>>
StaleSign(s, k, n) == StaleItem(Item("add", k, s), n)
StaleUndelegate(a, n) == StaleItem(Item("undlg", a, TrueRoot(log)), n)

\* The attacker takes an admin key, the old root, or a one-shot key.
Steal(a) ==
    /\ a \notin stolen
    /\ stolen' = stolen \cup {a}
    /\ UNCHANGED <<newroot, cancelled, tk, cpVars, log, signed, forged, stale, expiry, seen, seqd, copy, sess, bad>>

\* The attacker signs any item of ForgeOps with the issuer key, its own key
\* or a stolen key, on any prefix of a chain that exists (a fork, or a
\* later entry). With Members, only an item the rule takes there: the other
\* configs hold those it refuses.
Prefixes == {<<>>} \cup {Append(e.log, e.it) : e \in signed}
Forge(p, o, k, b) ==
    /\ forged < MaxForge
    /\ Len(p) < MaxLen
    /\ b \in {Iss, X} \cup stolen
    /\ Members = {} \/ Authorised(p, Item(o, k, b))
    /\ signed' = signed \cup {Entry(p, Item(o, k, b))}
    /\ forged' = forged + 1
    /\ UNCHANGED <<newroot, cancelled, tk, cpVars, log, stolen, stale, expiry, seen, seqd, copy, sess, bad>>

\* The verifier after its check (client/orgid Verifier.TakeLog,
\* Identity's log.jsonl): entries a verifier takes mid-session re-check
\* every open session at once (Identity.Changed): one the new copy no
\* longer admits is cut (mutant keep-session).
Recheck(v) ==
    sess' = [sess EXCEPT ![v] = IF Mutant = "keep-session" THEN @ ELSE @ \cap Admit(v)']

\* Anyone who carries v a line (the relay, a session peer) hands it a copy
\* of an entry whose signature does not verify: the same id, since an id
\* is the hash of the signed bytes and not of the signature. v checks a
\* line's signature before it keeps it, so nothing changes. Mutant
\* copy-unchecked, the rule before: the first line of an id is kept
\* unchecked, never valid, and the entry itself is then refused as held.
Poison(v, e) ==
    /\ e \notin seen[v] \cup bad[v]
    /\ bad' = [bad EXCEPT ![v] = IF Mutant = "copy-unchecked" THEN @ \cup {e} ELSE @]
    /\ UNCHANGED <<newroot, cancelled, tk, cpVars, log, signed, stolen, forged, stale, expiry, seen, seqd, copy, sess>>
\* A chain v can take: it keeps no broken copy of an entry of it.
Unshadowed(v, chain) == EntriesOf(chain) \cap bad[v] = {}

\* The sequencer's channel (the issuer's mailbox on the relay, an
\* enrolment's answer) hands v a chain (an entry with its prefix). The
\* attacker owning the relay hands it any signed chain, any branch, in any
\* order, or none; an honest relay and issuer (HonestRelay) only the
\* sequenced log's.
Deliver(v, e) ==
    /\ e \notin Seqd(seqd[v])
    /\ Unshadowed(v, Append(e.log, e.it))
    /\ HonestRelay => e \in EntriesOf(log)
    /\ seen' = [seen EXCEPT ![v] = @ \cup EntriesOf(Append(e.log, e.it))]
    /\ seqd' = [seqd EXCEPT ![v] = Arrive(@, Append(e.log, e.it))]
    /\ copy' = [copy EXCEPT ![v] = ChainOf(seen'[v], seqd'[v], HeadOf(seen'[v], hcp[v]))]
    /\ UNCHANGED <<newroot, cancelled, tk, cpVars, log, signed, stolen, forged, stale, expiry, bad>>
    /\ Recheck(v)

\* The relay or a peer hands v one entry and not those before it, at any time:
\* any part of a chain, in any order. It is held, and has no place in the
\* sequencer's order until the chain before it is here (Deliver).
Part(v, e) ==
    /\ Parts
    /\ e \notin seen[v]
    /\ seen' = [seen EXCEPT ![v] = @ \cup {e}]
    /\ copy' = [copy EXCEPT ![v] = ChainOf(seen'[v], seqd[v], HeadOf(seen'[v], hcp[v]))]
    /\ UNCHANGED <<newroot, cancelled, tk, cpVars, log, signed, stolen, forged, stale, expiry, seqd, bad>>
    /\ Recheck(v)

\* A session peer (any member, the attacker's machine too: a head exchange)
\* hands v any signed chain: held (a removal on it denies), never chosen.
\* Taken with an honest relay only (Next): the attacker that owns the relay
\* hands the same chain through Deliver, where it is held as here and may
\* be chosen besides, and Sync holds the canonical log this way in every
\* config.
Gossip(v, e) ==
    /\ e \notin seen[v]
    /\ Unshadowed(v, Append(e.log, e.it))
    /\ seen' = [seen EXCEPT ![v] = @ \cup EntriesOf(Append(e.log, e.it))]
    /\ copy' = [copy EXCEPT ![v] = ChainOf(seen'[v], seqd[v], HeadOf(seen'[v], hcp[v]))]
    /\ UNCHANGED <<newroot, cancelled, tk, cpVars, log, signed, stolen, forged, stale, expiry, seqd, bad>>
    /\ Recheck(v)

\* An honest carrier (a session with a member that holds the canonical
\* log: every session exchanges heads end to end) gives v the whole log,
\* held as any peer's. The same session carries the CRL of issuers and the
\* honest signers' checkpoints, which v takes by its rule: the newest one
\* names its chain.
Sync(v) ==
    /\ \/ ~(EntriesOf(log) \subseteq seen[v])
       \/ irev /\ ~icrl[v]
       \/ \E c \in renewed : CpTakes(v, c)
    /\ seen' = [seen EXCEPT ![v] = @ \cup (EntriesOf(log) \ bad[v])]
    /\ icrl' = [icrl EXCEPT ![v] = @ \/ irev]
    /\ hcp' = [hcp EXCEPT ![v] = \* the newest honest one it then holds what it names of
                  LET T == {c \in renewed : CpValid(seen'[v], c) /\ (c.iss => icrl'[v])
                                            /\ EntriesOf(c.head) \subseteq seen'[v]
                                            /\ (@ = NoCp \/ c.at > @.at \/ ~CpValid(seen'[v], @))}
                  IN IF T = {} THEN @ ELSE CHOOSE c \in T : \A d \in T : d.at <= c.at]
    /\ seqd' = [seqd EXCEPT ![v] = IF hcp'[v] = hcp[v] THEN @ ELSE Promote(@, hcp'[v].head)]
    /\ copy' = [copy EXCEPT ![v] = ChainOf(seen'[v], seqd'[v], HeadOf(seen'[v], hcp'[v]))]
    /\ UNCHANGED <<newroot, cancelled, tk, clock, cps, renewed, irevAt, rmAt, log, signed, stolen, forged, stale, expiry, bad>>
    /\ Recheck(v)

\* v admits k's session: k's holder proved its key (rootheld.pv); the log
\* admits k.
Open(v, k) ==
    /\ k \in Admit(v)
    /\ k \notin sess[v]
    /\ sess' = [sess EXCEPT ![v] = @ \cup {k}]
    /\ UNCHANGED <<newroot, cancelled, tk, cpVars, log, signed, stolen, forged, stale, expiry, seen, seqd, copy, bad>>

\* v takes the new root's certificate (the recovery key cross-signed it at
\* the rotation; the relay carries it, apart from the log's rotate entry,
\* which it may withhold). Its sessions are re-checked.
TakeRoot(v) ==
    /\ Rotation
    /\ Rotated(log)
    /\ ~newroot[v]
    /\ newroot' = [newroot EXCEPT ![v] = TRUE]
    /\ UNCHANGED <<cancelled, tk, cpVars, log, signed, stolen, forged, stale, expiry, seen, seqd, copy, bad>>
    /\ Recheck(v)

\* v restarts: its sessions end; it reads back every entry it held, on
\* every branch, the sequenced ones in their order and the peers' apart
\* (log.jsonl), never fewer (mutant restart-forgets: a copy that kept only
\* its chain, or nothing, forgets a removal off it).
Restart(v) ==
    /\ seen' = [seen EXCEPT ![v] = IF Mutant = "restart-forgets" THEN EntriesOf(copy[v]) ELSE @]
    /\ seqd' = [seqd EXCEPT ![v] = IF Mutant = "restart-forgets" THEN {[e |-> e, r |-> 1] : e \in EntriesOf(copy[v])} ELSE @]
    /\ copy' = [copy EXCEPT ![v] = ChainOf(seen'[v], seqd'[v], HeadOf(seen'[v], hcp[v]))]
    /\ sess' = [sess EXCEPT ![v] = {}]
    /\ UNCHANGED <<newroot, cancelled, tk, cpVars, log, signed, stolen, forged, stale, expiry, bad>>

\* An honest signer (the root, or an admin delegated on
\* the canonical log) signs a checkpoint of the head it holds and of the
\* CRL of issuers it holds (both the canonical ones: an honest signer's
\* copy, nfltr daemon's renewal). Mutants: renew-old-head extends its last
\* checkpoint's time without naming the current head; omit-removal names
\* the longest prefix without its removals.
NoRm(p) == ~\E i \in DOMAIN p : p[i].op = "rm"
RenewHead(s) ==
    CASE Mutant = "renew-old-head" /\ \E c \in renewed : c.by = s ->
            (CHOOSE c \in renewed : c.by = s /\ \A d \in renewed : d.by = s => d.at <= c.at).head
      [] Mutant = "omit-removal" ->
            Take(log, CHOOSE n \in 0..Len(log) : NoRm(Take(log, n)) /\ \A m \in 0..Len(log) : NoRm(Take(log, m)) => m <= n)
      [] OTHER -> log
Renew(s) ==
    /\ Checkpoints
    /\ s \notin stolen
    /\ ~\E c \in renewed : c.by = s /\ c.at = clock \* at most once a tick
    /\ CpAuthorised(Cp(log, irev, clock, s))
    /\ Cp(RenewHead(s), irev, clock, s) \notin cps
    /\ cps' = cps \cup {Cp(RenewHead(s), irev, clock, s)}
    /\ renewed' = renewed \cup {Cp(RenewHead(s), irev, clock, s)}
    /\ UNCHANGED <<newroot, cancelled, tk, clock, hcp, irevAt, rmAt, icrl, log, signed, stolen, forged, stale, expiry, seen, seqd, copy, sess, bad>>

\* The attacker signs a checkpoint with the issuer key, its own key or a
\* stolen key, naming any chain that exists, dated now (a verifier takes
\* it at once) or the last tick (the latest lapse; a verifier takes it
\* only when its clock is there: CpTakes), sharing MaxForge.
ForgeCp(h, r, t, b) ==
    /\ Checkpoints
    /\ forged < MaxForge
    /\ b \in {Iss, X} \cup stolen
    /\ cps' = cps \cup {Cp(h, r, t, b)}
    /\ forged' = forged + 1
    /\ UNCHANGED <<newroot, cancelled, tk, clock, renewed, hcp, irevAt, rmAt, icrl, log, signed, stolen, stale, expiry, seen, seqd, copy, sess, bad>>

\* The relay (or a peer) hands v a checkpoint; v takes it by its rule
\* (CpTakes), and its chain is the one the checkpoint names from then.
DeliverCp(v, c) ==
    /\ CpTakes(v, c)
    /\ hcp' = [hcp EXCEPT ![v] = c]
    /\ seqd' = [seqd EXCEPT ![v] = Promote(@, c.head)]
    /\ copy' = [copy EXCEPT ![v] = ChainOf(seen[v], seqd'[v], HeadOf(seen[v], c))]
    /\ UNCHANGED <<newroot, cancelled, tk, clock, cps, renewed, irevAt, rmAt, icrl, log, signed, stolen, forged, stale, expiry, seen, bad>>
    /\ Recheck(v)

\* The root revokes the issuer (nfltr org issuer revoke): its CRL of issuers.
RevokeIssuer ==
    /\ Checkpoints
    /\ ~irev
    /\ irevAt' = clock
    /\ UNCHANGED <<newroot, cancelled, tk, clock, cps, renewed, hcp, icrl, rmAt, log, signed, stolen, forged, stale, expiry, seen, seqd, copy, sess, bad>>

\* The relay hands v the CRL of issuers (or withholds it).
DeliverIcrl(v) ==
    /\ irev
    /\ ~icrl[v]
    /\ icrl' = [icrl EXCEPT ![v] = TRUE]
    /\ UNCHANGED <<newroot, cancelled, tk, clock, cps, renewed, hcp, irevAt, rmAt, log, signed, stolen, forged, stale, expiry, seen, seqd, copy, bad>>
    /\ Recheck(v)

\* Time passes; a session whose checkpoint lapses is cut (as a removal's).
Tick ==
    /\ Checkpoints
    /\ clock < MaxTime
    /\ clock' = clock + 1
    /\ UNCHANGED <<newroot, cancelled, tk, cps, renewed, hcp, irevAt, rmAt, icrl, log, signed, stolen, forged, stale, expiry, seen, seqd, copy, bad>>
    /\ sess' = [v \in V |-> IF Mutant = "keep-session" THEN sess[v] ELSE sess[v] \cap Admit(v)']

Subjects(o) == CASE o \in {"dlg", "undlg"} -> Admins \cup {X}
                 [] o = "inv" -> OneShot
                 [] o = "rot" -> {R1}
                 [] OTHER -> Keys
\* One action per disjunct: TLC's -coverage counts each disjunct apart.
Honest == {TrueRoot(log)} \cup Admins
Own == IF HonestMember THEN Members ELSE {}
Next ==
    \/ \E a \in Admins : Delegate(a)
    \/ \E a \in Admins : Undelegate(a)
    \/ \E a \in Admins \cup OneShot \cup (Members \ Own) \cup (IF Rotation THEN {R0} ELSE {}) : ~Twice /\ Steal(a)
    \/ Rotate
    \/ \E s \in Honest, k \in Keys : Uses = 1 /\ (Twice /\ Checkpoints => s \notin Admins) /\ Add(s, k)
    \/ \E s \in Honest, k \in Keys : Remove(s, k)
    \/ \E s \in Honest, j \in OneShot : Invite(s, j)
    \/ \E s \in Own, j \in OneShot : Invite(s, j)
    \/ \E s \in Own, k \in Keys : Remove(s, k)
    \/ \E j \in OneShot, k \in Keys : Join(j, k)
    \/ \E j \in OneShot, k \in Keys : Members = {} /\ CancelStart(j, k)
    \/ \E s \in Honest, j \in OneShot : CancelFinish(s, j)
    \/ \E j \in OneShot : Members = {} /\ Expire(j)
    \/ \E s \in Honest, k \in Keys, n \in 0..MaxLen : Uses = 1 /\ ~Twice /\ StaleSign(s, k, n)
    \/ \E a \in Admins, n \in 0..MaxLen : Twice /\ StaleUndelegate(a, n)
    \/ \E p \in Prefixes, o \in ForgeOps, b \in Signers : \E k \in Subjects(o) : Forge(p, o, k, b)
    \/ \E v \in V : \E e \in signed : Members = {} /\ Poison(v, e)
    \/ \E v \in V : \E e \in signed : Deliver(v, e)
    \/ \E v \in V : \E e \in signed : Part(v, e)
    \/ HonestRelay /\ \E v \in V : \E e \in signed : Gossip(v, e)
    \/ \E v \in V : Sync(v)
    \/ \E v \in V, k \in Keys : ~Twice /\ Open(v, k)
    \/ \E v \in V : Restart(v)
    \/ \E v \in V : TakeRoot(v)
    \/ \E s \in Honest : Renew(s)
    \/ \E h \in Prefixes, r \in BOOLEAN, b \in Signers, t \in {clock, MaxTime} : ForgeCp(h, r, t, b)
    \/ \E v \in V : \E c \in cps : DeliverCp(v, c)
    \/ ~Twice /\ RevokeIssuer
    \/ \E v \in V : DeliverIcrl(v)
    \/ Tick

Spec == Init /\ [][Next]_vars
LiveSpec == Spec /\ \A v \in V : WF_vars(Sync(v))
\* An admin (here the root) renews, and an honest carrier
\* reaches every verifier.
CpLiveSpec == LiveSpec /\ WF_vars(Renew(TrueRoot(log)))

-----------------------------------------------------------------------------
\* Ground truth, independent of the verifier's rule (and of its mutants):
\* who really held each authority on a prefix. The recovery key is honest,
\* so every rot entry is its own.
\* a was delegated on p by the root of that position, and not undelegated.
TrueDlg(p, a) ==
    /\ \E i \in DOMAIN p : p[i] = Item("dlg", a, TrueRoot(Take(p, i - 1)))
    /\ ~Has(p, "undlg", a)
\* An entry e may admit its subject: an add by the root or a delegate of
\* its own prefix, or the first use of a one-shot key an inv of the root
\* or a delegate, or a member's code, authorised on that prefix.
RootOrDelegate(e) ==
    \/ e.it.op = "add" /\ e.it.by = TrueRoot(e.log)
    \/ e.it.op = "add" /\ e.it.by \in Admins /\ TrueDlg(e.log, e.it.by)
    \/ /\ e.it.op = "use"
       /\ \E i \in DOMAIN e.log :
            /\ e.log[i].op = "inv" /\ e.log[i].subj = e.it.by
            /\ \/ e.log[i].by = TrueRoot(Take(e.log, i - 1))
               \/ TrueDlg(Take(e.log, i - 1), e.log[i].by)
               \/ e.log[i].by \in Members \* a member's code, for its person
       /\ UsesOf(e.log, e.it.by) < Uses

\* 1. No admission without a root-, delegate- or one-shot-signed add in the log.
AdmitOnlyLogged ==
    \A v \in V : \A k \in Admit(v) :
        \E e \in signed : e.it.op \in {"add", "use"} /\ e.it.subj = k /\ RootOrDelegate(e)

\* 2. A revoked delegate's later entries are refused: no entry of an
\* undelegated admin in a verifier's copy past the undelegation in the
\* chain, nor outside the prefix of any undelegation the verifier saw.
Said(v, i) == Says(seen[v], copy[v])[i] # Skip \* entry i of v's chain adds or lets add something
RevokedDelegateRefused ==
    \A v \in V : \A i \in 1..Len(copy[v]) :
        copy[v][i].by \in Admins /\ Said(v, i) =>
            /\ ~Has(Take(copy[v], i - 1), "undlg", copy[v][i].by)
            /\ \A u \in seen[v] : u.it.op = "undlg" /\ u.it.subj = copy[v][i].by => IsPrefix(Take(copy[v], i), u.log)

\* 2b. The same for the old root after a rotate.
RevokedRootRefused ==
    \A v \in V : \A i \in 1..Len(copy[v]) :
        copy[v][i].by = R0 /\ Said(v, i) =>
            /\ ~\E j \in 1..(i - 1) : copy[v][j].op = "rot"
            /\ \A u \in seen[v] : u.it.op = "rot" => IsPrefix(Take(copy[v], i), u.log)

\* 2b'. After a rotation nothing the old root signed is accepted: a
\* verifier that trusts the new root admits, and holds a session, only
\* from a chain that holds the rotate, where the old root signs nothing
\* after it (RevokedRootRefused), and the checkpoint it holds fresh names
\* such a chain.
RotationTied ==
    \A v \in V : newroot[v] =>
        /\ (Admit(v) # {} \/ sess[v] # {} => Rotated(copy[v]))
        /\ (Checkpoints /\ Fresh(v) => Rotated(hcp[v].head))

\* 2c. A one-shot key adds at most one key to a verifier's chain.
OneShotOnce ==
    \A v \in V : \A i, j \in DOMAIN copy[v] :
        copy[v][i].op = "use" /\ copy[v][j].op = "use" /\ Said(v, i) /\ Said(v, j) /\ copy[v][i].by = copy[v][j].by => i = j

\* 2d. Only the root delegates: every dlg in a verifier's chain is the
\* root's of its position (an admin never delegates).
OnlyRootDelegates ==
    \A v \in V : \A i \in DOMAIN copy[v] :
        copy[v][i].op = "dlg" => copy[v][i].by = TrueRoot(Take(copy[v], i - 1))

\* 2e. The honest sequencer appends no use past its key's expiry.
UseBeforeExpiry ==
    \A i \in DOMAIN log : log[i].op = "use" => i <= expiry[log[i].by]

\* 3. A verifier never accepts a forked log: what it admits comes from one
\* chain of valid entries it holds, never from two branches at once ...
NoForkAccepted ==
    \A v \in V :
        /\ Admit(v) \subseteq AddsIn(Says(seen[v], copy[v]))
        /\ \A i \in 1..Len(copy[v]) : Entry(Take(copy[v], i - 1), copy[v][i]) \in seen[v]
\* 3b. No fork is adopted. With an honest relay and issuer, whatever a
\* member signs twice or on an old head and hands its session peers, every
\* verifier's chain is a prefix of the sequenced log: any two verifiers'
\* chains are prefix-comparable, and a one-shot key adds at most one key
\* across all of them (OneShotOnce, globally). Unless a stolen root or
\* admin key signed a checkpoint of another branch: the residual of that
\* key until its revocation, as for its entries.
StolenCp == \E c \in cps : c.by \in stolen /\ CpAuthorised(c)
NoForkAdopted ==
    HonestRelay /\ ~StolenCp =>
        /\ \A v \in V : IsPrefix(copy[v], log)
        /\ \A v, w \in V : IsPrefix(copy[v], copy[w]) \/ IsPrefix(copy[w], copy[v])
        /\ \A v, w \in V : \A i \in DOMAIN copy[v], j \in DOMAIN copy[w] :
              copy[v][i].op = "use" /\ copy[w][j].op = "use" /\ copy[v][i].by = copy[w][j].by
                  => copy[v][i].subj = copy[w][j].subj
\* 3c. Whoever owns the relay: a verifier leaves an entry of its chain only
\* for the chain a checkpoint it takes names, or when an entry of its chain
\* is no longer valid (a revocation it took). No entry handed to it later,
\* whatever its signer or its id, moves it off the chain it adopted.
AdoptedKept == [][\A v \in V :
    \/ IsPrefix(copy[v], copy'[v])
    \/ hcp'[v] # hcp[v]
    \/ ~ValidChain(seen'[v], copy[v])]_vars

\* Liveness: a removal in the canonical log ends the key at every verifier
\* once an honest carrier reached it, and for good.
RemovalTakesEffect ==
    \A k \in Keys : (\E i \in DOMAIN log : log[i].op = "rm" /\ log[i].subj = k)
        ~> (\A v \in V : k \notin Admit(v))

\* m may remove k on chain c: its own key, what a code of its own enrolled
\* (also once m is gone), or as a machine of c.
OwnHere(c, m, k) == k = m \/ MadeBy(c, m, k) \/ (MemberOn(c, m) /\ OwnOf(c, m, k))
\* 2f. A removal in the canonical log denies its key at every verifier that
\* holds that log, whatever chain the relay handed it. A member's (signed
\* there under HonestMember) unless somebody else added the key on that chain.
SeenRemovalDenies ==
    \A v \in V : EntriesOf(log) \subseteq seen[v] =>
        \A i \in DOMAIN log : log[i].op = "rm" =>
            \/ log[i].subj \notin Admit(v)
            \/ log[i].by \in Members /\ ~OwnHere(Says(seen[v], copy[v]), log[i].by, log[i].subj)
\* 2f'. A verifier that was handed a removal whose signer may remove refuses
\* the removed key from then on, whatever else it was handed, and in whatever
\* order: also where an entry between two of the root's is refused. The signer
\* may remove when it is the root or a delegate of the removal's own prefix, or
\* the member whose key it is, and no revocation held refuses what it signed.
MaySign(S, e) ==
    /\ NotRevoked(S, e)
    /\ e.it.by = TrueRoot(e.log) \/ TrueDlg(e.log, e.it.by) \/ (e.it.by \in Members /\ e.it.by = e.it.subj)
RemovalHolds ==
    \A v \in V : \A e \in seen[v] :
        e.it.op = "rm" /\ OwnChain(seen[v], Append(e.log, e.it)) /\ MaySign(seen[v], e) => e.it.subj \notin Admit(v)
\* 2f''. Which of two valid entries on one prefix came first is the sequencer's
\* to say. Else two verifiers that hold the same entries of its channel, handed
\* in whatever order, are on one chain and admit the same keys.
Turned(q) == {[e |-> x.e, r |-> 1 + Cardinality({y \in q : y.e.log = x.e.log}) - x.r] : x \in q}
OneEach(v) == \A x, y \in seqd[v] : x # y /\ x.e.log = y.e.log => ~Valid(seen[v], x.e) \/ ~Valid(seen[v], y.e)
OrderFree ==
    \A v \in V : Turned(seqd[v]) # seqd[v] /\ OneEach(v) =>
        ChainOf(seen[v], Turned(seqd[v]), HeadOf(seen[v], hcp[v])) = copy[v]
\* 2f'''. A refused entry stands in a verifier's chain only on the way to the
\* head its valid checkpoint names, or to a valid entry where no valid one is
\* beside it; and what it takes away counts on that named chain alone: a revoked
\* key shuts nobody out.
OnTheWay ==
    \A v \in V : \A i \in 1..Len(copy[v]) :
        LET e == Entry(Take(copy[v], i - 1), copy[v][i])
        IN \/ Valid(seen[v], e)
           \/ CpValid(seen[v], hcp[v]) /\ IsPrefix(Take(copy[v], i), hcp[v].head)
           \/ /\ ~\E x \in seqd[v] : x.e.log = e.log /\ Valid(seen[v], x.e)
              /\ \E j \in (i + 1)..Len(copy[v]) : Valid(seen[v], Entry(Take(copy[v], j - 1), copy[v][j]))
RevokedShutsNobodyOut ==
    \A v \in V : \A k \in AddsIn(Says(seen[v], copy[v])) :
        \/ k \in LogAdmit(v) \/ ~Tied(v, copy[v])
        \/ \E e \in seen[v] : e.it.op = "rm" /\ e.it.subj = k /\ Valid(seen[v], e)
        \/ hcp[v] # NoCp /\ CpValid(seen[v], hcp[v]) /\ Has(hcp[v].head, "rm", k)
\* 2g. No member shuts out a machine it may not remove: one the root or an
\* admin added to the sequencer's log is admitted by every verifier whose
\* chain holds that addition, while neither the root nor an admin signed its
\* removal. (A member's branch, on which it added the same key and removed
\* it, denies nothing off itself.) Nor one that a code added: there a machine of
\* the chain that may remove it does, and one that took the code after it.
MayRemove(v, i, e) ==
    \/ e.it.by \in Roots \cup Admins
    \/ OwnHere(Says(seen[v], copy[v]), e.it.by, e.it.subj)
    \/ log[i].op = "use" /\ IsPrefix(Take(log, i), e.log)
AddedStays ==
    \A v \in V : \A i \in DOMAIN log :
        \/ log[i].op \notin {"add", "use"} \/ ~IsPrefix(Take(log, i), copy[v]) \/ ~Tied(v, copy[v]) \/ Checkpoints
        \/ \E e \in signed : e.it.op = "rm" /\ e.it.subj = log[i].subj /\ MayRemove(v, i, e)
        \/ log[i].subj \in Admit(v)

\* 3b. Every line a verifier keeps verifies: a copy with a broken signature
\* is never kept, so it never stands where the entry of its id would (a
\* removal, an undelegation: RemovalTakesEffect under the mutant).
SignedHeld == \A v \in V : bad[v] = {}

\* 4. No session stays open for a key its verifier's copy no
\* longer admits: a removal (or an undelegation that voids an add) taken
\* mid-session cuts it.
SessionsAdmitted == \A v \in V : sess[v] \subseteq Admit(v)
\* 5. A verifier never forgets an entry it took: a restart
\* reads back every one (log.jsonl), so a removal it saw keeps denying.
SeenKept == [][\A v \in V : seen[v] \subseteq seen'[v]]_vars

\* 6. The bound. A Life after a removal of k entered the
\* canonical log (or after the root revoked the issuer), no verifier
\* admits k (anyone), whatever the relay and the issuer withhold, unless
\* the checkpoint that keeps it fresh is a stolen key's (the residual of a
\* stolen admin key, as for its entries, until its undelegation reaches
\* the verifier). Every honest checkpoint issued after the removal names
\* it; every one issued before has lapsed.
StolenFresh(v) == Fresh(v) /\ hcp[v].by \in stolen
CheckpointBound ==
    \A v \in V : \A k \in Admit(v) :
        \/ StolenFresh(v)
        \/ /\ clock < irevAt + Life
           /\ clock < rmAt[k] + Life
\* 6b. A checkpoint always lapses: the one a verifier holds is dated no
\* later than its clock, so it lapses within a Life from now, whoever
\* signed it (a stolen admin key, an admin about to be undelegated), and
\* the next honest renewal is newer.
CheckpointLapses == \A v \in V : hcp[v] # NoCp => hcp[v].at <= clock

\* 7. A checkpoint a verifier takes is the root's or a
\* delegated admin's of the head it names (never the issuer's, the relay's
\* or the attacker's own key).
CheckpointSigner ==
    \A v \in V : hcp[v] # NoCp /\ CpValid(seen[v], hcp[v]) =>
        \/ hcp[v].by = TrueRoot(hcp[v].head)
        \/ hcp[v].by \in Admins /\ TrueDlg(hcp[v].head, hcp[v].by)
\* 7b. A verifier's chain extends the head its valid checkpoint names:
\* every entry the signer checkpointed is on it, whatever was handed to the
\* verifier before or after, by whom, in which order.
CheckpointOnChain ==
    \A v \in V : hcp[v] # NoCp /\ CpValid(seen[v], hcp[v]) => IsPrefix(hcp[v].head, copy[v])
\* 8. (liveness) No admission needs a checkpoint newer
\* than the life allows: when an admin renews and an honest carrier
\* reaches every verifier, each holds a fresh checkpoint for good, and one
\* whose checkpoint names the whole log is on it: a verifier handed a stale
\* sibling first is moved by the checkpoint that covers it (before, it
\* admitted no one for good). Until that checkpoint it stays on the
\* sibling: the relay ordered its entries.
OnCanon(v) == IsPrefix(copy[v], log)
RenewedStaysFresh == <>[](\A v \in V : Fresh(v) /\ (hcp[v].head = log => OnCanon(v)))

\* 9. A cancelled add code never yields a live machine: its one use the
\* sequencer took is its cancel's, for the throwaway key (no real holder's),
\* so no joiner's machine comes from it; and the throwaway, once its
\* removal is logged (the cancel finished), is never added again.
CancelledNeverLive ==
    \A j \in cancelled :
        /\ \E i \in DOMAIN log : log[i] = Item("use", tk[j], j)
        /\ \A i \in DOMAIN log : log[i].op = "use" /\ log[i].by = j => log[i].subj = tk[j]
        /\ \A i, n \in DOMAIN log :
              log[i] = Item("rm", tk[j], log[i].by) /\ n > i => ~(log[n].op \in {"add", "use"} /\ log[n].subj = tk[j])

-----------------------------------------------------------------------------
\* Witnesses: each must be violated (reachable).
W_AdminAdmits == ~\E v \in V : \E i \in DOMAIN copy[v] :
    copy[v][i].op = "add" /\ copy[v][i].by \in Admins /\ copy[v][i].subj \in Admit(v)
\* A stolen admin's fork behind its undelegation, seen and refused.
W_RevokedForkRefused == ~\E v \in V : \E e \in seen[v] :
    e.it.by \in stolen \cap Admins /\ e.it.op = "add" /\ (\E u \in seen[v] : Revokes(u, e.it.by)) /\ ~Valid(seen[v], e)
\* Two valid siblings seen by one verifier (a fork), one chain kept.
W_ForkSeen == ~\E v \in V : \E e, f \in seen[v] :
    e # f /\ e.log = f.log /\ Valid(seen[v], e) /\ Valid(seen[v], f)
\* An issuer-signed add delivered and not admitted.
W_IssuerRefused == ~\E v \in V : \E e \in seen[v] :
    e.it.by = Iss /\ e.it.op = "add" /\ e.it.subj \notin Admit(v) /\ EntriesOf(e.log) \subseteq seen[v]
\* A removal on a losing branch still denies.
W_RemovedOffChain == ~\E v \in V, k \in Keys :
    k \in AddsIn(copy[v]) /\ Removed(v, k) /\ ~Has(copy[v], "rm", k)
\* A member's removal on another branch held and not counted, its key admitted.
W_MemberRemovalOffChain == ~\E v \in V : \E e \in seen[v] :
    e.it.op = "rm" /\ e.it.by \in Members /\ Valid(seen[v], e) /\ e.it.subj \in Admit(v)
\* A member's removal of its own machine counted.
W_MemberRemoves == ~\E v \in V : \E e \in seen[v] :
    e.it.op = "rm" /\ e.it.by \in Members /\ Valid(seen[v], e) /\ e.it.subj \in AddsIn(copy[v]) \ Admit(v)
\* A removal after a refused entry denies its key; a checkpoint names a chain
\* with a refused entry, and is taken; what a refused removal took away stays away there.
W_RemovedPastRefused == ~\E v \in V : \E e \in seen[v] :
    e.it.op = "rm" /\ Valid(seen[v], e) /\ ~ValidChain(seen[v], e.log) /\ e.it.subj \in AddsIn(copy[v])
W_CpPastRefused == ~\E v \in V : Fresh(v) /\ ~ValidChain(seen[v], hcp[v].head)
W_RefusedRemovalDenies == ~\E v \in V : \E i \in DOMAIN copy[v] :
    copy[v][i].op = "rm" /\ ~Valid(seen[v], Entry(Take(copy[v], i - 1), copy[v][i])) /\ Fresh(v)
\* A key a one-shot key added is admitted.
W_Joined == ~\E v \in V : \E i \in DOMAIN copy[v] :
    copy[v][i].op = "use" /\ copy[v][i].subj \in Admit(v)
\* A rotation taken: the new root's entry in a verifier's chain.
W_Rotated == ~\E v \in V : \E i \in DOMAIN copy[v] : copy[v][i].by = R1
\* A verifier that trusts the new root and admits a key (both halves of
\* the rotation reached it), and one that trusts it and holds no rotate
\* (the relay withheld the entry).
W_NewRootAdmits == ~\E v \in V : newroot[v] /\ Admit(v) # {}
W_RotateWithheld == ~\E v \in V : newroot[v] /\ ~Rotated(copy[v]) /\ AddsIn(copy[v]) # {}
\* A session open at a verifier.
W_SessionOpen == ~\E v \in V : sess[v] # {}
\* The stolen old root's entry, after a rotate the verifier saw, refused.
W_OldRootRefused == ~\E v \in V : \E e \in seen[v] :
    e.it.by = R0 /\ R0 \in stolen /\ (\E u \in seen[v] : u.it.op = "rot") /\ EntriesOf(e.log) \subseteq seen[v] /\ ~Valid(seen[v], e)
\* A logged key refused only because the newest checkpoint lapsed.
W_CpLapsed == ~\E v \in V :
    hcp[v] # NoCp /\ CpValid(seen[v], hcp[v]) /\ Lapsed(hcp[v]) /\ ~icrl[v] /\ LogAdmit(v) # {}
\* A key admitted under a renewed checkpoint (issued after the clock moved).
W_CpRenewedAdmits == ~\E v \in V : Admit(v) # {} /\ hcp[v].at > 0
\* A revoked issuer refused through the checkpoint: v took one naming the CRL of issuers.
W_CpCarriesIssuers == ~\E v \in V : hcp[v].iss /\ icrl[v] /\ LogAdmit(v) # {}
\* A checkpoint named the chain against the order of arrival: a valid
\* entry the sequencer's channel handed v competes with the chain its
\* fresh checkpoint names, and is refused.
W_CpOffChain == ~\E v \in V : Fresh(v) /\ \E e \in Seqd(seqd[v]) :
    /\ Valid(seen[v], e) /\ e \notin EntriesOf(copy[v])
    /\ Len(e.log) < Len(hcp[v].head) /\ IsPrefix(e.log, hcp[v].head)
\* A competing entry refused: valid, on a prefix of v's chain, not on it.
W_ForkRefused == ~\E v \in V : \E e \in seen[v] :
    Valid(seen[v], e) /\ e \notin EntriesOf(copy[v]) /\ IsPrefix(Append(e.log, e.it), copy[v]) = FALSE
    /\ Len(e.log) < Len(copy[v]) /\ IsPrefix(e.log, copy[v])
\* A peer's entry held and not chosen, though it extends v's head.
W_PeerEntryHeld == ~\E v \in V : \E e \in seen[v] \ Seqd(seqd[v]) :
    Valid(seen[v], e) /\ e.log = copy[v]
\* An attacker's checkpoint delivered and refused.
W_CpForgedRefused == ~\E c \in cps : c.by \in {Iss, X} /\ \E v \in V : EntriesOf(c.head) \subseteq seen[v] /\ ~CpTakes(v, c)
\* A cancel finished: a cancelled code's throwaway removed.
W_CancelFinished == ~\E j \in cancelled : Has(log, "rm", tk[j])
\* The race: a joiner's use came first, the cancel is refused ("used").
W_CancelRaced == ~\E j \in OneShot :
    /\ Used(j) /\ j \notin cancelled /\ expiry[j] = Never /\ Len(log) < MaxLen
    /\ \E k \in Keys : ~Added(k)
    /\ ~ENABLED (\E k \in Keys : CancelStart(j, k))
=============================================================================

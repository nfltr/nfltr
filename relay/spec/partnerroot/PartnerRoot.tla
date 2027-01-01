---------------------------- MODULE PartnerRoot ----------------------------
\* An organisation's root rotation, as the machines of other organisations
\* follow it (spec/partnerroot/README.md). A design: no code yet.
\*
\* An organisation O is named to its partners by an id that pins its first
\* root (root 0). Its member log's genesis entry, signed by root 0, names
\* its recovery key; nfltr org rotate makes root e+1 and the recovery key
\* signs "the root of O is now e+1" (the rotation record: the genesis
\* entry and the newest rotate entry, whose position n orders it). No root
\* signs a rotation: a root is the key a rotation replaces because it was
\* lost or stolen.
\*
\* A partner's machine v (a customer's serving machine that holds a
\* vendor's organisation; a vendor's machine that holds its customer's)
\* keeps, on disk, the genesis it follows, the highest record position it
\* took and that record's root. It takes a record only when the recovery
\* key of the genesis it follows signed it and its position is above the
\* one it holds; it writes that before it applies it, ends every session
\* under the root it held and drops that root's statements. It admits a
\* peer only under the one root it holds, on a fresh statement of that
\* root (the issuer's CRL, 24 h; the member log's checkpoint, 7 days) that
\* does not list the peer.
\*
\* A partner that was given O's genesis id out of band (a grant's VOrg, an
\* invite) follows that genesis only (pinned). One that was given only the
\* id of root 0 takes the first genesis it is shown, signed by root 0
\* (first use), and from then follows it; shown a second genesis of the
\* same id (only a stolen root 0 can sign one) it refuses the organisation
\* until a person re-pins it by hand.
\*
\* The attacker owns the relay (it delivers, withholds, delays and replays
\* every record and statement, to each machine as it likes) and steals
\* roots, the current one included: with a stolen root it signs statements
\* of that root at any time, records naming its own root X in the form "the
\* old root names its successor" (taken only under mutant
\* old-root-vouches), and, with root 0, a second genesis naming its own
\* recovery key and records under it. The recovery key is the owner's
\* (whoever holds it is the organisation: spec/rootheld/README.md).
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    V,          \* partner machines
    Pinned,     \* those given O's genesis id out of band
    MaxEpoch,   \* rotations (state bound)
    MaxTime,    \* clock bound
    Life,       \* a statement's life at a verifier
    MaxSteal,   \* roots the attacker steals (state bound)
    Mutant

X == -1         \* the attacker's own root
NoRoot == -2
Roots == 0..MaxEpoch
Peers == {"k", "m"}     \* O's members: k is the one O removes

VARIABLES
    now,
    epoch,      \* O's current root (rotations done)
    rotAt,      \* rotAt[r]: when root r was rotated out, or -1
    stolen,     \* roots the attacker holds
    rem,        \* when O removed k, or -1
    pinned,     \* pinned[v]: v follows the owner's genesis only
    mem,        \* mem[v]: [g, n, root] in v's process: the genesis it follows ("none": not yet), the record position, the root
    disk,       \* disk[v]: the same, written and synced: what a restart reads
    seen,       \* seen[v]: the genesis entries v was shown
    broken,     \* broken[v]: v was shown two genesis entries of the id: refuses O until re-pinned by hand
    hand,       \* history: a person re-pinned v by hand
    st,         \* st[v]: the statement of mem[v].root v holds: [at, k] (at -1: none; k: it lists k)
    sess        \* sess[v]: open sessions [r, p, ge]: the root, the peer, the epoch of the grant it stands on (-1: none)

vars == <<now, epoch, rotAt, stolen, rem, pinned, mem, disk, seen, broken, hand, st, sess>>

Trust == [g : {"none", "g", "gx"}, n : 0..MaxEpoch, root : Roots \cup {X}]
Sess == [r : Roots \cup {X}, p : Peers, ge : -1..MaxEpoch]

TypeOK ==
    /\ now \in 0..MaxTime
    /\ epoch \in Roots
    /\ rotAt \in [Roots -> -1..MaxTime]
    /\ stolen \subseteq Roots
    /\ rem \in -1..MaxTime
    /\ pinned \in [V -> BOOLEAN]
    /\ mem \in [V -> Trust]
    /\ disk \in [V -> Trust]
    /\ seen \in [V -> SUBSET {"g", "gx"}]
    /\ broken \in [V -> BOOLEAN]
    /\ hand \in [V -> BOOLEAN]
    /\ st \in [V -> [at : -1..MaxTime, k : BOOLEAN]]
    /\ sess \in [V -> SUBSET Sess]

Start(v) == [g |-> IF v \in Pinned THEN "g" ELSE "none", n |-> 0, root |-> 0]

Init ==
    /\ now = 0
    /\ epoch = 0
    /\ rotAt = [r \in Roots |-> -1]
    /\ stolen = {}
    /\ rem = -1
    /\ pinned = [v \in V |-> v \in Pinned]
    /\ mem = [v \in V |-> Start(v)]
    /\ disk = [v \in V |-> Start(v)]
    /\ seen = [v \in V |-> IF v \in Pinned THEN {"g"} ELSE {}]
    /\ broken = [v \in V |-> FALSE]
    /\ hand = [v \in V |-> FALSE]
    /\ st = [v \in V |-> [at |-> 0, k |-> FALSE]]
    /\ sess = [v \in V |-> {}]

\* The records that exist. The owner's: the genesis (n 0) and one per
\* rotation, each signed by the recovery key. The attacker's: with a
\* stolen root s, "s names X its successor" at any position; with root 0,
\* a second genesis (gx) naming its own recovery key, and that key's
\* records for X.
Rec(g, n, root, by, sr) == [g |-> g, n |-> n, root |-> root, by |-> by, sr |-> sr]
Owners == {Rec("g", e, e, "rec", NoRoot) : e \in 0..epoch}
OldRoots == {Rec("g", n, X, "old", s) : n \in 1..MaxEpoch, s \in stolen}
Forged == IF 0 \in stolen THEN {Rec("gx", 0, 0, "recx", NoRoot)} \cup {Rec("gx", n, X, "recx", NoRoot) : n \in 1..MaxEpoch} ELSE {}
Records == Owners \cup OldRoots \cup Forged

\* A genesis names its recovery key: the owner's names rec, the forged one recx.
RecoveryOf(g) == IF g = "g" THEN "rec" ELSE "recx"

\* When root r began to sign.
Began(r) == IF r = 0 THEN 0 ELSE rotAt[r - 1]

\* O's own statement of root r at time t exists: r signed from its start
\* to its rotation (nfltr org rotate replaces the issuer under it; a lost
\* root signs nothing). Mutant old-issuer-runs: the rotated-out root's
\* issuer keeps signing.
Tenure(r, t) ==
    /\ r \in 0..epoch
    /\ Began(r) <= t /\ t <= now
    /\ rotAt[r] = -1 \/ t <= rotAt[r] \/ Mutant = "old-issuer-runs"

\* It lists k when O removed k by then: a removal made under an earlier
\* root too (the member log is one log across the rotation, and the
\* issuer gives a revoked name no certificate under the new root). Mutant
\* rotation-forgets-removals: the new root's statements start empty.
Lists(r, t) == rem # -1 /\ rem <= t /\ (Mutant = "rotation-forgets-removals" => Began(r) <= rem)

Fresh(v, t) == st[v].at # -1 /\ t < st[v].at + Life

\* O rotates: the recovery key signs root epoch + 1, which signs its first
\* statement in the same act; the root it replaces signs no more.
Rotate ==
    /\ epoch < MaxEpoch
    /\ rotAt' = [rotAt EXCEPT ![epoch] = now]
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<now, stolen, rem, pinned, mem, disk, seen, broken, hand, st, sess>>

\* The attacker takes a root: the current one (why O rotates) or an old one.
Steal(r) ==
    /\ r \in 0..epoch /\ r \notin stolen
    /\ Cardinality(stolen) < MaxSteal
    /\ stolen' = stolen \cup {r}
    /\ UNCHANGED <<now, epoch, rotAt, rem, pinned, mem, disk, seen, broken, hand, st, sess>>

\* O removes its member k (its member log, its issuer's CRL).
Remove ==
    /\ rem = -1
    /\ rem' = now
    /\ UNCHANGED <<now, epoch, rotAt, stolen, pinned, mem, disk, seen, broken, hand, st, sess>>

\* v's trust once it took record m.
Taken(m) == [g |-> m.g, n |-> m.n, root |-> m.root]

\* v takes record m by its rule. The signer: the recovery key of m's
\* genesis (mutant old-root-vouches: or the root v holds, naming its
\* successor). The order: above the position v holds, any distance (the
\* relay keeps only the newest record; mutant chain-step-only: the next
\* position only; mutant replay-accepted: any other position).
Signed(v, m) ==
    \/ m.by = RecoveryOf(m.g)
    \/ Mutant = "old-root-vouches" /\ m.by = "old" /\ m.sr = mem[v].root
Above(v, m) ==
    CASE Mutant = "replay-accepted" -> m.n # mem[v].n
      [] Mutant = "chain-step-only" -> m.n = mem[v].n + 1
      [] OTHER -> m.n > mem[v].n

\* The relay (or a peer's session, or a file carried by hand) shows v a
\* record. v follows no genesis yet: it takes m's (first use), or m's
\* must be the one it was given. v follows m's genesis: it takes m when
\* signed and above. v follows another: pinned, it ignores m; not pinned,
\* it was shown two genesis entries of one id and refuses O from now
\* (mutant conflict-ignored: it keeps the first; mutant pinned-breaks: a
\* pinned machine refuses too). The new trust is written before it is
\* applied (mutant epoch-memory-only, the code before: a vendor's
\* verifier lives in the process only), every session under the old
\* root ends (mutant keep-old-sessions: the old root's sessions run on)
\* and the old root's statement is dropped.
Deliver(v, m) ==
    /\ m \in Records
    /\ ~broken[v]
    /\ seen' = [seen EXCEPT ![v] = @ \cup {m.g}]
    /\ LET follows == IF mem[v].g = "none" THEN m.g ELSE mem[v].g
           clash == m.g # follows
           take == ~clash /\ Signed(v, m) /\ Above(v, m)
           breaks == clash /\ (~pinned[v] \/ Mutant = "pinned-breaks") /\ Mutant # "conflict-ignored"
           t == IF take THEN Taken(m) ELSE [mem[v] EXCEPT !.g = follows]
       IN /\ mem' = [mem EXCEPT ![v] = t]
          /\ disk' = [disk EXCEPT ![v] = IF take /\ Mutant = "epoch-memory-only" THEN [@ EXCEPT !.g = follows] ELSE t]
          /\ broken' = [broken EXCEPT ![v] = breaks]
          /\ st' = [st EXCEPT ![v] = IF take THEN [at |-> -1, k |-> FALSE] ELSE @]
          /\ sess' = [sess EXCEPT ![v] = IF breaks \/ (take /\ Mutant # "keep-old-sessions") THEN {} ELSE @]
          /\ take \/ breaks \/ mem[v].g = "none" \/ m.g \notin seen[v]
    /\ UNCHANGED <<now, epoch, rotAt, stolen, rem, pinned, hand>>

\* The relay hands v a statement of the root v holds, signed at t, newer
\* than the one v holds: O's own (Tenure, Lists), or one a stolen root
\* or the attacker's root signed, listing what the attacker likes.
DeliverS(v, t, k) ==
    /\ ~broken[v]
    /\ st[v].at < t /\ t <= now
    /\ \/ Tenure(mem[v].root, t) /\ k = Lists(mem[v].root, t)
       \/ mem[v].root \in stolen \cup {X}
    /\ st' = [st EXCEPT ![v] = [at |-> t, k |-> k]]
    /\ sess' = [sess EXCEPT ![v] = IF k THEN {x \in @ : x.p # "k"} ELSE @]
    /\ UNCHANGED <<now, epoch, rotAt, stolen, rem, pinned, mem, disk, seen, broken, hand>>

\* v admits peer p, whose certificates chain to the root v holds (one
\* under any other root is refused: the refusal names the root v holds
\* and the command that reads the organisation's record again), on a
\* fresh statement that does not list p. ge: the session stands on a
\* grant O's root or issuer signed at epoch ge. A grant of an earlier
\* root ended with that root: the person asks again (mutant
\* old-grant-kept). Mutant no-lapse: a statement never lapses.
Open(v, p, ge) ==
    /\ ~broken[v]
    /\ sess[v] = {}
    /\ Fresh(v, now) \/ Mutant = "no-lapse"
    /\ ~(p = "k" /\ st[v].k)
    /\ ge \in -1..epoch
    /\ ge \in {-1, mem[v].n} \/ (Mutant = "old-grant-kept" /\ ge <= mem[v].n)
    /\ sess' = [sess EXCEPT ![v] = {[r |-> mem[v].root, p |-> p, ge |-> ge]}]
    /\ UNCHANGED <<now, epoch, rotAt, stolen, rem, pinned, mem, disk, seen, broken, hand, st>>

\* v's process restarts: its sessions end, it reads its trust back.
Restart(v) ==
    /\ mem' = [mem EXCEPT ![v] = disk[v]]
    /\ sess' = [sess EXCEPT ![v] = {}]
    /\ st' = [st EXCEPT ![v] = IF disk[v].root = mem[v].root THEN @ ELSE [at |-> -1, k |-> FALSE]]
    /\ UNCHANGED <<now, epoch, rotAt, stolen, rem, pinned, disk, seen, broken, hand>>

\* A person of v's organisation, told by v's refusal, checks O's genesis
\* id and current root with O's owner out of band and pins them by hand:
\* when v refuses O (two genesis entries), or v is behind and admits no
\* one. From then v follows the owner's genesis only.
HandPin(v) ==
    /\ broken[v] \/ (mem[v].g # "gx" /\ mem[v].n < epoch /\ ~Fresh(v, now))
    /\ pinned' = [pinned EXCEPT ![v] = TRUE]
    /\ mem' = [mem EXCEPT ![v] = [g |-> "g", n |-> epoch, root |-> epoch]]
    /\ disk' = [disk EXCEPT ![v] = [g |-> "g", n |-> epoch, root |-> epoch]]
    /\ seen' = [seen EXCEPT ![v] = {"g"}]
    /\ broken' = [broken EXCEPT ![v] = FALSE]
    /\ hand' = [hand EXCEPT ![v] = TRUE]
    /\ st' = [st EXCEPT ![v] = [at |-> -1, k |-> FALSE]]
    /\ sess' = [sess EXCEPT ![v] = {}]
    /\ UNCHANGED <<now, epoch, rotAt, stolen, rem>>

\* Time passes; a session whose statement lapsed ends.
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ sess' = [v \in V |-> IF Fresh(v, now') \/ Mutant = "no-lapse" THEN sess[v] ELSE {}]
    /\ UNCHANGED <<epoch, rotAt, stolen, rem, pinned, mem, disk, seen, broken, hand, st>>

Next ==
    \/ Rotate
    \/ \E r \in Roots : Steal(r)
    \/ Remove
    \/ \E v \in V, m \in Records : Deliver(v, m)
    \/ \E v \in V, t \in 1..MaxTime, k \in BOOLEAN : DeliverS(v, t, k)
    \/ \E v \in V, p \in Peers, ge \in -1..MaxEpoch : Open(v, p, ge)
    \/ \E v \in V : Restart(v)
    \/ \E v \in V : HandPin(v)
    \/ Tick

Spec == Init /\ [][Next]_vars

\* Fair: the newest record of the owner reaches every machine (the relay's
\* root mailbox keeps only the newest), and time passes.
Newest == Rec("g", epoch, epoch, "rec", NoRoot)
LiveSpec == Spec /\ WF_vars(Tick) /\ \A v \in V : WF_vars(Deliver(v, Newest))

---------------------------------------------------------------------------
\* A partner holds only a root the owner's recovery key vouched, at its
\* own position; never the attacker's, whatever roots were stolen. The
\* one exception is first use: a machine given only the id of root 0,
\* shown a forged genesis by an attacker who holds root 0 itself.
VouchedOnly == \A v \in V :
    /\ pinned[v] => mem[v].g = "g" /\ mem[v].root = mem[v].n /\ mem[v].n <= epoch
    /\ mem[v].root = X => ~pinned[v] /\ 0 \in stolen /\ mem[v].g = "gx"
    /\ mem[v].g # "gx" => mem[v].root = mem[v].n /\ mem[v].n <= epoch

\* One root at a time: every open session is under the root v holds now;
\* no window in which the old root and the new one both admit.
OneRoot == \A v \in V : \A x \in sess[v] : x.r = mem[v].root

\* No rollback: a machine's record position never goes down, across a
\* restart and whatever the relay replays (a hand re-pin of a machine
\* that refused the organisation aside).
NoRollback == [][\A v \in V : mem'[v].n >= mem[v].n \/ (broken[v] /\ ~broken'[v])]_vars

\* A rotation reaches a partner or the partner refuses: a root that was
\* rotated out and not stolen admits no one a statement's life after its
\* rotation, whatever the relay withholds.
RotationBound == \A v \in V : \A x \in sess[v] :
    x.r \in Roots /\ x.r \notin stolen /\ rotAt[x.r] # -1 => now < rotAt[x.r] + Life

\* A removal carries over a rotation: a member O removed has no session
\* a statement's life on under any root of O the attacker does not hold.
RemovedStaysOut == \A v \in V : \A x \in sess[v] :
    x.p = "k" /\ rem # -1 /\ x.r \in Roots \ stolen => now < rem + Life

\* A grant ends with the root it was signed under: no session stands on
\* a grant of an earlier root than the one its machine holds.
GrantsEnd == \A v \in V : \A x \in sess[v] : x.ge \in {-1, mem[v].n}

\* A machine that follows by first use and was shown two genesis entries
\* refuses the organisation: no session, until a person re-pins it.
ConflictRefuses == \A v \in V : ~pinned[v] /\ seen[v] = {"g", "gx"} => broken[v] /\ sess[v] = {}

\* A stolen root 0 cannot make a pinned partner refuse the organisation.
PinnedNeverBroken == \A v \in V : pinned[v] => ~broken[v]

\* What a restart reads is what the machine took.
Kept == \A v \in V : disk[v] = mem[v]

\* Every pinned partner ends at the owner's newest root.
Converges == <>[](\A v \in V : pinned[v] => mem[v].n = epoch)

\* Witnesses: each must be violated (the state is reachable).
WitnessMoved == ~\E v \in V : mem[v].n = MaxEpoch /\ pinned[v] /\ ~hand[v] /\ \E x \in sess[v] : x.r = MaxEpoch
WitnessStolenWithheld == ~\E v \in V : \E x \in sess[v] : x.r \in stolen /\ rotAt[x.r] # -1 /\ now >= rotAt[x.r] + Life
WitnessLapsedRefused == ~\E v \in V : mem[v].n < epoch /\ mem[v].root \notin stolen /\ ~Fresh(v, now) /\ ~broken[v]
WitnessFirstUseCaptured == ~\E v \in V : mem[v].root = X /\ sess[v] # {}
WitnessConflict == ~\E v \in V : broken[v]
WitnessHand == ~\E v \in V : hand[v] /\ sess[v] # {}
WitnessRemovedOverRotation == ~\E v \in V : mem[v].root \in Roots /\ rem # -1 /\ Began(mem[v].root) > rem /\ st[v].k
WitnessGrant == ~\E v \in V : \E x \in sess[v] : x.ge = 1
=============================================================================

----------------------------- MODULE PlusLedger -----------------------------
(***************************************************************************)
(* The pass issuer's own memory (core/pluspass FileLedger, Spent and their *)
(* mark; PlusPass.tla has the spend and its holder lease). One purchase,   *)
(* at most Budget passes a calendar month. A client asks with a batch it   *)
(* blinded once under a key and sends again until it is answered: the      *)
(* grant is written with the batch's digest before the answer, so a retry  *)
(* is signed again and counts once. The ledger is copied off the machine;  *)
(* the spent set and the signing keys never are. A lost machine comes back *)
(* by Restore: the ledger as copied, new keys, no spent pass: every pass   *)
(* of the old keys is refused, for its spend may be the one the copy never *)
(* saw. An older file put back by hand does not agree with the mark kept   *)
(* beside the keys: the issuer does not start until Restore.               *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Batches,   \* the client's requests (one pass each)
    Shares,    \* share ids
    Budget,    \* passes a purchase and calendar month
    MaxMonth,
    MaxGen,    \* generations of the signing keys (one more at each restore)
    Mutant     \* "none", or a bug put back (spec/README.md)

VARIABLES
    month,
    gen,       \* the signing keys' generation
    up,        \* the issuer runs (its files agree with the mark)
    ledger,    \* {<<batch, key generation, month>>}: grants, fsynced
    spent,     \* {<<pass, share>>}: a pass is <<batch, key generation>>
    signed,    \* ghost: {<<batch, generation, month>>} ever signed
    got,       \* passes the client holds
    ok,        \* ghost: {<<pass, share>>} spends answered ok
    copy,      \* the ledger's copy off the machine
    old,       \* [l, s]: both files as they once were on the machine
    lost,      \* ghost: grants no restored ledger has, by month
    refused,   \* ghost: a granted batch's retry was refused
    act

vars == <<month, gen, up, ledger, spent, signed, got, ok, copy, old, lost, refused, act>>

Months == 0..MaxMonth
Gens == 1..MaxGen
Grants == Batches \X Gens \X Months
Tokens == Batches \X Gens
In(L, m) == {g \in L : g[3] = m}

TypeOK ==
    /\ month \in Months /\ gen \in Gens /\ up \in BOOLEAN
    /\ ledger \subseteq Grants /\ copy \subseteq Grants /\ signed \subseteq Grants
    /\ spent \subseteq Tokens \X Shares /\ ok \subseteq Tokens \X Shares
    /\ got \subseteq Tokens
    /\ old.l \subseteq Grants /\ old.s \subseteq Tokens \X Shares
    /\ lost \in [Months -> SUBSET Grants]
    /\ refused \in BOOLEAN

Init ==
    /\ month = 0 /\ gen = 1 /\ up = TRUE
    /\ ledger = {} /\ spent = {} /\ signed = {} /\ got = {} /\ ok = {}
    /\ copy = {} /\ old = [l |-> {}, s |-> {}]
    /\ lost = [m \in Months |-> {}]
    /\ refused = FALSE /\ act = "init"

\* Issuer.Issue: batch b, blinded under the live keys. Known: signed again.
\* New: within the month's budget, granted (fsynced) and signed. The answer
\* may be lost, or the issuer crash after the fsync (heard is FALSE).
Issue(b, heard) ==
    LET known == \E g \in ledger : g[1] = b /\ g[2] = gen
        room == Cardinality(In(ledger, month)) < Budget \/ Mutant = "over-budget"
        new == <<b, gen, month>>
        replay == known /\ Mutant # "no-replay"
    IN
    /\ up
    /\ replay \/ ~known \/ Mutant = "no-replay"
    /\ IF replay \/ room
       THEN /\ ledger' = IF replay THEN ledger ELSE ledger \cup {new}
            /\ signed' = IF replay THEN signed ELSE signed \cup {new}
            /\ got' = IF heard THEN got \cup {<<b, gen>>} ELSE got
            /\ act' = IF replay THEN "replay" ELSE "grant"
            /\ UNCHANGED refused
       ELSE /\ refused' = (refused \/ known)
            /\ act' = "budget"
            /\ UNCHANGED <<ledger, signed, got>>
    /\ UNCHANGED <<month, gen, up, spent, ok, copy, old, lost>>

\* Issuer.Spend: a pass of a live key, for one share.
Spend(p, s) ==
    /\ up /\ p \in got
    /\ p[2] = gen \/ Mutant = "keys-kept"
    /\ ~\E x \in spent : x[1] = p /\ x[2] # s
    /\ spent' = spent \cup {<<p, s>>}
    /\ ok' = ok \cup {<<p, s>>}
    /\ act' = "spend"
    /\ UNCHANGED <<month, gen, up, ledger, signed, got, copy, old, lost, refused>>

\* The ledger is copied off the machine.
Copy ==
    /\ up /\ copy # ledger /\ copy' = ledger /\ act' = "copy"
    /\ UNCHANGED <<month, gen, up, ledger, spent, signed, got, ok, old, lost, refused>>

\* Both files are kept as they are now, to be put back by hand (Older).
Keep ==
    /\ up /\ old # [l |-> ledger, s |-> spent]
    /\ old' = [l |-> ledger, s |-> spent] /\ act' = "keep"
    /\ UNCHANGED <<month, gen, up, ledger, spent, signed, got, ok, copy, lost, refused>>

\* An older file is put back (or the file is gone) and the issuer starts:
\* the mark names a longer one, so it refuses to run.
Older(which) ==
    LET l == IF which = "ledger" THEN old.l ELSE ledger
        s == IF which = "spent" THEN old.s ELSE spent
    IN
    /\ up /\ <<l, s>> # <<ledger, spent>>
    /\ ledger' = l /\ spent' = s
    /\ up' = (Mutant = "unmarked")
    /\ act' = "older"
    /\ UNCHANGED <<month, gen, signed, got, ok, copy, old, lost, refused>>

\* nfltr-passissuer restore: the ledger as copied, new keys, no spent pass.
Restore ==
    /\ gen < MaxGen
    /\ gen' = gen + 1
    /\ ledger' = IF Mutant = "empty-ledger" THEN {} ELSE copy
    /\ spent' = {}
    /\ lost' = [m \in Months |-> In(signed \ copy, m)]
    /\ up' = TRUE
    /\ act' = "restore"
    /\ UNCHANGED <<month, signed, got, ok, copy, old, refused>>

Tick ==
    /\ month < MaxMonth /\ month' = month + 1 /\ act' = "tick"
    /\ UNCHANGED <<gen, up, ledger, spent, signed, got, ok, copy, old, lost, refused>>

Next ==
    \/ \E b \in Batches, h \in BOOLEAN : Issue(b, h)
    \/ \E p \in Tokens, s \in Shares : Spend(p, s)
    \/ Copy \/ Keep \/ Restore \/ Tick
    \/ \E w \in {"ledger", "spent"} : Older(w)

Spec == Init /\ [][Next]_vars

\* A pass is answered ok for one share, whatever was lost or put back.
SpentOnce == \A x, y \in ok : x[1] = y[1] => x[2] = y[2]
\* The passes that can still be spent are within the budget, always.
LiveWithinBudget == \A m \in Months : Cardinality({g \in signed : g[2] = gen /\ g[3] = m}) <= Budget
\* Every pass ever signed is within the budget but for the grants no copy
\* had when the machine was lost, whose passes are void.
SignedWithinBudget == \A m \in Months : Cardinality(In(signed, m)) <= Budget + Cardinality(lost[m])
\* A granted batch's retry gets its passes while their key lives.
GrantKept == ~refused

WitnessReplay == act # "replay"
WitnessBudget == act # "budget"
WitnessRefusedStart == up
WitnessLost == \A m \in Months : lost[m] = {}
WitnessAfterRestore == ~(gen > 1 /\ \E x \in ok : x[1][2] = gen)
=============================================================================

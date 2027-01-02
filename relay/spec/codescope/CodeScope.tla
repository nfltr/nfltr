---------------------------- MODULE CodeScope ----------------------------
\* A join code that names what the machine it enrols may become
\* (spec/codescope/README.md). A design: no code yet.
\*
\* A code is an entry of the organisation's member log, signed by its
\* maker: the root, or a member's key (an admin's, or a machine that was
\* itself enrolled with the power to enrol). The entry names the code's
\* one-shot key and its scope: the machine names it may take, the groups
\* the machine gets, what the machine may do for its person (approve,
\* administer, enrol further machines), how many machines it enrols and
\* when it ends. The text a person carries to the new machine holds the
\* one-shot key only; nothing in it is believed.
\*
\* A machine joins with a redeem entry the one-shot key signs over the
\* machine's own key and name. The log's rule (every member replays it;
\* the issuer applies it first, as the log's sequencer) takes the redeem
\* only inside the scope, while the code has a use left, was not
\* cancelled, and its maker is still a member whose own authority covers
\* the scope; the sequencer alone holds it to the code's life (no
\* verifier reads a clock). The machine's entry names the code. What the
\* machine may do is what its code named and its person may still do,
\* never more. That holds for removing machines too: a machine removes
\* another machine of its person only with a power its entry names.
\*
\* A machine may be in the log by no code: a machine-add entry the root or
\* an admin key signed, or an invite of theirs its key joined by. The same
\* rule holds for it: it may do what that entry names, and an entry that
\* names nothing (every one written before entries named powers) gives
\* nothing, whoever signed it.
\*
\* A log may begin with codes made before codes named names and powers
\* (Old): the machines they enrolled then stay, holding nothing, and no
\* such code enrols another.
\*
\* The environment: anyone may hold a code (a leaked one) and ask for any
\* name with any key, any number of times, at any time (the relay replays
\* and withholds requests and answers); the issuer restarts; the issuer
\* is restored from a backup that lost any of its newest redeems and
\* cancels; a maker is removed or loses part of its authority. The issuer
\* and the makers' keys are honest here: an issuer or a relay that forges
\* is spec/proverif/codescope.pv.
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Codes,      \* code ids (the one-shot keys)
    Keys,       \* machine keys that ask to join
    Names,      \* machine names
    Groups,
    SubGroups,  \* the groups of the maker that is not the root
    SubMay,     \* what that maker may do
    Others,     \* the powers a person holds beside enrolling: "approve", "admin", "manage-own"
    MaxUses,
    MaxLife,    \* the longest life a code may name
    MaxTime,    \* clock bound
    Added,      \* the keys a machine-add or an invite may admit, by no code
    Old,        \* the codes the log holds from before codes named names and powers
    OldKeys,    \* the machine keys such a code may have enrolled back then
    Mutant

\* What a machine may do for its person: approve access requests,
\* administer (the relay's admin tasks, the people acts), enrol further
\* machines, manage-own (remove its person's other machines). Approving
\* and administering have one rule here (Others).
Powers == Others \cup {"enrol"}
\* root: the organisation's root. sub: any other maker (an admin's key, a
\* member's machine); its authority is its own entry's groups and powers.
Makers == {"root", "sub"}
\* The powers of which one lets a machine remove another machine of its
\* person.
Removers == {"manage-own", "admin"}

VARIABLES
    now,
    auth,       \* auth[mk]: [groups, may]: what a maker holds itself
    gone,       \* makers removed (a machine removed, an admin undelegated, a root rotated out)
    add,        \* add[k]: the log's machine-add (or invite) of key k: its maker and the powers it names
    code,       \* code[c]: the log's code entry, maker "none" before it is made
    dead,       \* the log's cancel entries
    mach,       \* the log's machines: [key, name, groups, may, code], code "add": by no code
    spent,      \* spent[c]: the redeems of c the log holds
    void,       \* codes the issuer's own log voided at a restore
    restored,   \* the issuer was restored from a backup (once)
    cert,       \* history: every certificate issued: the machine, and what was true then
    stopd,      \* history: every code ever cancelled (a restore may lose the entry)
    acted,      \* history: [who, p]: a machine used power p, who: what admitted it (Who)
    ended,      \* makers whose machine the issuer renews no more: their person's sign-in ended
    rmv         \* the log's removals a machine signed: [by, of, who: by's, kin: of was a machine of by's person]

vars == <<now, auth, gone, add, code, dead, mach, spent, void, restored, cert, stopd, acted, rmv, ended>>

NoCode == [maker |-> "none", names |-> {}, groups |-> {}, may |-> {}, uses |-> 0, exp |-> 0, wide |-> FALSE]
\* wide: it named a power its maker did not hold.
NoAdd == [maker |-> "none", may |-> {}, wide |-> FALSE]
AddRec == [maker : Makers, may : SUBSET Powers, wide : BOOLEAN]
CodeRec == [maker : Makers, names : SUBSET Names, groups : SUBSET Groups, may : SUBSET Powers,
            uses : 1..MaxUses, exp : 1..(MaxTime + MaxLife), wide : BOOLEAN]
Auth == [groups : SUBSET Groups, may : SUBSET Powers]
Mach == [key : Keys, name : Names, groups : SUBSET Groups, may : SUBSET Powers, code : Codes \cup {"none", "add"}]
Cert == [key : Keys, name : Names, groups : SUBSET Groups, may : SUBSET Powers, code : Codes,
         late : BOOLEAN, stopped : BOOLEAN, over : BOOLEAN]

TypeOK ==
    /\ now \in 0..MaxTime
    /\ auth \in [Makers -> Auth]
    /\ gone \subseteq Makers
    /\ add \in [Keys -> AddRec \cup {NoAdd}]
    /\ code \in [Codes -> CodeRec \cup {NoCode}]
    /\ dead \subseteq Codes
    /\ mach \subseteq Mach
    /\ spent \in [Codes -> 0..(MaxUses + Cardinality(Keys) + 1)]
    /\ void \subseteq Codes
    /\ restored \in BOOLEAN
    /\ cert \subseteq Cert
    /\ stopd \subseteq Codes
    /\ acted \subseteq [who : Codes \cup Keys, p : Powers]
    /\ ended \subseteq {"sub"}
    /\ rmv \subseteq [by : Keys, of : Keys, who : Codes \cup Keys, kin : BOOLEAN]

\* What the log makes of an entry from before codes named names: the root's
\* code of one use, for any name, that names no group and no power.
OldCode == [maker |-> "root", names |-> Names, groups |-> {}, may |-> {}, uses |-> 1, exp |-> MaxTime + 1, wide |-> FALSE]
\* The machine such a code c enrolled back then as n, and its certificate.
OldMach(c, k, n) == [key |-> k, name |-> n, groups |-> {},
                     may |-> IF Mutant = "old-code-gives-powers" THEN Powers ELSE {}, code |-> c]
OldCert(m) == [key |-> m.key, name |-> m.name, groups |-> m.groups, may |-> m.may, code |-> m.code,
               late |-> FALSE, stopped |-> FALSE, over |-> FALSE]
\* The history a log may begin with: no machine by an old code, or one.
Histories == {{}} \cup {{OldMach(c, k, n)} : c \in Old, k \in OldKeys, n \in Names}

Init ==
    /\ now = 0
    /\ auth = [mk \in Makers |-> IF mk = "root" THEN [groups |-> Groups, may |-> Powers]
                                                 ELSE [groups |-> SubGroups, may |-> SubMay]]
    /\ gone = {}
    /\ add = [k \in Keys |-> NoAdd]
    /\ code = [c \in Codes |-> IF c \in Old THEN OldCode ELSE NoCode]
    /\ dead = {}
    /\ mach \in Histories
    /\ spent = [c \in Codes |-> Cardinality({m \in mach : m.code = c})]
    /\ void = {}
    /\ restored = FALSE
    /\ cert = {OldCert(m) : m \in mach}
    /\ stopd = {}
    /\ acted = {}
    /\ rmv = {}
    /\ ended = {}

\* The key is a removed machine's: it signs and joins no more.
Removed(k) == \E r \in rmv : r.of = k

Made(c) == code[c].maker # "none"

\* A scope is inside an authority: no group and no power the authority
\* lacks.
Within(sc, a) == sc.groups \subseteq a.groups /\ sc.may \subseteq a.may

\* The maker of c may still enrol what c names: it enrols at all, and its
\* own groups and powers cover the scope now.
Covers(c) == "enrol" \in auth[code[c].maker].may /\ Within(code[c], auth[code[c].maker])

\* The machines the log holds for c.
Of(c) == {m \in mach : m.code = c}

\* What admitted machine m: its code, or its own key when a machine-add or
\* an invite did; the powers that entry names; and the entry's maker.
Who(m) == IF m.code \in Codes THEN m.code ELSE m.key
Named(w) == IF w \in Codes THEN code[w].may ELSE add[w].may
MakerOf(m) == IF m.code \in Codes THEN code[m.code].maker ELSE add[m.key].maker

\* The root (or an admin's key) adds the machine key k by a machine-add
\* entry, or by an invite its key joins by: the entry names the powers ps,
\* {} when it says nothing of them, as every entry from before did.
AddMachine(mk, k, n, ps) ==
    /\ k \in Added
    /\ add[k].maker = "none"
    /\ mk \notin gone
    /\ Mutant = "ended-maker-signs" \/ mk \notin ended
    /\ ~Removed(k)
    /\ \A x \in mach : x.key # k /\ x.name # n
    /\ Mutant = "add-unchecked" \/ ps \subseteq auth[mk].may
    /\ add' = [add EXCEPT ![k] = [maker |-> mk, may |-> ps, wide |-> mk \in ended \/ ~(ps \subseteq auth[mk].may)]]
    /\ mach' = mach \cup {[key |-> k, name |-> n, groups |-> {},
                           may |-> IF Mutant = "absent-is-all" /\ ps = {} THEN Powers ELSE ps,
                           code |-> "add"]}
    /\ UNCHANGED <<now, auth, gone, code, dead, spent, void, restored, cert, stopd, acted, rmv, ended>>

\* A maker signs a code entry: within its own authority, for at most
\* MaxLife. The log takes no entry that names more than its signer holds.
MakeCode(c, mk, ns, gs, ps, u, life) ==
    /\ ~Made(c)
    /\ mk \notin gone
    /\ Mutant = "ended-maker-signs" \/ mk \notin ended
    /\ "enrol" \in auth[mk].may
    /\ ns # {}
    /\ Mutant \in {"make-unchecked", "no-attenuation"} \/ Within([groups |-> gs, may |-> ps], auth[mk])
    /\ code' = [code EXCEPT ![c] = [maker |-> mk, names |-> ns, groups |-> gs, may |-> ps, uses |-> u,
                                    exp |-> now + life, wide |-> mk \in ended \/ ~Within([groups |-> gs, may |-> ps], auth[mk])]]
    /\ UNCHANGED <<now, auth, gone, add, dead, mach, spent, void, restored, cert, stopd, acted, rmv, ended>>

\* A machine key k asks to join as n with code c (any holder of the code,
\* any time; gs and ps are what the request states, believed only by a
\* mutant). The log takes the redeem and the issuer certifies the machine
\* with the code's groups and powers; the machine's entry names the code.
Redeem(c, k, n, gs, ps) ==
    LET sc == code[c]
        m == [key |-> k, name |-> n,
              groups |-> IF Mutant = "groups-from-request" THEN gs ELSE sc.groups,
              may |-> IF Mutant = "may-follows-person" THEN auth[sc.maker].may ELSE sc.may,
              code |-> IF Mutant = "code-unrecorded" THEN "none" ELSE c]
    IN
    /\ Made(c)
    /\ Mutant = "old-code-enrols" \/ c \notin Old
    /\ ~Removed(k)
    /\ \A x \in mach : x.key # k /\ x.name # n
    /\ Mutant = "restore-keeps-codes" \/ c \notin void
    /\ Mutant = "cancel-ignored" \/ c \notin dead
    /\ Mutant = "maker-gone-ignored" \/ sc.maker \notin gone
    /\ Mutant = "ended-makers-code" \/ sc.maker \notin ended
    /\ Mutant \in {"check-at-make-only", "no-attenuation"} \/ Covers(c)
    /\ Mutant = "no-expiry" \/ now < sc.exp
    /\ Mutant = "count-ignored" \/ spent[c] < sc.uses
    /\ Mutant = "name-from-request" \/ n \in sc.names
    /\ mach' = IF Mutant = "leaf-without-entry" THEN mach ELSE mach \cup {m}
    /\ spent' = [spent EXCEPT ![c] = @ + 1]
    /\ cert' = cert \cup {[key |-> k, name |-> n, groups |-> m.groups, may |-> m.may, code |-> c,
                           late |-> now >= sc.exp,
                           stopped |-> c \in stopd \/ sc.maker \in gone \/ sc.maker \in ended,
                           over |-> ~Covers(c)]}
    /\ UNCHANGED <<now, auth, gone, add, code, dead, void, restored, stopd, acted, rmv, ended>>

\* The join run again by a machine the code enrolled (its answer was
\* lost, or came late): answered again, and no use is spent.
Retry(c, k) ==
    /\ ~Removed(k)
    /\ \E m \in Of(c) : m.key = k
    /\ spent' = IF Mutant = "count-requests" THEN [spent EXCEPT ![c] = @ + 1] ELSE spent
    /\ UNCHANGED <<now, auth, gone, add, code, dead, mach, void, restored, cert, stopd, acted, rmv, ended>>

\* A cancel entry: the code enrols no machine after it, whatever uses it
\* had left. (cancel-one-use: the cancel before, a redeem by a throwaway
\* key, which spends one use.)
Cancel(c) ==
    /\ Made(c)
    /\ c \notin dead
    /\ stopd' = stopd \cup {c}
    /\ IF Mutant = "cancel-one-use"
       THEN dead' = dead /\ spent' = [spent EXCEPT ![c] = @ + 1]
       ELSE dead' = dead \cup {c} /\ spent' = spent
    /\ UNCHANGED <<now, auth, gone, add, code, mach, void, restored, cert, acted, rmv, ended>>

\* A maker goes: its machine is removed, its admin key undelegated, the
\* root rotated out. The codes it made enrol no one after it; the
\* machines they enrolled stay, listed with their code.
Unmake(mk) ==
    /\ mk \notin gone
    /\ gone' = gone \cup {mk}
    /\ UNCHANGED <<now, add, auth, code, dead, mach, spent, void, restored, cert, stopd, acted, rmv, ended>>

\* The maker's person may not sign in again, and its sign-in ended: the
\* issuer renews its machine no more. The log names its key until somebody
\* removes it, so the issuer appends nothing the key signs, and no redeem of
\* its codes, until the person signs in again. (Leaving is always taken: Remove.)
\* That sign-in is no action: it gives back a state with nothing ended, and
\* every such state is reached without EndSignIn, which only takes steps away.
EndSignIn ==
    /\ "sub" \notin ended \cup gone
    /\ ended' = {"sub"}
    /\ UNCHANGED <<now, auth, gone, add, code, dead, mach, spent, void, restored, cert, stopd, acted, rmv>>

\* The maker that is not the root loses a group or a power.
Demote ==
    /\ \/ \E g \in auth["sub"].groups : auth' = [auth EXCEPT !["sub"].groups = @ \ {g}]
       \/ \E p \in auth["sub"].may : auth' = [auth EXCEPT !["sub"].may = @ \ {p}]
    /\ UNCHANGED <<now, gone, add, code, dead, mach, spent, void, restored, cert, stopd, acted, rmv, ended>>

\* A machine uses power p (an approval, an admin task, a code of its
\* own): only one the entry that admitted it named, and only while its
\* person (here: that entry's maker) still holds it.
Use(k, p) ==
    \E m \in mach :
        /\ m.key = k
        /\ ~Removed(k)
        /\ m.code # "none"
        /\ Mutant = "act-follows-person" \/ p \in m.may
        /\ p \in auth[MakerOf(m)].may
        /\ acted' = acted \cup {[who |-> Who(m), p |-> p]}
        /\ UNCHANGED <<now, auth, gone, add, code, dead, mach, spent, void, restored, cert, stopd, rmv, ended>>

\* Machine k removes machine t (a machine-remove entry k signs): itself,
\* or another machine of its own person (here: of an entry of the
\* same maker) when k's own entry names a power to (Removers). The entry is the
\* log's; claim is what k's certificate or request says of its powers,
\* believed only by a mutant. The removed machine stays listed: its key and
\* its use are spent. (The root and an admin key remove any machine:
\* spec/rootheld/MemberLog.tla.)
Remove(k, t, claim) ==
    \E m \in mach, o \in mach :
        LET kin == MakerOf(m) = MakerOf(o)
            may == IF Mutant = "remove-by-certificate" THEN claim ELSE m.may
        IN
        /\ m.key = k /\ o.key = t
        /\ m.code # "none" /\ o.code # "none"
        /\ ~Removed(k) /\ ~Removed(t)
        /\ \/ k = t
           \/ /\ kin \/ Mutant = "remove-any-person"
              /\ Mutant = "remove-follows-person" \/ may \cap Removers # {}
        /\ rmv' = rmv \cup {[by |-> k, of |-> t, who |-> Who(m), kin |-> kin]}
        /\ UNCHANGED <<now, auth, gone, add, code, dead, mach, spent, void, restored, cert, stopd, acted, ended>>

\* The issuer's process restarts: it reads the log again. Nothing it
\* decides by lives in memory only.
Restart ==
    /\ spent' = IF Mutant = "uses-in-memory" THEN [c \in Codes |-> 0] ELSE spent
    /\ void' = IF Mutant = "void-in-memory" THEN {} ELSE void
    /\ UNCHANGED <<now, auth, gone, add, code, dead, mach, restored, cert, stopd, acted, rmv, ended>>

\* The issuer is restored from a backup: any of the log's newest redeems
\* and cancels may be missing from it (the lost issuer took them after
\* the copy). Every code made before the restore is void from then on.
Restore ==
    /\ ~restored
    /\ restored' = TRUE
    /\ \E keep \in SUBSET mach, d \in SUBSET dead :
        /\ mach' = keep
        /\ dead' = d
        /\ spent' = [c \in Codes |-> Cardinality({m \in keep : m.code = c})]
    /\ void' = {c \in Codes : Made(c)}
    /\ UNCHANGED <<now, auth, gone, add, code, cert, stopd, acted, rmv, ended>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<auth, gone, add, code, dead, mach, spent, void, restored, cert, stopd, acted, rmv, ended>>

Next ==
    \/ \E mk \in Makers, k \in Added, n \in Names, ps \in SUBSET Powers : AddMachine(mk, k, n, ps)
    \/ \E c \in Codes, mk \in Makers, ns \in SUBSET Names, gs \in SUBSET Groups, ps \in SUBSET Powers,
          u \in 1..MaxUses, life \in 1..MaxLife : MakeCode(c, mk, ns, gs, ps, u, life)
    \/ \E c \in Codes, k \in Keys, n \in Names :
          \E gs \in IF Mutant = "groups-from-request" THEN SUBSET Groups ELSE {{}} : Redeem(c, k, n, gs, {})
    \/ \E c \in Codes, k \in Keys : Retry(c, k)
    \/ \E c \in Codes : Cancel(c)
    \/ \E mk \in Makers : Unmake(mk)
    \/ Demote
    \/ EndSignIn
    \/ \E k \in Keys, p \in Powers : Use(k, p)
    \/ \E k \in Keys, t \in Keys :
          \E claim \in IF Mutant = "remove-by-certificate" THEN SUBSET Powers ELSE {{}} : Remove(k, t, claim)
    \/ Restart
    \/ Restore
    \/ Tick

Spec == Init /\ [][Next]_vars

\* ---- Invariants ----

\* A machine never gets a name, a group or a power its code did not name.
ScopeOnly ==
    \A r \in cert : r.name \in code[r.code].names /\ r.groups \subseteq code[r.code].groups /\ r.may \subseteq code[r.code].may

\* A machine holds a power only if the entry that admitted it names it: an
\* entry that says nothing of powers gives none, the root's too.
NamedOnly == \A m \in mach : m.code # "none" => m.may \subseteq Named(Who(m))

\* No machine does what its code (or the machine-add or invite that
\* admitted it) did not name, whatever its person may do.
ActsWithinCode == \A a \in acted : a.p \in Named(a.who)

\* No machine removes another but one of its own person, and only with a
\* power the entry that admitted it named: a machine with no power removes itself alone.
RemovesWithinCode ==
    \A r \in rmv : r.by = r.of \/ (r.kin /\ Named(r.who) \cap Removers # {})

\* The log holds no code, machine-add or invite that named more than its
\* maker held then: nothing, once its sign-in ended.
NoWideCode == (\A c \in Codes : ~code[c].wide) /\ \A k \in Keys : ~add[k].wide

\* No machine is enrolled by a code its maker's authority did not cover
\* at that moment: a maker hands on at most what it holds.
NoEscalation == \A r \in cert : ~r.over

\* A code enrols at most its count of machines, over restarts and a
\* restore.
UseBound == \A c \in Codes : Cardinality({r.key : r \in {x \in cert : x.code = c}}) <= code[c].uses

\* No machine is enrolled past its code's life.
NoLateUse == \A r \in cert : ~r.late

\* No machine is enrolled by a code after its cancel, its maker's removal or
\* the end of its maker's sign-in.
NoUseAfterStop == \A r \in cert : ~r.stopped

\* A code from before codes named names enrols no machine: those it
\* enrolled back then are all it has.
NoOldUse == \A r \in cert : r.code \in Old => r.key \in OldKeys

\* The uses spent are the machines enrolled: a join run again costs none.
RetryIsFree == \A c \in Codes : spent[c] = Cardinality(Of(c))

\* Every machine a code enrolled names that code in the log, as it was
\* certified (one a machine-add or an invite admitted is listed by none); and until a restore loses entries, every certificate's
\* machine is in the log under its code.
Listed ==
    /\ \A m \in mach : m.code = "add" \/ (m.code \in Codes /\ \E r \in cert : r.key = m.key /\ r.code = m.code /\ r.name = m.name /\ r.groups = m.groups /\ r.may = m.may)
    /\ ~restored => \A r \in cert : \E m \in mach : m.key = r.key /\ m.code = r.code

\* CodeScopeOwn.cfg's bound: no restore, no maker gone and no sign-in ended (a
\* removal reads none; the other configs hold RemovesWithinCode with them).
OwnBound == ~restored /\ gone = {} /\ ended = {}
\* CodeScopeFull.cfg's and CodeScopeThree.cfg's bound: nothing explored
\* past a removal (a removal only takes steps away; CodeScope.cfg goes past
\* it), so their longer clock and third machine stay a nightly's size.
RemovalLast == rmv = {}

\* ---- Witnesses: each must be violated (the state is reachable) ----

WitnessJoined == cert = {}
WitnessTwoUses == \A c \in Codes : Cardinality(Of(c)) < 2
WitnessUsedUp == ~\E c \in Codes : Made(c) /\ code[c].uses = 2 /\ spent[c] = 2
WitnessExpiredUnused == ~\E c \in Codes : Made(c) /\ now >= code[c].exp /\ spent[c] < code[c].uses
WitnessCancelledKeepsMachines == ~\E c \in dead : Of(c) # {} /\ spent[c] < code[c].uses
WitnessMakerGoneListed == ~\E m \in mach : m.code \in Codes /\ code[m.code].maker \in gone
WitnessRestoreLost == ~(restored /\ \E r \in cert : \A m \in mach : m.key # r.key)
WitnessActed == acted = {}
WitnessSubCode == ~\E r \in cert : code[r.code].maker = "sub"
WitnessEndedKeepsMachines == ~\E m \in mach : m.code \in Codes /\ code[m.code].maker \in ended
WitnessOutgrown == ~\E c \in Codes : Made(c) /\ ~Covers(c) /\ spent[c] < code[c].uses
\* The case the design is for: the owner's code enrols a machine that is
\* no admin, though its person is.
WitnessOwnersServer == ~\E m \in mach : m.code \in Codes /\ code[m.code].maker = "root" /\ "admin" \notin m.may
\* A machine whose code named manage-own alone removes another of its
\* person, and a machine of no power leaves (CodeScopeOwn.cfg).
WitnessRemovedSibling == ~\E r \in rmv : r.by # r.of /\ Named(r.who) = {"manage-own"}
WitnessLeft == ~\E r \in rmv : r.by = r.of /\ Named(r.who) = {}
\* A machine a machine-add admitted uses a power it names, and one whose
\* entry names none leaves (CodeScopeAdd.cfg).
WitnessAddedActs == ~\E a \in acted : a.who \in Keys
WitnessAddedLeft == ~\E r \in rmv : r.by = r.of /\ r.who \in Keys /\ Named(r.who) = {}
\* A machine an old code enrolled is in the log beside one a code of today
\* enrolled, and leaves by its own key (CodeScopeOld.cfg).
WitnessOldBesideNew == ~\E m, o \in mach : m.code \in Old /\ o.code \in Codes \ Old
WitnessOldLeft == ~\E r \in rmv : r.by = r.of /\ r.who \in Old
\* A code made after a restore enrols a machine (CodeScopeTwo.cfg).
WitnessNewCodeAfterRestore == ~(restored /\ \E r \in cert : r.code \notin void)
=============================================================================

-------------------------------- MODULE PairQr --------------------------------
(* Pair a computer to a person by scanning a QR (spec/README.md            *)
(* "PairQr.tla"). A computer                                               *)
(* that is not joined shows a QR: the relay session id, a fresh secret and *)
(* the fingerprint of the computer's own machine key. A phone scans it,    *)
(* claims the session at the relay (AnonShare.tla's mailbox: the first     *)
(* claim burns it), runs one PAKE (spec/proverif/pair_qr.pv), reads the    *)
(* key the computer offers and, on the person's tap, its approver key      *)
(* signs a pair act {session, machine key, person, exp}. The member log    *)
(* admits the act once, before exp, from a live key of that person only;   *)
(* the entry names the approving key (its sponsor). A serving machine      *)
(* admits the computer while its log copy is fresh and names neither the  *)
(* sponsor key nor the person removed. The attacker photographs QRs, holds *)
(* a key no log binds (kx), steals a phone (its key signs anything until   *)
(* the root removes it), owns its own computer (cx) and, with              *)
(* RelayHonest = FALSE, routes a phone to itself as the computer side.     *)
(* Decisions: the computer joins only after the local *)
(* person confirms the signed (org, person) (Confirm); a phone key is     *)
(* removed as lost (its machines end) or replaced (another phone of the   *)
(* person re-signs them first: Resign, Replace); a pair entry puts the    *)
(* machine in its person's own group only. Commit before reveal:           *)
(* the claimer side sends its org root first (Commit),                     *)
(* only then the computer reveals a fresh nonce, signed by its machine    *)
(* key, that goes into the confirm words; one commit per QR. The words    *)
(* are 44 bits and the attacker's hash rate is unbounded: it matches the  *)
(* phone's words (grind) exactly when it fixes its root after the nonce   *)
(* or picks the nonce the phone takes.                                    *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Comps,      \* computer machine keys; HonestComps show QRs
          HonestComps,
          Keys,       \* phone approver keys, the attacker's kx included
          Persons,
          Orgs,       \* organisations; all but HomeOrg are the attacker's
          HomeOrg,
          PhoneKeys,  \* the keys the log binds: phones of PhonePerson
          PhonePerson,
          Sids,       \* relay session ids (QRs)
          QrLife,     \* ticks a QR (and its pair act) lives: 10 min
          LogLife,    \* ticks a serving machine trusts its log copy
          MaxTime,
          RelayHonest,
          Mutant      \* "none", or a bug put back (spec/README.md)

None == "none"
Enrolled == PhoneKeys
Owner == [k \in PhoneKeys |-> PhonePerson]
NoTime == MaxTime + 1
\* The local person at an honest computer: PhonePerson of HomeOrg.
Intended == <<HomeOrg, PhonePerson>>
NoJoin == <<>>  \* not joined, nothing pending
Joins == (Orgs \X Persons) \cup {NoJoin}

VARIABLES
    now,
    qr,      \* [Sids -> [st, comp, shown, claimer]]; st: free, open, claimed
    seen,    \* QRs the attacker photographed
    offer,   \* [Sids -> the machine key offered over the PAKE, None]
    stolen,  \* phone keys a thief holds
    appr,    \* pair acts signed: [s, k, m, p, exp, tap]
    grants,  \* the member log's pair entries: [s, k, m, p, grp, at, live]
    resign,  \* re-sign entries: [m, k, at, live], another phone of the person
    replaced, \* keys removed as replaced (not lost)
    gone,    \* [Keys \cup Persons -> when the root removed it, NoTime]
    alog,    \* the serving machine's log copy: as of this time
    pending, \* [HonestComps -> <<org, person>> of the act it awaits confirming, NoJoin]
    joined,  \* [HonestComps -> <<org, person>> the computer joined as, NoJoin]
    sess,    \* machine keys with an admitted session at the serving machine
    cmt,     \* [Sids -> the org root the computer took as commit, None; Early: nonce out, no commit]
    grind    \* QRs whose computer words the attacker made equal the honest phone's

Early == "early"

vars == <<cmt, grind, now, qr, seen, offer, stolen, appr, grants, resign, replaced, gone, alog, pending, joined, sess>>

Exp(s) == qr[s].shown + QrLife
Removed(x, t) == gone[x] <= t  \* removed as of t
Acts == [s: Sids, k: Keys, m: Comps, p: Persons, exp: 0..(MaxTime + QrLife), tap: BOOLEAN]

TypeOK ==
    /\ now \in 0..MaxTime
    /\ qr \in [Sids -> [st: {"free", "open", "claimed"}, comp: HonestComps \cup {None},
                        shown: 0..MaxTime, claimer: Keys \cup {None}]]
    /\ seen \subseteq Sids
    /\ offer \in [Sids -> Comps \cup {None}]
    /\ stolen \subseteq Enrolled
    /\ appr \subseteq Acts
    /\ grants \subseteq [s: Sids, k: Keys, m: Comps, p: Persons, grp: SUBSET (Persons \cup {"shared"}),
                         at: 0..MaxTime, live: BOOLEAN]
    /\ resign \subseteq [m: Comps, k: Keys, at: 0..MaxTime, live: BOOLEAN]
    /\ replaced \subseteq Enrolled
    /\ gone \in [Keys \cup Persons -> 0..NoTime]
    /\ alog \in 0..MaxTime
    /\ pending \in [HonestComps -> Joins]
    /\ joined \in [HonestComps -> Joins]
    /\ sess \subseteq Comps
    /\ cmt \in [Sids -> Orgs \cup {None, Early}]
    /\ grind \subseteq Sids

Init ==
    /\ now = 0
    /\ qr = [s \in Sids |-> [st |-> "free", comp |-> None, shown |-> 0, claimer |-> None]]
    /\ seen = {} /\ offer = [s \in Sids |-> None] /\ stolen = {}
    /\ appr = {} /\ grants = {} /\ resign = {} /\ replaced = {}
    /\ gone = [x \in Keys \cup Persons |-> NoTime]
    /\ alog = 0 /\ pending = [c \in HonestComps |-> NoJoin]
    /\ joined = [c \in HonestComps |-> NoJoin] /\ sess = {}
    /\ cmt = [s \in Sids |-> None] /\ grind = {}

(* nfltr up on a computer that is not joined shows a QR (relay OPEN).     *)
Show(c, s) ==
    /\ joined[c] = NoJoin /\ pending[c] = NoJoin /\ qr[s].st = "free"
    /\ qr' = [qr EXCEPT ![s] = [st |-> "open", comp |-> c, shown |-> now, claimer |-> None]]
    /\ UNCHANGED <<cmt, grind, now, seen, offer, stolen, appr, grants, resign, replaced, gone, alog, pending, joined, sess>>

(* The attacker photographs a shown QR (shoulder-surfing, a screenshot).  *)
Peek(s) ==
    /\ qr[s].st # "free" /\ s \notin seen
    /\ seen' = seen \cup {s}
    /\ UNCHANGED <<cmt, grind, now, qr, offer, stolen, appr, grants, resign, replaced, gone, alog, pending, joined, sess>>

(* A phone claims the session (relay CLAIM): the first claim burns it. An *)
(* enrolled phone scans any QR in front of it; the attacker's (kx, or a   *)
(* stolen phone) only a QR it photographed.                               *)
Claim(s, k) ==
    /\ qr[s].st = "open" /\ now <= Exp(s)
    /\ (k \in Enrolled \/ s \in seen)
    /\ qr' = [qr EXCEPT ![s].st = "claimed", ![s].claimer = k]
    /\ UNCHANGED <<cmt, grind, now, seen, offer, stolen, appr, grants, resign, replaced, gone, alog, pending, joined, sess>>

(* The attacker sits on the computer's side of the PAKE: it claimed the   *)
(* QR first, or, with a hostile relay and the QR's secret, it is in the   *)
(* middle of the honest phone's run.                                      *)
AttackerSide(s) ==
    \/ qr[s].claimer \notin Enrolled \/ qr[s].claimer \in stolen
    \/ (~RelayHonest /\ s \in seen)
\* The person's own phone runs this QR (its words are on its screen).
PhoneRuns(s) == qr[s].claimer \in Enrolled /\ qr[s].claimer \notin stolen

(* Mutant reveal-first: the computer reveals its nonce before any commit. *)
RevealEarly(s) ==
    /\ Mutant = "reveal-first" /\ qr[s].st = "claimed" /\ offer[s] = None /\ cmt[s] = None
    /\ cmt' = [cmt EXCEPT ![s] = Early]
    /\ UNCHANGED <<grind, now, qr, seen, offer, stolen, appr, grants, resign, replaced, gone, alog, pending, joined, sess>>

(* The org root the claimer side may commit to the computer: the person's *)
(* phone its own; the attacker that claimed first its own; the attacker  *)
(* in the middle (hostile relay) either (it may also pass the phone's on). *)
CommitOK(s, o) ==
    IF PhoneRuns(s) THEN o = HomeOrg \/ (~RelayHonest /\ s \in seen) ELSE o # HomeOrg
(* The attacker's words equal the phone's (grind) only if the nonce was   *)
(* out before its root (reveal-first, recommit) or the phone takes a      *)
(* nonce the attacker chose (mutant unsigned-reveal: not checked against  *)
(* the machine key of the QR).                                            *)
Grind(s, o) ==
    IF /\ AttackerSide(s) /\ PhoneRuns(s) /\ o # HomeOrg
       /\ (cmt[s] # None \/ Mutant = "unsigned-reveal")
    THEN grind \cup {s} ELSE grind

(* After the PAKE the computer side offers its machine key in an AEAD     *)
(* record and the claimer side commits its org root; the computer takes   *)
(* one commit per QR and only then reveals its fresh nonce, signed by its *)
(* machine key (one step: nothing else interleaves that matters). The     *)
(* honest computer offers its own key; with the QR's secret and a hostile *)
(* relay that routes the phone to it, the attacker offers cx.             *)
Offer(s, m, o) ==
    /\ qr[s].st = "claimed" /\ offer[s] = None /\ now <= Exp(s)
    /\ \/ m = qr[s].comp
       \/ (m \notin HonestComps /\ s \in seen /\ ~RelayHonest)
    /\ cmt[s] \in {None, Early} /\ CommitOK(s, o)
    /\ offer' = [offer EXCEPT ![s] = m] /\ cmt' = [cmt EXCEPT ![s] = o] /\ grind' = Grind(s, o)
    /\ UNCHANGED <<now, qr, seen, stolen, appr, grants, resign, replaced, gone, alog, pending, joined, sess>>

(* Mutant recommit: the computer takes a second commit for the QR (not    *)
(* single use) after its nonce is out.                                    *)
Recommit(s, o) ==
    /\ Mutant = "recommit" /\ qr[s].st = "claimed" /\ cmt[s] \in Orgs /\ now <= Exp(s)
    /\ CommitOK(s, o)
    /\ cmt' = [cmt EXCEPT ![s] = o] /\ grind' = Grind(s, o)
    /\ UNCHANGED <<now, qr, seen, offer, stolen, appr, grants, resign, replaced, gone, alog, pending, joined, sess>>

(* The person taps Approve: the phone (the claimer, not stolen) checks    *)
(* the offered key against the QR's fingerprint and signs the pair act    *)
(* for its own person, exp copied from the QR. The phone's clock is not   *)
(* trusted: it may tap late; the log is the authority on exp.             *)
Approve(s) ==
    LET k == qr[s].claimer IN
    /\ k \in Enrolled /\ k \notin stolen /\ offer[s] # None
    /\ Mutant = "no-fp" \/ offer[s] = qr[s].comp
    /\ appr' = appr \cup {[s |-> s, k |-> k, m |-> offer[s], p |-> Owner[k], exp |-> Exp(s), tap |-> TRUE]}
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, grants, resign, replaced, gone, alog, pending, joined, sess>>

(* A thief takes a phone: from now its key signs whatever the thief wants. *)
Steal(k) ==
    /\ k \in Enrolled /\ k \notin stolen
    /\ stolen' = stolen \cup {k}
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, appr, grants, resign, replaced, gone, alog, pending, joined, sess>>

(* The attacker signs any act for its own computer cx with a key it holds *)
(* (kx, which no log binds, or a stolen phone's), any person, any exp.     *)
Forge(k, s, p) ==
    /\ (k \notin Enrolled \/ k \in stolen)
    /\ \A a \in appr : a.tap  \* one forged act bounds the model
    /\ \E m \in Comps \ HonestComps :
         appr' = appr \cup {[s |-> s, k |-> k, m |-> m, p |-> p, exp |-> MaxTime, tap |-> FALSE]}
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, grants, resign, replaced, gone, alog, pending, joined, sess>>

(* The member log appends a pair entry for an act the relay hands it       *)
(* (once or again): a key the log binds, not removed, nor its person; the  *)
(* act's person is the key's; before exp; the session and the machine key  *)
(* never paired before. Mutant claim-admits: the claim alone admits. The  *)
(* entry puts the machine in its person's own group ("my machines") only; *)
(* a shared group needs a separate admin grant (not a pair entry). Mutant *)
(* default-groups: the person's default rule adds a shared group.         *)
Append(a) ==
    /\ IF a.k \in Enrolled
       THEN /\ Mutant = "person-from-act" \/ a.p = Owner[a.k]
            /\ Mutant = "removed-key" \/ (~Removed(a.k, now) /\ ~Removed(a.p, now))
       ELSE Mutant = "any-key"
    /\ Mutant = "no-expiry" \/ now <= a.exp
    /\ Mutant = "replay" \/ ~\E g \in grants : g.s = a.s
    /\ Mutant = "rejoin" \/ ~\E g \in grants : g.m = a.m
    /\ grants' = grants \cup {[s |-> a.s, k |-> a.k, m |-> a.m, p |-> a.p,
                               grp |-> IF Mutant = "default-groups" THEN {a.p, "shared"} ELSE {a.p},
                               at |-> now,
                               live |-> ~Removed(a.k, now) /\ ~Removed(a.p, now)]}
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, appr, resign, replaced, gone, alog, pending, joined, sess>>

(* claim-admits: the acts a claim alone would make, no tap (the mutant). *)
ClaimActs ==
    IF Mutant # "claim-admits" THEN {} ELSE
    {[s |-> s, k |-> qr[s].claimer, m |-> offer[s], p |-> PhonePerson, exp |-> Exp(s), tap |-> TRUE] :
       s \in {s2 \in Sids : qr[s2].st = "claimed" /\ qr[s2].claimer \in Enrolled /\ offer[s2] # None}}

(* The phone hands the computer its join bundle over the PAKE channel     *)
(* once the log took the act; the computer takes it only before its QR's  *)
(* exp (its own timer) and holds the signed (org, person) for the local   *)
(* person to confirm before it redeems with a CSR for its own key.        *)
Deliver(s) ==
    LET c == qr[s].comp IN
    /\ qr[s].st = "claimed" /\ c \in HonestComps /\ joined[c] = NoJoin /\ pending[c] = NoJoin
    /\ now <= Exp(s) /\ cmt[s] = HomeOrg
    /\ \E g \in grants : g.s = s /\ g.m = c /\ pending' = [pending EXCEPT ![c] = <<HomeOrg, g.p>>]
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, appr, grants, resign, replaced, gone, alog, joined, sess>>

(* The attacker ran the PAKE with the computer (it claimed a photographed *)
(* QR first, or sits in the middle): it hands a bundle whose act its own  *)
(* organisation's log took, for any person it names (its root signs       *)
(* anything); the computer takes only the root it took as commit.         *)
Bait(s, o, p) ==
    LET c == qr[s].comp IN
    /\ qr[s].st = "claimed" /\ AttackerSide(s)
    /\ c \in HonestComps /\ offer[s] = c /\ joined[c] = NoJoin /\ pending[c] = NoJoin
    /\ now <= Exp(s) /\ o # HomeOrg /\ cmt[s] = o
    /\ pending' = [pending EXCEPT ![c] = <<o, p>>]
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, appr, grants, resign, replaced, gone, alog, joined, sess>>

(* "Join <org> (<words>) as <person>? Press Enter only if your phone      *)
(* shows these same words": the local person presses Enter for their own *)
(* organisation and themselves, or when the words match what their phone  *)
(* shows (a ground QR: the org name alone the attacker copies). Mutant    *)
(* no-confirm: the computer joins without asking.                         *)
Fooled(c) == \E s \in grind : qr[s].comp = c /\ pending[c] = <<cmt[s], PhonePerson>>
Confirm(c) ==
    /\ pending[c] # NoJoin
    /\ Mutant = "no-confirm" \/ pending[c] = Intended \/ Fooled(c)
    /\ joined' = [joined EXCEPT ![c] = pending[c]] /\ pending' = [pending EXCEPT ![c] = NoJoin]
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, appr, grants, resign, replaced, gone, alog, sess>>

(* Ctrl-C or the prompt's timeout (default refuse): nothing joined; the   *)
(* refusal prints the next command (nfltr up, a fresh QR).                *)
Refuse(c) ==
    /\ pending[c] # NoJoin /\ pending[c] # Intended
    /\ pending' = [pending EXCEPT ![c] = NoJoin]
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, appr, grants, resign, replaced, gone, alog, joined, sess>>

(* The machine keys a phone key vouches for: it signed the pair act or a *)
(* re-sign of it.                                                         *)
Sponsors(m) == {g.k : g \in {g2 \in grants : g2.m = m}} \cup {r.k : r \in {r2 \in resign : r2.m = m}}

(* Another enrolled phone of the person re-signs a machine's pair act (on *)
(* a replace, before the old key goes; after a loss, the one-tap          *)
(* re-approve). The log takes it from a live key of the person only.      *)
(* Mutant resign-removed: a removed key's re-sign is taken.               *)
Resign(m, k) ==
    /\ k \in Enrolled /\ k \notin Sponsors(m)
    /\ \E g \in grants : g.m = m /\ g.p = Owner[k]
    /\ Mutant = "resign-removed" \/ (~Removed(k, now) /\ ~Removed(Owner[k], now))
    /\ resign' = resign \cup {[m |-> m, k |-> k, at |-> now,
                               live |-> ~Removed(k, now) /\ ~Removed(Owner[k], now)]}
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, appr, grants, replaced, gone, alog, pending, joined, sess>>

(* The root removes a phone key as lost: every machine it alone vouches   *)
(* for ends (no grace). The command lists them and names the re-approve.  *)
Lose(k) ==
    /\ k \in Enrolled /\ gone[k] = NoTime
    /\ gone' = [gone EXCEPT ![k] = now]
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, appr, grants, resign, replaced, alog, pending, joined, sess>>

(* The root removes a phone key as replaced: only once every machine it   *)
(* vouches for has another live sponsor (no outage). Mutant replace-early: *)
(* the key goes first.                                                    *)
Replace(k) ==
    /\ k \in Enrolled /\ gone[k] = NoTime
    /\ Mutant = "replace-early" \/
         \A m \in Comps : k \in Sponsors(m) => \E k2 \in Sponsors(m) \ {k} : ~Removed(k2, now)
    /\ gone' = [gone EXCEPT ![k] = now] /\ replaced' = replaced \cup {k}
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, appr, grants, resign, alog, pending, joined, sess>>

(* The root removes the person: all their machines end.                   *)
Remove(p) ==
    /\ p = PhonePerson /\ gone[p] = NoTime
    /\ gone' = [gone EXCEPT ![p] = now]
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, appr, grants, resign, replaced, alog, pending, joined, sess>>

(* The serving machine's view of one pair entry: its person not removed   *)
(* and a sponsor key (the act's or a re-sign's) not removed, as of its    *)
(* log copy. Mutant sponsor-ignored: only the person counts (today's      *)
(* OpApproverKeyRemove ends no machine).                                  *)
Standing(g, t) ==
    /\ \E k \in Sponsors(g.m) : Mutant = "sponsor-ignored" \/ ~Removed(k, t)
    /\ ~Removed(g.p, t)

(* The relay hands the serving machine the log's head.                    *)
Sync ==
    /\ alog < now /\ alog' = now
    /\ sess' = {m \in sess : \E g \in grants : g.m = m /\ Standing(g, now)}
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, appr, grants, resign, replaced, gone, pending, joined>>

(* A paired computer (or the attacker's, with its key) opens a session.   *)
Open(m) ==
    /\ m \notin sess /\ now <= alog + LogLife
    /\ m \in HonestComps => joined[m] = Intended
    /\ \E g \in grants : g.m = m /\ Standing(g, alog)
    /\ sess' = sess \cup {m}
    /\ UNCHANGED <<cmt, grind, now, qr, seen, offer, stolen, appr, grants, resign, replaced, gone, alog, pending, joined>>

(* Time (Claim and Offer stop at the QR's exp); a stale log copy ends    *)
(* every session.                                                         *)
Tick ==
    /\ now < MaxTime /\ now' = now + 1
    /\ sess' = IF now' > alog + LogLife THEN {} ELSE sess
    /\ UNCHANGED <<cmt, grind, qr, seen, offer, stolen, appr, grants, resign, replaced, gone, alog, pending, joined>>

Next ==
    \/ \E c \in HonestComps, s \in Sids : Show(c, s)
    \/ \E s \in Sids : Peek(s) \/ Approve(s) \/ Deliver(s)
    \/ \E s \in Sids, o \in Orgs, p \in Persons : Bait(s, o, p)
    \/ \E c \in HonestComps : Confirm(c) \/ Refuse(c)
    \/ \E m \in Comps, k \in Keys : Resign(m, k)
    \/ \E k \in Keys : Lose(k) \/ Replace(k)
    \/ \E s \in Sids, k \in Keys : Claim(s, k)
    \/ \E s \in Sids, m \in Comps, o \in Orgs : Offer(s, m, o)
    \/ \E s \in Sids : RevealEarly(s)
    \/ \E s \in Sids, o \in Orgs : Recommit(s, o)
    \/ \E k \in Keys : Steal(k)
    \/ \E k \in Keys, s \in Sids, p \in Persons : Forge(k, s, p)
    \/ \E a \in appr \cup ClaimActs : Append(a)
    \/ \E p \in Persons : Remove(p)
    \/ Sync
    \/ \E m \in Comps : Open(m)
    \/ Tick

Spec == Init /\ [][Next]_vars

(* ---- invariants ---- *)

(* A pair entry binds exactly one machine key and one person: the         *)
(* approving key's own person (a phone pairs computers to itself only).   *)
GrantBindsOwner == \A g \in grants : g.k \in Enrolled /\ g.p = Owner[g.k]

(* Single use: one entry per QR, one per machine key (a computer joined   *)
(* already never joins again).                                            *)
SingleUse == \A g1, g2 \in grants : g1.s = g2.s => g1 = g2
KeyOnce == \A g1, g2 \in grants : g1.m = g2.m => g1 = g2

(* An expired QR never enrols: an honest computer's entry is appended     *)
(* before its QR's exp.                                                   *)
ExpiredNeverEnrols ==
    \A g \in grants : g.m \in HonestComps => g.at <= Exp(g.s)

(* No enrolment without the phone's approve: every entry stands on an act *)
(* its key signed, and an honest phone's act on its person's tap.         *)
ApprovedOnly ==
    \A g \in grants : \E a \in appr : a.s = g.s /\ a.k = g.k /\ a.m = g.m /\ a.p = g.p

(* The computer that showed the QR is the one admitted: an entry of an    *)
(* untouched phone names the key of the computer that showed its QR; the  *)
(* attacker who saw a QR does not get its own key in.                     *)
ShownComputerOnly ==
    \A g \in grants : g.k \notin stolen => g.m = qr[g.s].comp

(* A removed key or person enrols nothing.                                *)
RemovedNeverEnrols == \A g \in grants : g.live

(* A removed key re-signs nothing.                                        *)
ResignLive == \A r \in resign : r.live

(* No join without the local confirmation of the signed (org, person): an *)
(* honest computer joins only its person's own organisation, as them,     *)
(* even when the attacker claimed its photographed QR first.              *)
JoinConfirmed == \A c \in HonestComps : joined[c] \in {NoJoin, Intended}

(* Pairing grants no group but the person's own.                          *)
OwnGroupOnly == \A g \in grants : g.grp = {g.p}

(* A replaced key leaves no machine without a sponsor: every machine it   *)
(* vouched for has another that outlived it (no outage).                  *)
ReplaceNoOutage ==
    \A k \in replaced : \A m \in Comps :
        k \in Sponsors(m) => \E k2 \in Sponsors(m) \ {k} : gone[k2] >= gone[k]

(* No machine has access whose only pair acts are signed by removed keys, *)
(* nor whose person is removed, LogLife after the removal (lost: no grace).*)
RevokeEnds ==
    \A m \in sess : \A g \in grants :
        g.m = m => /\ now <= gone[g.p] + LogLife
                   /\ \E k \in Sponsors(m) : now <= gone[k] + LogLife

(* Symmetry (make spec): the person's phones and the QRs are each        *)
(* interchangeable (model values; every invariant names none of them).    *)
Sym == UNION {Permutations(S) : S \in {X \in {PhoneKeys, Sids} : Cardinality(X) > 1}}

(* ---- witnesses (each must be violated: the states are reached) ---- *)
WitnessPaired == sess \cap HonestComps = {}
WitnessLeakedClaim == ~\E s \in Sids : qr[s].claimer \in Keys \ Enrolled
WitnessStolenPairs == ~\E g \in grants : g.k \in stolen /\ g.m \notin HonestComps
WitnessLateTap == ~\E a \in appr : a.tap /\ a.k \in Enrolled /\ now > a.exp
WitnessRevokedLingers == ~\E m \in sess : \E g \in grants : g.m = m /\ gone[g.k] < now
WitnessBaited == ~\E c \in HonestComps : pending[c] \notin {NoJoin, Intended}
WitnessReplaced == ~\E k \in replaced : \E m \in sess : k \in Sponsors(m)
WitnessReapproved == ~\E m \in sess : \E k \in Sponsors(m) : gone[k] + LogLife < now
WitnessAttackerOffers == ~\E s \in Sids : offer[s] \in Comps \ HonestComps
\* The attacker in the middle commits its own root to the computer while
\* the person's phone runs the QR (reached only with a hostile relay).
WitnessMiddleCommit == ~\E s \in Sids : PhoneRuns(s) /\ cmt[s] \in Orgs \ {HomeOrg}

=============================================================================

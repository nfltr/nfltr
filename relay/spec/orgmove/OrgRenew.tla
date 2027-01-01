---------------------------- MODULE OrgRenew ----------------------------
\* What the root's machine compares a remote renewal with (`nfltr org
\* issuer sign`, spec/orgmove/README.md "OrgRenew.tla"). The issuer runs
\* elsewhere, so this machine's own log ends at the move: a group the root
\* signed since is in no line of it. The root's machine keeps every issuer
\* certificate it signs (signed-issuers.pem); a renewal is compared with the
\* newest of them that the root can check, and with the log's issuer when
\* that one is newer or there is none. A request for no group beyond it is
\* signed without a word; any other only once the person names the groups.
\*
\* The file is trusted only as far as the root's signature on an entry
\* goes. The attacker (or a bad disk) changes or cuts an entry, adds one
\* another root signed, or takes whole entries away. An entry that does not
\* check, after the last one that does, may have been the newest: then the
\* file cannot say what was signed last, and the person names every group.
\* A whole entry taken away leaves no trace: what is signed is then still
\* within a certificate this root signed for this issuer
\* (SilentWithinSigned), not within the last one (SilentWithinLast).
\*
\* Who may ask (the pinned issuer key, its signature) is
\* spec/proverif/orgmove.pv; that the record lists every certificate for a
\* revocation is OrgHosted.tla.
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Groups,     \* the groups a certificate may name
    MaxSigned,  \* certificates the root signs after the first (state bound)
    MaxTamper,  \* what the attacker does to the file (state bound)
    Mutant      \* "none" or a bug put back (scripts/spec-orgmove.sh renew)

\* A certificate's signer: 1 or 2, the organisation's root before and after
\* a rotation (the log names both); Other, another organisation's root; Bad,
\* a signature or a block that does not check.
Other == 3
Bad == 4
Signers == {1, 2, Other, Bad}
Keys == {"k1", "k2"}    \* k1 the pinned issuer; k2 another issuer of this root
Certs == [by : Signers, key : Keys, gs : SUBSET Groups, n : 0..(MaxSigned + 1)]

VARIABLES
    root,     \* the root's epoch: 1, or 2 after a rotation
    logc,     \* the issuer certificate this machine's log names
    file,     \* signed-issuers.pem, oldest first
    signed,   \* every certificate a root of this organisation signed
    n,        \* the newest certificate's number (its NotAfter)
    tampers,  \* how often the attacker touched the file
    removed,  \* a whole entry was taken away
    act       \* the last request: what was asked, how it ended, the last certificate then

vars == <<root, logc, file, signed, n, tampers, removed, act>>

None == [end |-> "none", gs |-> {}, named |-> FALSE, last |-> {}, within |-> TRUE]

TypeOK ==
    /\ root \in {1, 2}
    /\ logc \in Certs
    /\ file \in Seq(Certs)
    /\ signed \subseteq Certs
    /\ n \in 0..(MaxSigned + 1)
    /\ tampers \in 0..MaxTamper
    /\ removed \in BOOLEAN
    /\ act \in [end : {"none", "signed", "refused"}, gs : SUBSET Groups, named : BOOLEAN,
                last : SUBSET Groups, within : BOOLEAN]

Init ==
    /\ root = 1
    /\ n = 0
    /\ \E gs \in (SUBSET Groups) \ {{}} : logc = [by |-> 1, key |-> "k1", gs |-> gs, n |-> 0]
    /\ signed = {logc}
    /\ file = <<>>
    /\ tampers = 0
    /\ removed = FALSE
    /\ act = None

\* What the root's machine reads from the file.
Checks(c) == c.by = root \/ Mutant = "no-root-check"
Counts(c) == Checks(c) /\ (c.key = "k1" \/ Mutant = "any-key")
\* An entry a former root of the log signed is no damage: a rotation leaves
\* them there. Any other that does not check is.
Damaged(c) == ~Checks(c) /\ (c.by \notin 1..root \/ Mutant = "former-is-damage")
Good == {i \in 1..Len(file) : Counts(file[i])}
Unsure ==
    /\ Mutant # "damage-skipped"
    /\ \E i \in 1..Len(file) : Damaged(file[i]) /\ \A j \in Good : j < i
Newest ==
    LET cs == {file[i] : i \in Good}
              \cup (IF Mutant = "log-ignored" /\ Good # {} THEN {} ELSE {logc})
    IN  IF Mutant = "log-only" THEN logc
        ELSE CHOOSE c \in cs : \A d \in cs : d.n <= c.n

\* The truth, for the properties: what this root signed for k1, and the
\* newest of it.
Ours == {c \in signed : c.by = root /\ c.key = "k1"}
Last == CHOOSE c \in Ours : \A d \in Ours : d.n <= c.n

Sign(key, gs) == [by |-> root, key |-> key, gs |-> gs, n |-> n + 1]
Seen(end, gs, named) ==
    [end |-> end, gs |-> gs, named |-> named, last |-> Last.gs, within |-> \E c \in Ours : gs \subseteq c.gs]

\* nfltr org issuer sign: the issuer asks for gs; named, the person gave
\* them all with --groups.
Renew(gs, named) ==
    /\ gs # {}
    /\ n < MaxSigned
    /\ IF named \/ (~Unsure /\ gs \subseteq Newest.gs)
       THEN /\ n' = n + 1
            /\ signed' = signed \cup {Sign("k1", gs)}
            /\ file' = IF Mutant = "sign-forgets" THEN file ELSE Append(file, Sign("k1", gs))
            /\ act' = Seen("signed", gs, named)
       ELSE /\ act' = Seen("refused", gs, named)
            /\ UNCHANGED <<n, signed, file>>
    /\ UNCHANGED <<root, logc, tampers, removed>>

\* The organisation came back to this machine and its issuer was renewed
\* here, or moved here with a renewal in its log: the log's issuer is the
\* newest, and the file holds none of it.
RenewHere(gs) ==
    /\ gs # {}
    /\ n < MaxSigned
    /\ n' = n + 1
    /\ logc' = Sign("k1", gs)
    /\ signed' = signed \cup {logc'}
    /\ act' = None
    /\ UNCHANGED <<root, file, tampers, removed>>

\* The root certified another issuer key (a standby): in the file too.
SignOther(gs) ==
    /\ gs # {}
    /\ n < MaxSigned
    /\ n' = n + 1
    /\ signed' = signed \cup {Sign("k2", gs)}
    /\ file' = Append(file, Sign("k2", gs))
    /\ act' = None
    /\ UNCHANGED <<root, logc, tampers, removed>>

\* nfltr org rotate: a new root and its issuer, both in the log.
Rotate(gs) ==
    /\ gs # {}
    /\ root = 1
    /\ n < MaxSigned
    /\ root' = 2
    /\ n' = n + 1
    /\ logc' = [by |-> 2, key |-> "k1", gs |-> gs, n |-> n + 1]
    /\ signed' = signed \cup {logc'}
    /\ act' = None
    /\ UNCHANGED <<file, tampers, removed>>

\* The attacker: an entry changed or cut (its root's signature no longer
\* checks, whatever it says now), one another root signed added, one taken
\* away.
Change(i, gs) ==
    /\ tampers < MaxTamper
    /\ file' = [file EXCEPT ![i] = [by |-> Bad, key |-> "k1", gs |-> gs, n |-> MaxSigned + 1]]
    /\ tampers' = tampers + 1
    /\ act' = None
    /\ UNCHANGED <<root, logc, signed, n, removed>>

Plant(gs) ==
    /\ tampers < MaxTamper
    /\ file' = Append(file, [by |-> Other, key |-> "k1", gs |-> gs, n |-> MaxSigned + 1])
    /\ tampers' = tampers + 1
    /\ act' = None
    /\ UNCHANGED <<root, logc, signed, n, removed>>

Remove(i) ==
    /\ tampers < MaxTamper
    /\ file' = SubSeq(file, 1, i - 1) \o SubSeq(file, i + 1, Len(file))
    /\ tampers' = tampers + 1
    /\ removed' = TRUE
    /\ act' = None
    /\ UNCHANGED <<root, logc, signed, n>>

Next ==
    \/ \E gs \in SUBSET Groups :
        \/ \E named \in BOOLEAN : Renew(gs, named)
        \/ RenewHere(gs) \/ SignOther(gs) \/ Rotate(gs) \/ Plant(gs)
        \/ \E i \in 1..Len(file) : Change(i, gs)
    \/ \E i \in 1..Len(file) : Remove(i)

Spec == Init /\ [][Next]_vars

Silent == act.end = "signed" /\ ~act.named

\* Nothing beyond the last certificate the root signed for this issuer is
\* signed unless the person named it.
SilentWithinLast == Silent /\ ~removed => act.gs \subseteq act.last

\* Whatever was done to the file, whole entries taken away too: nothing
\* beyond what this root once signed for this issuer.
SilentWithinSigned == Silent => act.within

\* A renewal that asks for no more than the last certificate is signed
\* without the person naming anything: a check that refuses a correct
\* renewal teaches people to pass its flag without looking.
UnchangedSigns == act.end = "refused" /\ tampers = 0 => ~(act.gs \subseteq act.last)

\* Naming the groups always works, and the file says what was signed last
\* again from then on.
NamedSigns == ~(act.end = "refused" /\ act.named)
NamedHeals == act.end = "signed" => ~Unsure

\* Witnesses (each must be violated: the states are reachable).
WitnessSignedSinceTheMove == ~(Silent /\ ~(act.gs \subseteq logc.gs))
WitnessWiderRefused == ~(act.end = "refused" /\ tampers = 0)
WitnessDamageRefused == ~(act.end = "refused" /\ act.gs \subseteq act.last)
WitnessDamageHealed == ~(Silent /\ \E i \in 1..Len(file) : file[i].by = Bad)
WitnessFormerRoot == ~(Silent /\ root = 2 /\ \E i \in 1..Len(file) : file[i].by = 1)
WitnessRemovedOlder == ~(Silent /\ removed /\ ~(act.gs \subseteq act.last))
=============================================================================

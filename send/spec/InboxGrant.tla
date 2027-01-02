--------------------------- MODULE InboxGrant ---------------------------
\* Copyright 2026 nfltr
\* SPDX-License-Identifier: Apache-2.0
\*
\* A write-only grant into an inbox (spec/README.md "InboxGrant.tla";
\* spec/README.md): the pairing of a device, what the
\* inbox checks before and while it receives, its limits with several
\* senders at once, a restart at any step, and the grant's end. A link's
\* grant is there from the start; a device's is made by a pairing. The key
\* exchange itself is relay spec/proverif/inbox_grant.pv: here a sender
\* names the grant it proved.

EXTENDS Naturals, FiniteSets

CONSTANTS Transfers, \* the transfers, each its sender's own
          Grants,    \* "link", "phone" (the person's device), "thief" (another one)
          Space,     \* what a grant's folder may hold
          Active,    \* transfers of a grant at once
          Day,       \* bytes through the relay a day
          Sizes,     \* a transfer's size
          QRs,       \* how many times the person asks for a QR
          MaxDie,    \* ends of the inbox's process
          Mutant     \* "none", or the planted failure (README)

VARIABLES grant,   \* on disk: "none" | "live" | "revoked"
          over,    \* the grants' time is over (the inbox's clock)
          st,      \* "idle" | "asked" | "run" | "land" | "cut" | "done" | "refused"
          of,      \* the grant a transfer names
          size, got, \* its size; the bytes of it on the inbox's disk
          res,     \* on disk: what is set aside for it
          cnt,     \* relayed bytes as the process counts them (memory)
          ahead,   \* the same on disk, written before they are taken
          relayed, \* relayed bytes really taken today
          day,     \* the day
          qr,      \* the QR: "none" | "shown" | "asks"
          shown,   \* how many QRs were shown
          who,     \* the device that answered this QR
          pairs,   \* how many grants this QR made
          bad,     \* a step that must never happen, by name
          dies

vars == <<grant, over, st, of, size, got, res, cnt, ahead, relayed, day, qr, shown, who, pairs, bad, dies>>
xf == <<st, of, size, got, res>>
rl == <<cnt, ahead, relayed, day>>
pr == <<qr, shown, who, pairs>>

Devices == Grants \ {"link"}

RECURSIVE Sum(_, _)
Sum(f, S) == IF S = {} THEN 0 ELSE LET t == CHOOSE t \in S : TRUE IN f[t] + Sum(f, S \ {t})

Mine(g) == {t \in Transfers : of[t] = g}
Running(g) == {t \in Mine(g) : st[t] \in {"run", "land"}}
Live(g) == grant[g] = "live" /\ ~over
\* What the inbox lets a transfer of g do: a proof under a key it does not
\* know is no grant (mutant "any-key": the key is not looked up).
Knows(g) == Live(g) \/ (Mutant = "any-key" /\ grant[g] = "none")
\* What it knows to be used, from its own notes.
Used(g, t) == Sum(res, Mine(g) \ {t})
Room(g, t, n) == (Used(g, t) + n <= Space \/ Mutant = "no-space-check")
                 /\ Cardinality(Running(g) \ {t}) < Active

TypeOK ==
    /\ grant \in [Grants -> {"none", "live", "revoked"}] /\ over \in BOOLEAN
    /\ st \in [Transfers -> {"idle", "asked", "run", "land", "cut", "done", "refused"}]
    /\ of \in [Transfers -> Grants \cup {"-"}]
    /\ size \in [Transfers -> 0..Space + 1] /\ got \in [Transfers -> 0..Space + 1]
    /\ res \in [Transfers -> 0..Space + 1]
    /\ cnt \in 0..Day + 1 /\ ahead \in 0..Day + 1 /\ relayed \in 0..2 * Day + 2 /\ day \in 0..1
    /\ qr \in {"none", "shown", "asks"} /\ shown \in 0..QRs
    /\ who \in Devices \cup {"-"} /\ pairs \in 0..2
    /\ bad \subseteq {"admitted", "landed", "read", "blind", "told"} /\ dies \in 0..MaxDie

Init ==
    /\ grant = [g \in Grants |-> IF g = "link" THEN "live" ELSE "none"] /\ over = FALSE
    /\ st = [t \in Transfers |-> "idle"] /\ of = [t \in Transfers |-> "-"]
    /\ size = [t \in Transfers |-> 0] /\ got = [t \in Transfers |-> 0] /\ res = [t \in Transfers |-> 0]
    /\ cnt = 0 /\ ahead = 0 /\ relayed = 0 /\ day = 0
    /\ qr = "none" /\ shown = 0 /\ who = "-" /\ pairs = 0
    /\ bad = {} /\ dies = 0

---------------------------------------------------------------------------
\* Pairing.

Show ==
    /\ qr = "none" /\ shown < QRs /\ Devices # {}
    /\ qr' = "shown" /\ shown' = shown + 1 /\ who' = "-" /\ pairs' = 0
    /\ UNCHANGED <<grant, over, xf, rl, bad, dies>>

\* Answer: a device answers the QR. The relay may let any number claim it,
\* and somebody may have photographed it: the inbox takes the first answer
\* and no other; a pairing never brings a grant back that ended (mutant
\* "qr-again": it stays good after a pairing).
Answer(k) ==
    /\ qr = "shown" /\ grant[k] # "revoked"
    /\ who' = k /\ qr' = "asks"
    /\ UNCHANGED <<grant, over, xf, rl, shown, pairs, bad, dies>>

\* Enter: the person presses it only when their own device asks for it,
\* which it does only on the inbox's signature over its key (mutant
\* "no-question": the first answer is paired with no question).
Enter ==
    /\ qr = "asks" /\ (who = "phone" \/ Mutant = "no-question") /\ grant[who] # "revoked"
    /\ grant' = [grant EXCEPT ![who] = "live"]
    /\ pairs' = pairs + 1
    /\ qr' = IF Mutant = "qr-again" /\ pairs = 0 THEN "shown" ELSE "none"
    /\ bad' = IF who = "phone" THEN bad ELSE bad \cup {"blind"}
    /\ UNCHANGED <<over, xf, rl, shown, who, dies>>

\* Refuse: no Enter in time, or the QR's ten minutes are over.
Refuse ==
    /\ qr \in {"shown", "asks"} /\ qr' = "none"
    /\ UNCHANGED <<grant, over, xf, rl, shown, who, pairs, bad, dies>>

---------------------------------------------------------------------------
\* A transfer.

\* Ask: a sender offers n bytes under g. The inbox admits it, writes down
\* what it sets aside and answers in one step (mutant "check-apart": it
\* looks first, and admits later on what it saw).
Admit(t, g, n) ==
    /\ st' = [st EXCEPT ![t] = "run"] /\ of' = [of EXCEPT ![t] = g] /\ size' = [size EXCEPT ![t] = n]
    /\ res' = [res EXCEPT ![t] = IF Mutant = "note-late" THEN 0 ELSE n]
    /\ bad' = IF Live(g) THEN bad ELSE bad \cup {"admitted"}

Ask(t, g, n) ==
    /\ st[t] = "idle"
    /\ IF Knows(g) /\ Room(g, t, n)
       THEN IF Mutant = "check-apart"
            THEN /\ st' = [st EXCEPT ![t] = "asked"] /\ of' = [of EXCEPT ![t] = g]
                 /\ size' = [size EXCEPT ![t] = n] /\ UNCHANGED <<res, bad>>
            ELSE Admit(t, g, n)
       ELSE st' = [st EXCEPT ![t] = "refused"] /\ UNCHANGED <<of, size, res, bad>>
    /\ UNCHANGED <<grant, over, got, rl, pr, dies>>

Late(t) ==
    /\ st[t] = "asked" /\ Admit(t, of[t], size[t])
    /\ UNCHANGED <<grant, over, got, rl, pr, dies>>

\* Resume: the sender of a cut transfer comes again; its place among the
\* running ones and its grant are checked again, its space is still set
\* aside (mutant "resume-unchecked").
Resume(t) ==
    /\ st[t] = "cut"
    /\ (Live(of[t]) /\ Room(of[t], t, size[t])) \/ Mutant = "resume-unchecked"
    /\ st' = [st EXCEPT ![t] = "run"]
    /\ bad' = IF Live(of[t]) THEN bad ELSE bad \cup {"admitted"}
    /\ UNCHANGED <<grant, over, of, size, got, res, rl, pr, dies>>

\* Probe: another holder offers the files of t under an id of its own. It
\* is told of its own transfer only. The mutants look the files up by what
\* they are ("same-files": an answer from t's), or put every transfer into
\* one folder ("one-folder": the name is there).
Probe(t) ==
    /\ st[t] = "done" /\ Mutant \in {"same-files", "one-folder"}
    /\ bad' = bad \cup {"read"}
    /\ UNCHANGED <<grant, over, xf, rl, pr, dies>>

\* Look: a session that offers nothing asks what g allows. It is told g's own
\* limits and end, or that g is over, as the grant is on disk at that moment;
\* it takes no place and sets nothing aside. The mutants say how much room is
\* left ("look-room"), answer from what the process read when it started
\* ("look-stale"), or count as a transfer that sets space aside
\* ("look-holds").
Look(g) ==
    /\ grant[g] # "none"
    /\ bad' = CASE Mutant = "look-room" /\ Sum(res, Mine(g)) > 0 -> bad \cup {"read"}
                [] Mutant = "look-stale" /\ ~Live(g) -> bad \cup {"told"}
                [] OTHER -> bad
    /\ IF Mutant = "look-holds"
       THEN \E t \in Transfers : /\ st[t] = "idle" /\ st' = [st EXCEPT ![t] = "run"] /\ of' = [of EXCEPT ![t] = g]
                                 /\ UNCHANGED <<size, got, res>>
       ELSE UNCHANGED xf
    /\ UNCHANGED <<grant, over, rl, pr, dies>>

\* Count: the process writes ahead of what it takes from the relay.
Count ==
    /\ IF Mutant = "count-late" THEN ahead # cnt /\ ahead' = cnt
       ELSE ahead < Day /\ ahead = cnt /\ ahead' = ahead + 1
    /\ \E t \in Transfers : st[t] = "run"
    /\ UNCHANGED <<grant, over, xf, cnt, relayed, day, pr, bad, dies>>

\* Take: a byte arrives, relayed or on a direct path.
Take(t, viaRelay) ==
    /\ st[t] = "run" /\ got[t] < size[t]
    /\ got' = [got EXCEPT ![t] = @ + 1]
    /\ IF viaRelay
       THEN /\ IF Mutant = "count-late" THEN cnt < Day ELSE cnt < ahead
            /\ cnt' = cnt + 1 /\ relayed' = relayed + 1
       ELSE UNCHANGED <<cnt, relayed>>
    /\ UNCHANGED <<grant, over, st, of, size, res, ahead, day, pr, bad, dies>>

NextDay ==
    /\ day = 0 /\ relayed > 0 /\ day' = 1 /\ cnt' = 0 /\ ahead' = 0 /\ relayed' = 0
    /\ UNCHANGED <<grant, over, xf, pr, bad, dies>>

\* Land, Landed: the files are put in place under the grant's lock, the
\* grant read again under it (mutant "land-unread": it is not).
Land(t) ==
    /\ st[t] = "run" /\ got[t] = size[t]
    /\ Live(of[t]) \/ Mutant \in {"land-unread", "any-key"}
    /\ st' = [st EXCEPT ![t] = "land"]
    /\ bad' = IF grant[of[t]] = "live" THEN bad ELSE bad \cup {"landed"}
    /\ UNCHANGED <<grant, over, of, size, got, res, rl, pr, dies>>

Landed(t) ==
    /\ st[t] = "land"
    /\ st' = [st EXCEPT ![t] = "done"] /\ res' = [res EXCEPT ![t] = size[t]]
    /\ bad' = IF grant[of[t]] = "live" THEN bad ELSE bad \cup {"landed"}
    /\ UNCHANGED <<grant, over, of, size, got, rl, pr, dies>>

Cut(t) ==
    /\ st[t] = "run" /\ st' = [st EXCEPT ![t] = "cut"]
    /\ UNCHANGED <<grant, over, of, size, got, res, rl, pr, bad, dies>>

\* Drop: a transfer of a grant that ended is refused and its part removed;
\* a cut one that nobody came back for too.
Drop(t) ==
    /\ st[t] \in {"run", "cut"} /\ (st[t] = "cut" \/ ~Live(of[t]))
    /\ st' = [st EXCEPT ![t] = "refused"] /\ got' = [got EXCEPT ![t] = 0] /\ res' = [res EXCEPT ![t] = 0]
    /\ UNCHANGED <<grant, over, of, size, rl, pr, bad, dies>>

\* Empty: the owner takes the files out of the folder: the space is free.
Empty(t) ==
    /\ st[t] = "done" /\ got[t] > 0 /\ got' = [got EXCEPT ![t] = 0] /\ res' = [res EXCEPT ![t] = 0]
    /\ UNCHANGED <<grant, over, st, of, size, rl, pr, bad, dies>>

---------------------------------------------------------------------------
\* The owner, the clock, the process.

\* Revoke: another process writes the end; it takes the grant's lock, so it
\* waits for files that are being put in place (mutant "revoke-unlocked").
Revoke(g) ==
    /\ grant[g] = "live"
    /\ Mutant = "revoke-unlocked" \/ \A t \in Mine(g) : st[t] # "land"
    /\ grant' = [grant EXCEPT ![g] = "revoked"]
    /\ UNCHANGED <<over, xf, rl, pr, bad, dies>>

Expire ==
    /\ ~over /\ over' = TRUE
    /\ UNCHANGED <<grant, xf, rl, pr, bad, dies>>

\* Die: the process ends and starts again with what is on disk: a transfer
\* under way is cut, the QR is gone.
Die ==
    /\ dies < MaxDie /\ dies' = dies + 1
    /\ st' = [t \in Transfers |-> IF st[t] \in {"run", "land"} THEN "cut" ELSE IF st[t] = "asked" THEN "idle" ELSE st[t]]
    /\ cnt' = ahead
    /\ qr' = "none"
    /\ UNCHANGED <<grant, over, of, size, got, res, ahead, relayed, day, shown, who, pairs, bad>>

Next ==
    \/ Show \/ Enter \/ Refuse \/ Count \/ NextDay \/ Expire \/ Die
    \/ \E k \in Devices : Answer(k)
    \/ \E g \in Grants : Revoke(g) \/ Look(g)
    \/ \E t \in Transfers : Late(t) \/ Resume(t) \/ Probe(t) \/ Land(t) \/ Landed(t) \/ Cut(t) \/ Drop(t) \/ Empty(t)
    \/ \E t \in Transfers, r \in BOOLEAN : Take(t, r)
    \/ \E t \in Transfers, g \in Grants, n \in Sizes : Ask(t, g, n)

Spec == Init /\ [][Next]_vars /\ \A t \in Transfers : WF_vars(Drop(t)) /\ WF_vars(Landed(t))

---------------------------------------------------------------------------
\* NoneAdmitted: no transfer starts or goes on under a grant that is not
\* there, was revoked or is over.
NoneAdmitted == "admitted" \notin bad
\* NoneLands: once Revoke returned, no file of the grant is put in place.
NoneLands == "landed" \notin bad
\* NobodyReads: no answer to a holder depends on another sender's files.
NobodyReads == "read" \notin bad
\* LooksTrue: a grant that is over is never said to be good.
LooksTrue == "told" \notin bad
\* OnePair: a QR makes one grant at most, and only the person's own device's.
OnePair == pairs <= 1 /\ "blind" \notin bad
\* SpaceHolds: what a grant's folder holds, and what its running and cut
\* transfers may still add, never passes the grant's space.
SpaceHolds == \A g \in Grants :
    Sum([t \in Transfers |-> IF st[t] \in {"run", "land", "cut"} THEN size[t] ELSE got[t]], Mine(g)) <= Space
\* ActiveHolds: never more transfers at once than the grant says.
ActiveHolds == \A g \in Grants : Cardinality(Running(g)) <= Active
\* DayHolds: never more relayed bytes in a day, over any restart.
DayHolds == relayed <= Day
\* RevokedEnds: a transfer under way ends once its grant did.
RevokedEnds == \A t \in Transfers :
    (st[t] = "run" /\ of[t] \in Grants /\ grant[of[t]] = "revoked") ~> (st[t] # "run")

\* Witnesses (each must be violated).
WitnessTwoAtOnce == ~(\E g \in Grants : Cardinality(Running(g)) = 2)
WitnessResumedLands == ~(dies > 0 /\ \E t \in Transfers : st[t] = "done" /\ got[t] > 0 /\ relayed > 0)
WitnessRefusedFull == ~(\E t, u \in Transfers : st[t] = "refused" /\ st[u] = "done" /\ of[t] = "-" /\ ~over /\ grant["link"] = "live")
WitnessPhoneSends == ~(\E t \in Transfers : of[t] = "phone" /\ st[t] = "done")
WitnessPairedAgain == ~(shown = 2 /\ pairs = 1 /\ grant["phone"] = "live")
WitnessRevokedUnderWay == ~(\E t \in Transfers : st[t] = "run" /\ grant[of[t]] = "revoked" /\ got[t] > 0)
=============================================================================

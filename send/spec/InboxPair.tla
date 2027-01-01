---------------------------- MODULE InboxPair ----------------------------
\* Copyright 2026 nfltr
\* SPDX-License-Identifier: Apache-2.0
\*
\* Two phones paired once, each an inbox to the other (spec/README.md
\* "InboxPair.tla"). "show" shows the QR,
\* "scan" reads it. A grant by itself, its limits and its end at one inbox,
\* is InboxGrant.tla's, and what a stranger can make of the messages is relay
\* spec/proverif/inbox_grant.pv's. This spec is about what joins the two
\* grants: when each side keeps the pairing, when it uses it, and that its
\* end at one side ends it at the other, which may be closed at the time.
\*
\* A side keeps the grant it gives and the address it sends to as one entry,
\* so one number stands for both. No message says "removed": the side that
\* was closed reads it in the answer to its own next question.
\*
\* "show" may be a computer. With Upgrade the two were paired when a computer
\* had no way back: "scan" is the phone, which sends and lets nobody send. The
\* computer's answer to the phone's next question names the key that it sends
\* with; the phone asks its person once, and only for the key of the address
\* that it is paired with. The yes makes the grant and then gives the computer
\* the phone's address.
\*
\* The person may switch that off and on again in the list. Off is no removal:
\* what the phone sends goes on, so the answer is "off" and not "gone". The
\* switch writes the grant and then the list, and the app may die between.
\*
\* A computer that hears "off" sends there no more, and keeps the address to ask
\* with alone: it is how it reads a removal that comes after the switch.

EXTENDS Naturals, FiniteSets

CONSTANTS Rounds,  \* pairings of the two
          Turns,   \* times an app is closed or opened
          OldScan, \* the side that scans is an app that knows one direction only
          Upgrade, \* the two begin with a pairing that has one direction
          Mutant   \* "none", or the planted failure (README)

Sides == {"show", "scan"}
Other(s) == IF s = "show" THEN "scan" ELSE "show"
Flips == 2  \* times the computer's sending is switched off

VARIABLES
    on,      \* the apps that are open
    hold,    \* s -> the pairing s keeps, on disk (0: none)
    gives,   \* s -> the pairing under which s lets the other send
    pend,    \* the pairing that "show" said yes to and is not sure of yet (memory)
    n,       \* pairings begun
    ph,      \* this one: "none" | "qr" | "read" | "asked" | "told" | "kept"
    who,     \* who read this QR
    mail,    \* the last word (PAIRED) under way to "scan": its pairing
    yes,     \* the persons who said yes to this pairing
    ask,     \* s -> the pairing under which s asks or sends now (0: not)
    ans,     \* s -> "-" | "ok" | "gone" | "off": the answer it got
    under,   \* s -> the other's pairing its send was admitted under
    removed, \* s -> the pairings that the person at s ended
    way,     \* the pairing under which "show" has the address of "scan" (0: none)
    asks,    \* the pairing whose address "show" keeps to ask with alone: it was switched off (0: none)
    offer,   \* what "scan" asks its person: "-" | "pinned" | "other", whose key was named
    no,      \* the pairings to whose way back the person at "scan" said no
    says,    \* the list of "scan" says that "show" may send
    mid,     \* the switch of that row: "-" | "on" (a yes, nothing written) |
             \* "made" (the grant is, the list not) | "off" (the grant ended, the list not)
    flips,
    turns,
    bad      \* a step that must never happen, by name

vars == <<on, hold, gives, pend, n, ph, who, mail, yes, ask, ans, under, removed, way, asks, offer, no, says, mid, flips, turns, bad>>
switch == <<says, mid, flips>>
back == <<way, asks, offer, no, switch>>
pairing == <<pend, n, ph, who, mail, yes>>
talk == <<ask, ans, under>>

TypeOK ==
    /\ on \subseteq Sides
    /\ hold \in [Sides -> 0..Rounds] /\ gives \in [Sides -> 0..Rounds]
    /\ pend \in 0..Rounds /\ n \in 0..Rounds
    /\ ph \in {"none", "qr", "read", "asked", "told", "kept"}
    /\ who \in {"-", "scan", "stranger"} /\ mail \in 0..Rounds /\ yes \subseteq Sides
    /\ ask \in [Sides -> 0..Rounds] /\ ans \in [Sides -> {"-", "ok", "gone", "off"}]
    /\ under \in [Sides -> 0..Rounds] /\ removed \in [Sides -> SUBSET (1..Rounds)]
    /\ way \in 0..Rounds /\ asks \in 0..Rounds /\ offer \in {"-", "pinned", "other"} /\ no \subseteq 1..Rounds
    /\ says \in BOOLEAN /\ mid \in {"-", "on", "made", "off"} /\ flips \in 0..Flips
    /\ turns \in 0..Turns
    /\ bad \subseteq {"stranger", "unasked", "late", "twice", "key"}

Init ==
    /\ on = Sides
    /\ hold = [s \in Sides |-> IF Upgrade THEN 1 ELSE 0]
    /\ gives = [s \in Sides |-> IF Upgrade /\ s = "show" THEN 1 ELSE 0]
    /\ way = 0 /\ asks = 0 /\ offer = "-" /\ no = {}
    /\ says = FALSE /\ mid = "-" /\ flips = 0
    /\ pend = 0 /\ n = (IF Upgrade THEN 1 ELSE 0) /\ ph = "none" /\ who = "-" /\ mail = 0 /\ yes = {}
    /\ ask = [s \in Sides |-> 0] /\ ans = [s \in Sides |-> "-"] /\ under = [s \in Sides |-> 0]
    /\ removed = [s \in Sides |-> {}] /\ turns = 0 /\ bad = {}

\* What s lets the other send under now (0: nothing). While the pairing's
\* last word is under way "show" admits the other under it already: a send
\* right after the pairing is no stranger's.
Admits(s) == IF s = "show" /\ pend # 0 THEN pend ELSE gives[s]
\* The pairing under which s has an address to send to (0: it has none, an old
\* app gave none).
Way(s) == IF s = "show" THEN way ELSE hold[s]

\* What s is told when it is not let send: "off" where the pairing stands and
\* only its sending was switched off (mutant "off-ends-all": as of a removal).
Refusal(s) == IF Upgrade /\ s = "show" /\ hold["scan"] # 0 /\ Mutant # "off-ends-all" THEN "off" ELSE "gone"

Quiet(s) == /\ ask' = [ask EXCEPT ![s] = 0] /\ ans' = [ans EXCEPT ![s] = "-"]
            /\ under' = [under EXCEPT ![s] = 0]

---------------------------------------------------------------------------
\* The pairing.

Show == /\ ph = "none" /\ "show" \in on /\ n < Rounds
        /\ n' = n + 1 /\ ph' = "qr" /\ who' = "-" /\ mail' = 0 /\ yes' = {}
        /\ UNCHANGED <<back, on, hold, gives, pend, talk, removed, turns, bad>>

\* Read: the relay lets one reader claim the QR, whoever it is.
Read(w) == /\ ph = "qr" /\ (w = "scan" => "scan" \in on)
           /\ ph' = "read" /\ who' = w
           /\ UNCHANGED <<back, on, hold, gives, pend, n, mail, yes, talk, removed, turns, bad>>
\* The QR's text again after it was read (mutant "qr-again": it is taken).
ReadAgain == /\ Mutant = "qr-again" /\ ph \in {"read", "asked"} /\ who = "scan" /\ "scan" \in yes
             /\ ph' = "asked" /\ who' = "stranger" /\ bad' = bad \cup {"twice"}
             /\ UNCHANGED <<back, on, hold, gives, pend, n, mail, yes, talk, removed, turns>>

\* ScanYes: the person who scanned is told whose phone it is, and says yes
\* before anything of theirs goes there (an old app does not ask: it lets
\* nobody send). Mutant "scan-unasked".
ScanYes == /\ ph = "read" /\ ph' = "asked"
           /\ yes' = IF who = "scan" /\ Mutant # "scan-unasked" THEN yes \cup {"scan"} ELSE yes
           /\ UNCHANGED <<back, on, hold, gives, pend, n, who, mail, talk, removed, turns, bad>>

\* ShowYes: only when the person's other phone asks for it (mutant
\* "no-question"). The word goes out; the pairing is kept once "scan" kept it.
ShowYes == /\ ph = "asked" /\ (who = "scan" \/ Mutant = "no-question")
           /\ ph' = "told" /\ yes' = yes \cup {"show"} /\ pend' = n
           /\ mail' = IF who = "scan" THEN n ELSE 0
           /\ bad' = IF who = "scan" THEN bad ELSE bad \cup {"stranger"}
           /\ UNCHANGED <<back, on, hold, gives, n, who, talk, removed, turns>>

\* Keep: "scan" keeps the pairing, then says done. The word can arrive after
\* "show" gave up. Mutant "done-early": it says done first.
Keep == /\ mail # 0 /\ "scan" \in on /\ mail' = 0
        /\ hold' = [hold EXCEPT !["scan"] = mail]
        /\ gives' = [gives EXCEPT !["scan"] = IF OldScan THEN 0 ELSE mail]
        /\ bad' = IF "scan" \in yes \/ OldScan THEN bad ELSE bad \cup {"unasked"}
        /\ ph' = IF ph = "told" THEN "kept" ELSE ph
        /\ offer' = "-" /\ says' = ~OldScan /\ mid' = "-"
        /\ UNCHANGED <<flips, way, asks, no, on, pend, n, who, yes, talk, removed, turns>>
DoneEarly == /\ Mutant = "done-early" /\ ph = "told" /\ mail # 0 /\ ph' = "kept"
             /\ UNCHANGED <<back, on, hold, gives, pend, n, who, mail, yes, talk, removed, turns, bad>>

\* Sure: "show" heard done and keeps the pairing.
Sure == /\ ph = "kept" /\ "show" \in on
        /\ hold' = [hold EXCEPT !["show"] = pend] /\ gives' = [gives EXCEPT !["show"] = pend]
        /\ pend' = 0 /\ ph' = "none" /\ way' = (IF OldScan THEN 0 ELSE pend) /\ asks' = 0
        /\ UNCHANGED <<offer, no, switch, on, n, who, mail, yes, talk, removed, turns, bad>>

\* GiveUp: a no, a wait that ended, a lost connection, at any step. What
\* "show" is not sure of is no pairing; an earlier one stays. (Mutant
\* "unsure-kept": it keeps it all the same.)
GiveUp == /\ ph # "none" /\ ph' = "none" /\ pend' = 0
          /\ \/ UNCHANGED mail                \* it is on its way
             \/ mail # 0 /\ mail' = 0         \* it is lost
          /\ UNCHANGED <<back, on, hold, gives, n, who, yes, talk, removed, turns, bad>>

---------------------------------------------------------------------------
\* Asking and sending.

\* Ask: s asks the other (a look when its app opens) or sends to it. The
\* other answers by what it keeps now. Only an open app answers.
Ask(s) == /\ Sides \subseteq on /\ Way(s) # 0 /\ ask[s] = 0
          /\ s = "show" => ph \notin {"told", "kept"}
          /\ ask' = [ask EXCEPT ![s] = Way(s)]
          /\ ans' = [ans EXCEPT ![s] = IF Admits(Other(s)) # 0 THEN "ok" ELSE Refusal(s)]
          /\ under' = [under EXCEPT ![s] = Admits(Other(s))]
          /\ UNCHANGED <<back, on, hold, gives, pairing, removed, turns, bad>>

\* AskOff: "show" asks where it may not send. It reads a refusal, or that it may
\* again, which changes nothing: that is the phone's to say (Tell).
AskOff == /\ Sides \subseteq on /\ way = 0 /\ asks # 0 /\ ask["show"] = 0
          /\ ph \notin {"told", "kept"} /\ Admits("scan") = 0
          /\ ask' = [ask EXCEPT !["show"] = asks] /\ ans' = [ans EXCEPT !["show"] = Refusal("show")]
          /\ UNCHANGED <<under, back, on, hold, gives, pairing, removed, turns, bad>>

\* Land: the send's files are put in place, the grant read again under its
\* lock (InboxGrant.tla Land). A phone that was paired anew and does not know
\* it yet is let in under the new pairing: its person was just asked.
Land(s) == /\ ans[s] = "ok" /\ Sides \subseteq on
           /\ Admits(Other(s)) = under[s]
           /\ bad' = IF under[s] \in removed[Other(s)] \/ ask[s] \in removed[s] THEN bad \cup {"late"} ELSE bad
           /\ Quiet(s)
           /\ UNCHANGED <<back, on, hold, gives, pairing, removed, turns>>
\* Refused: the grant ended under a send.
Refused(s) == /\ ans[s] = "ok" /\ Admits(Other(s)) # under[s]
              /\ ans' = [ans EXCEPT ![s] = IF Admits(Other(s)) = 0 THEN Refusal(s) ELSE "-"]
              /\ ask' = IF Admits(Other(s)) = 0 THEN ask ELSE [ask EXCEPT ![s] = 0]
              /\ under' = [under EXCEPT ![s] = 0]
              /\ UNCHANGED <<back, on, hold, gives, pairing, removed, turns, bad>>

\* Hear: s reads that the other lets it send no more. The pairing it asked
\* under ends here too, both ways; one made since stays (mutant "late-word":
\* it goes as well; "hears-half": s only stops to send).
Hear(s) == /\ ans[s] = "gone"
           /\ IF (ask[s] = hold[s] /\ Mutant # "hears-not") \/ Mutant = "late-word"
              THEN /\ hold' = [hold EXCEPT ![s] = 0]
                   /\ gives' = IF Mutant = "hears-half" THEN gives ELSE [gives EXCEPT ![s] = 0]
                   /\ way' = (IF s = "show" THEN 0 ELSE way) /\ asks' = (IF s = "show" THEN 0 ELSE asks)
                   /\ offer' = IF s = "scan" THEN "-" ELSE offer
                   /\ says' = (s = "show" /\ says) /\ mid' = IF s = "scan" THEN "-" ELSE mid
              ELSE UNCHANGED <<hold, gives, way, asks, offer, says, mid>>
           /\ Quiet(s)
           /\ UNCHANGED <<flips, no, on, pairing, removed, turns, bad>>

\* HearOff: s reads that the other's person switched its sending off. It says so
\* and changes nothing: the phone alone says what the computer keeps (Tell), so
\* an answer that comes late undoes no newer word.
HearOff(s) == /\ ans[s] = "off" /\ Quiet(s)
              /\ UNCHANGED <<back, on, hold, gives, pairing, removed, turns, bad>>

---------------------------------------------------------------------------
\* The way back of a pairing from before (Upgrade).

\* Offer: the answer to the phone's question names the key k that the computer
\* sends with: that of the address the phone is paired with ("pinned"), or
\* another, for which its person is told to pair again. A pairing whose person
\* said no is not asked about. Mutant "self-grant": the answer is the grant.
Offer(k) == /\ Upgrade /\ ans["scan"] = "ok" /\ ask["scan"] = hold["scan"] /\ hold["scan"] # 0
            /\ gives["scan"] = 0 /\ hold["scan"] \notin no /\ offer = "-" /\ mid = "-"
            /\ IF Mutant = "self-grant"
               THEN /\ gives' = [gives EXCEPT !["scan"] = hold["scan"]]
                    /\ bad' = bad \cup {"unasked"} /\ UNCHANGED offer
               ELSE offer' = k /\ UNCHANGED <<gives, bad>>
            /\ UNCHANGED <<switch, way, asks, no, on, hold, pairing, talk, removed, turns>>
\* Let: the person's yes makes the grant (mutant "wrong-key": for any key).
Let == /\ "scan" \in on /\ offer # "-" /\ (offer = "pinned" \/ Mutant = "wrong-key")
       /\ gives' = [gives EXCEPT !["scan"] = hold["scan"]] /\ offer' = "-"
       /\ bad' = IF offer = "pinned" THEN bad ELSE bad \cup {"key"}
       /\ says' = TRUE
       /\ UNCHANGED <<mid, flips, way, asks, no, on, hold, pairing, talk, removed, turns>>
\* LetNot: a no changes nothing (mutant "no-is-yes": the grant is made).
LetNot == /\ "scan" \in on /\ offer = "pinned" /\ offer' = "-" /\ no' = no \cup {hold["scan"]}
          /\ gives' = IF Mutant = "no-is-yes" THEN [gives EXCEPT !["scan"] = hold["scan"]] ELSE gives
          /\ UNCHANGED <<switch, way, asks, on, hold, pairing, talk, removed, turns, bad>>
\* TurnOn: the person turns it on in the list after all, and is asked no more.
\* Make: the grant is made. Say: the list has what the grant is.
TurnOn == /\ "scan" \in on /\ mid = "-" /\ hold["scan"] \in no /\ no' = no \ {hold["scan"]}
          /\ mid' = "on"
          /\ UNCHANGED <<says, flips, way, asks, offer, on, hold, gives, pairing, talk, removed, turns, bad>>
Make == /\ mid = "on" /\ mid' = "made" /\ gives' = [gives EXCEPT !["scan"] = hold["scan"]]
        /\ UNCHANGED <<says, flips, way, asks, offer, no, on, hold, pairing, talk, removed, turns, bad>>
Say == /\ mid \in {"made", "off"} /\ says' = (mid = "made") /\ mid' = "-"
       /\ UNCHANGED <<flips, way, asks, offer, no, on, hold, gives, pairing, talk, removed, turns, bad>>
\* TurnOff: the person switches it off: the grant ends first. A yes that is
\* under way at that moment makes none any more (mutant "yes-wins": it does).
\* Mutant "off-ignored": it says that it did and does nothing.
TurnOff == /\ Upgrade /\ "scan" \in on /\ flips < Flips /\ hold["scan"] # 0
           /\ mid = "on" \/ (gives["scan"] # 0 /\ mid # "off")
           /\ flips' = flips + 1 /\ no' = no \cup {hold["scan"]}
           /\ IF Mutant = "off-ignored" THEN UNCHANGED <<gives, mid>>
              ELSE /\ gives' = [gives EXCEPT !["scan"] = 0]
                   /\ mid' = IF mid # "on" THEN "off" ELSE IF Mutant = "yes-wins" THEN mid ELSE "-"
           /\ UNCHANGED <<says, way, asks, offer, on, hold, pairing, talk, removed, turns, bad>>
\* Tell: the phone gives its address once its grant is made, and takes it back
\* once it switched that off (mutant "off-untold"), on a session that the
\* computer admits it to, and again until it was heard. The computer keeps it
\* with that pairing, and one that was taken back to ask with alone (mutant
\* "off-forgets": it keeps none).
Tell == /\ Upgrade /\ Sides \subseteq on /\ hold["scan"] # 0 /\ ph = "none" /\ mid = "-"
        /\ gives["show"] # 0
        /\ way' = IF gives["scan"] # 0 THEN gives["show"] ELSE 0
        /\ way' # way /\ (way' = 0 => Mutant # "off-untold")
        /\ asks' = IF way' = 0 /\ Mutant # "off-forgets" THEN gives["show"] ELSE 0
        /\ UNCHANGED <<switch, offer, no, on, hold, gives, pairing, talk, removed, turns, bad>>

---------------------------------------------------------------------------
\* The persons and their apps.

\* Remove: s ends the pairing: its grant, its address and its own send under
\* way (mutants "send-goes-on"; "keeps-grant": the entry goes and the grant
\* stays; "keeps-way": the entry and the grant go and the address stays). Nothing is asked of the other, which may be closed.
Remove(s) == /\ s \in on /\ hold[s] # 0
             /\ s = "show" => pend = 0
             /\ removed' = [removed EXCEPT ![s] = @ \cup {hold[s]}]
             /\ hold' = [hold EXCEPT ![s] = 0]
             /\ gives' = IF Mutant = "keeps-grant" THEN gives ELSE [gives EXCEPT ![s] = 0]
             /\ way' = IF s = "show" /\ Mutant # "keeps-way" THEN 0 ELSE way
             /\ asks' = (IF s = "show" THEN 0 ELSE asks)
             /\ offer' = IF s = "scan" THEN "-" ELSE offer
             /\ IF s = "scan" THEN says' = FALSE /\ mid' = "-" ELSE UNCHANGED <<says, mid>>
             /\ IF Mutant = "send-goes-on" THEN UNCHANGED talk ELSE Quiet(s)
             /\ UNCHANGED <<flips, no, on, pairing, turns, bad>>

\* Close, Open: with an app its connections go, and what it only knew in
\* memory. The other's send waits for it and is asked anew. A switch that was
\* cut before its list was written is off once the app is open again: a grant
\* that the list does not say ends (mutant "no-settle": it stays), and a list
\* whose grant ended says so.
Close(s) == /\ s \in on /\ turns < Turns /\ turns' = turns + 1 /\ on' = on \ {s}
            /\ ask' = [t \in Sides |-> 0] /\ ans' = [t \in Sides |-> "-"] /\ under' = [t \in Sides |-> 0]
            /\ IF s = "show"
               THEN /\ pend' = 0 /\ ph' = "none" /\ UNCHANGED mail
                    /\ IF Mutant = "unsure-kept" /\ pend # 0
                       THEN hold' = [hold EXCEPT !["show"] = pend] /\ gives' = [gives EXCEPT !["show"] = pend] /\ way' = pend
                       ELSE UNCHANGED <<hold, gives, way>>
                    /\ UNCHANGED <<offer, mid, no>>
               ELSE /\ mail' = 0 /\ UNCHANGED <<pend, hold, gives, way>>
                    /\ offer' = IF offer = "pinned" THEN offer ELSE "-"  \* that one is kept
                    /\ ph' = IF who = "scan" /\ ph \in {"read", "asked"} THEN "none" ELSE ph
                    /\ mid' = "-" /\ no' = IF mid \in {"on", "made"} THEN no \cup {hold["scan"]} ELSE no
            /\ UNCHANGED <<asks, says, flips, n, who, yes, removed, bad>>
Open(s) == /\ s \notin on /\ turns < Turns /\ turns' = turns + 1 /\ on' = on \cup {s}
           /\ IF s = "scan" /\ Mutant # "no-settle"
              THEN /\ gives' = IF says THEN gives ELSE [gives EXCEPT !["scan"] = 0]
                   /\ says' = (gives["scan"] # 0 /\ says)
              ELSE UNCHANGED <<gives, says>>
           /\ UNCHANGED <<way, asks, offer, no, mid, flips, hold, pairing, talk, removed, bad>>

Next ==
    \/ Show \/ ReadAgain \/ ScanYes \/ ShowYes \/ Keep \/ DoneEarly \/ Sure \/ GiveUp
    \/ \E w \in {"scan", "stranger"} : Read(w)
    \/ \E k \in {"pinned", "other"} : Offer(k)
    \/ Let \/ LetNot \/ TurnOn \/ Make \/ Say \/ TurnOff \/ Tell \/ AskOff
    \/ \E s \in Sides : Ask(s) \/ Land(s) \/ Refused(s) \/ Hear(s) \/ HearOff(s) \/ Remove(s) \/ Close(s) \/ Open(s)

Spec == /\ Init /\ [][Next]_vars
        /\ WF_vars(Sure) /\ WF_vars(GiveUp) /\ WF_vars(Keep) /\ WF_vars(Tell) /\ WF_vars(Make) /\ WF_vars(Say) /\ WF_vars(AskOff)
        /\ \A s \in Sides : WF_vars(Ask(s)) /\ WF_vars(Land(s)) /\ WF_vars(Refused(s)) /\ WF_vars(Hear(s)) /\ WF_vars(HearOff(s))

---------------------------------------------------------------------------
\* NoStranger: a pairing is with the person's own other phone.
NoStranger == {"stranger", "twice"} \cap bad = {}
\* BothSaidYes: nobody is let in at a phone whose person did not say so.
BothSaidYes == "unasked" \notin bad
\* NoneAfterRemove: once a person ended a pairing, nothing is put in place
\* under it at their phone, and nothing that they were sending goes on.
NoneAfterRemove == "late" \notin bad
\* OneEntry: what a phone lets in and what its person sees are one: no grant
\* without its entry in the list.
OneEntry == (\A s \in Sides : gives[s] \in {0, hold[s]}) /\ way \in {0, hold["show"]} /\ asks \in {0, hold["show"]}
\* OwnKey: a computer is let in by the key of the address that the phone is
\* paired with, and by no other.
OwnKey == "key" \notin bad
\* NoIsNo: a pairing whose person said no lets the computer send nothing, until
\* they turn it on.
NoIsNo == "scan" \in on => gives["scan"] \notin no
\* SaysTrue: what the row says is what the computer may do, once the switch
\* came to rest.
SaysTrue == "scan" \in on /\ mid = "-" => says = (gives["scan"] # 0)
\* OldIsOneWay: an app that knows one direction lets nobody send, and is
\* never asked to.
OldIsOneWay == OldScan => gives["scan"] = 0 /\ ask["show"] = 0
\* Stays: a pairing that both keep ends by a person's word alone, or by a
\* newer one, and by nothing said about an older one.
Stays == [][ \A s \in Sides : (hold["show"] = hold["scan"] /\ hold[s] # 0 /\ hold[s] \notin (removed'["show"] \cup removed'["scan"]))
                 => hold'[s] >= hold[s] ]_vars
\* EndsBoth: a removal reaches the other phone at its next contact: in the
\* end both keep a pairing or neither does, unless one stays closed (mutant
\* "hears-not": the answer changes nothing).
\* A computer that was given no way back never asks: it lists a phone that
\* removed it until its owner does, and can send it nothing.
Settled == (hold["show"] = 0) = (hold["scan"] = 0) \/ (Upgrade /\ hold["show"] # 0 /\ way = 0 /\ asks = 0)
EndsBoth == <>[](Settled \/ on # Sides)
\* StillAsks: a computer that was given an address has it to ask with for as long
\* as it lists that phone, switched off or not (mutant "off-forgets").
StillAsks == [][ (way # 0 \/ asks # 0) /\ hold'["show"] = hold["show"] => way' # 0 \/ asks' # 0 ]_vars
\* SwitchReaches: at the next contact the computer knows whether it may send.
SwitchReaches == Upgrade => <>[](hold["show"] = 0 \/ hold["scan"] = 0 \/ (way # 0) = (gives["scan"] # 0) \/ on # Sides)

\* Witnesses (each must be violated).
WitnessBothWays == ~(hold["show"] = 1 /\ hold["scan"] = 1 /\ ans["show"] = "ok" /\ ans["scan"] = "ok")
WitnessLearnsLater == ~(removed["show"] = {1} /\ removed["scan"] = {} /\ turns = 2 /\ hold["show"] = 0 /\ hold["scan"] = 0 /\ n = 1)
WitnessAgain == ~(hold["show"] = 2 /\ hold["scan"] = 2 /\ removed["scan"] = {1})
WitnessUnsure == ~(hold["scan"] = 1 /\ hold["show"] = 0 /\ removed["show"] = {} /\ removed["scan"] = {})
WitnessComputerSends == ~(n = 1 /\ ans["show"] = "ok" /\ way = 1)
WitnessNoStillSends == ~(no = {1} /\ ans["scan"] = "ok" /\ hold["scan"] = 1)
WitnessOffStillSends == ~(flips = 1 /\ no = {1} /\ says = FALSE /\ mid = "-" /\ ans["scan"] = "ok" /\ hold["show"] = 1)
WitnessOnAgain == ~(flips = 1 /\ n = 1 /\ ans["show"] = "ok")
WitnessCutSwitch == ~("scan" \notin on /\ says # (gives["scan"] # 0))
WitnessOffThenRemoved == ~(flips = 1 /\ n = 1 /\ removed["scan"] = {1} /\ removed["show"] = {} /\ asks = 1 /\ ans["show"] = "gone")
WitnessOldSends == ~(hold["scan"] = 1 /\ ans["scan"] = "ok" /\ hold["show"] = 1)
=============================================================================

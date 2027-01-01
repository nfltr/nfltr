--------------------------- MODULE InboxStore ---------------------------
\* Copyright 2026 nfltr
\* SPDX-License-Identifier: Apache-2.0
\*
\* An inbox that keeps what it receives in object storage (spec/README.md
\* "InboxStore.tla"): one file of two parts, sent by multipart upload behind
\* a journal, put in place by the store's complete, listed, and answered for.
\* The inbox's process ends at any step, an answer of the store is lost with
\* it, the store drops an upload that waits for too long, and the sender goes
\* away for good or comes again after its answer.

EXTENDS Naturals, FiniteSets

CONSTANTS MaxDie,  \* ends of the inbox's process
          MaxDrop, \* uploads the store drops by itself
          Mutant   \* "none", or the planted failure (README "Mutants")

Parts == {1, 2}
MaxUp == MaxDie + MaxDrop + 2
Ups == 1..MaxUp

VARIABLES step,   \* "recv" | "placing" (journal) | "seen" | "listed" (memory) | "told" | "over"
          clean,  \* memory: uploads that an earlier process left were looked for
          here,   \* the parts whole on this machine's disk
          begun,  \* journal: an upload is being begun
          up,     \* journal: the upload (0: none noted)
          reply,  \* memory: the upload the store answered with
          sent,   \* memory: the parts the store confirmed, not noted yet
          noted,  \* journal: the parts the store confirmed
          state,  \* the store: upload -> "none" | "open" | "done" | "gone"
          has,    \* the store: upload -> its parts
          objects, \* the store: the uploads that became the object
          half,   \* an object appeared without all its parts
          items,  \* how often the inbox listed the transfer
          again,  \* the sender came again after its answer
          away,   \* the sender is gone for good
          dies, drops

vars == <<step, clean, here, begun, up, reply, sent, noted, state, has, objects, half, items, again, away, dies, drops>>
disk == <<begun, up, noted>>
store == <<state, has, objects, half>>
world == <<away, dies, drops>>

TypeOK ==
    /\ step \in {"recv", "placing", "seen", "listed", "told", "over"}
    /\ clean \in BOOLEAN /\ begun \in BOOLEAN /\ again \in BOOLEAN /\ away \in BOOLEAN /\ half \in BOOLEAN
    /\ here \subseteq Parts /\ sent \subseteq Parts /\ noted \subseteq Parts
    /\ up \in 0..MaxUp /\ reply \in 0..MaxUp /\ items \in 0..3
    /\ state \in [Ups -> {"none", "open", "done", "gone"}]
    /\ has \in [Ups -> SUBSET Parts] /\ objects \subseteq Ups
    /\ dies \in 0..MaxDie /\ drops \in 0..MaxDrop

Init ==
    /\ step = "recv" /\ clean = TRUE /\ here = {} /\ begun = FALSE /\ up = 0
    /\ reply = 0 /\ sent = {} /\ noted = {}
    /\ state = [u \in Ups |-> "none"] /\ has = [u \in Ups |-> {}] /\ objects = {} /\ half = FALSE
    /\ items = 0 /\ again = FALSE /\ away = FALSE /\ dies = 0 /\ drops = 0

\* Arrive: the last chunk of part p verified and written here.
Arrive(p) ==
    /\ step = "recv" /\ clean /\ ~away /\ p \notin here \cup noted
    /\ here' = here \cup {p}
    /\ UNCHANGED <<step, clean, reply, sent, items, again, disk, store, world>>

\* Begin: the journal says that an upload is being begun, then the store is
\* asked (mutant "begin-unnoted": it is asked first).
Begin ==
    /\ step = "recv" /\ clean /\ here # {} /\ ~begun /\ up = 0 /\ Mutant # "begin-unnoted"
    /\ begun' = TRUE
    /\ UNCHANGED <<step, clean, here, up, reply, sent, noted, items, again, store, world>>

Create(u) ==
    /\ step = "recv" /\ clean /\ here # {} /\ up = 0 /\ reply = 0
    /\ begun \/ Mutant = "begin-unnoted"
    /\ state[u] = "none" /\ \A v \in Ups : v < u => state[v] # "none"
    /\ state' = [state EXCEPT ![u] = "open"] /\ reply' = u
    /\ UNCHANGED <<step, clean, here, sent, items, again, disk, has, objects, half, world>>

NoteUpload ==
    /\ reply # 0 /\ up = 0
    /\ up' = reply /\ begun' = TRUE /\ reply' = 0
    /\ UNCHANGED <<step, clean, here, sent, noted, items, again, store, world>>

\* Clean: a process that finds an upload begun and not noted looks for it by
\* its name and aborts it.
Clean ==
    /\ ~clean /\ clean' = TRUE
    /\ IF begun /\ up = 0
       THEN /\ state' = [u \in Ups |-> IF state[u] = "open" THEN "gone" ELSE state[u]]
            /\ has' = [u \in Ups |-> IF state[u] = "open" THEN {} ELSE has[u]]
            /\ begun' = FALSE
       ELSE UNCHANGED <<state, has, begun>>
    /\ UNCHANGED <<step, here, up, reply, sent, noted, objects, half, items, again, world>>

Send(p) ==
    /\ step = "recv" /\ clean /\ up # 0 /\ state[up] = "open" /\ p \in here \ sent
    /\ has' = [has EXCEPT ![up] = @ \cup {p}] /\ sent' = sent \cup {p}
    /\ UNCHANGED <<step, clean, here, reply, items, again, disk, state, objects, half, world>>

\* Note: only what the store confirmed (mutant "note-early": what is about to
\* be sent), and then the file here goes.
Note(p) ==
    /\ step = "recv" /\ clean /\ up # 0 /\ p \in here
    /\ p \in sent \/ Mutant = "note-early"
    /\ noted' = noted \cup {p} /\ here' = here \ {p} /\ sent' = sent \ {p}
    /\ UNCHANGED <<step, clean, begun, up, reply, items, again, store, world>>

\* Lost: the store does not know the upload any more: all of it is asked for
\* again (mutant "lost-ignored": it is taken for one that was completed).
Lost ==
    /\ step \in {"recv", "placing"} /\ clean /\ up # 0 /\ state[up] = "gone"
    /\ IF Mutant = "lost-ignored" /\ noted = Parts
       THEN step' = "seen" /\ UNCHANGED <<begun, up, noted, sent>>
       ELSE step' = "recv" /\ begun' = FALSE /\ up' = 0 /\ noted' = {} /\ sent' = {}
    /\ UNCHANGED <<clean, here, reply, items, again, store, world>>

\* Place: every part is noted; from here on the transfer is finished whether
\* its sender is there or not.
Place ==
    /\ step = "recv" /\ clean /\ up # 0 /\ noted = Parts
    /\ step' = "placing"
    /\ UNCHANGED <<clean, here, reply, sent, items, again, disk, store, world>>

Complete ==
    /\ step = "placing" /\ clean /\ state[up] = "open"
    /\ state' = [state EXCEPT ![up] = "done"] /\ objects' = objects \cup {up}
    /\ half' = (half \/ has[up] # Parts)
    /\ UNCHANGED <<step, clean, here, reply, sent, items, again, disk, has, world>>

\* See: the object is there with its size.
See ==
    /\ step = "placing" /\ clean /\ up \in objects
    /\ step' = "seen"
    /\ UNCHANGED <<clean, here, reply, sent, items, again, disk, store, world>>

\* List: once, whoever lists: the list is asked first for the folder (mutant
\* "list-twice").
List ==
    /\ step = "seen"
    /\ items' = IF items = 0 \/ Mutant = "list-twice" THEN items + 1 ELSE items
    /\ step' = "listed"
    /\ UNCHANGED <<clean, here, reply, sent, again, disk, store, world>>

\* Tell: the sender is answered, or it is gone. The stage stays (mutant
\* "stage-dropped": it goes with the answer).
Tell ==
    /\ step = "listed" /\ step' = "told"
    /\ IF Mutant = "stage-dropped" THEN begun' = FALSE /\ up' = 0 /\ noted' = {} ELSE UNCHANGED disk
    /\ UNCHANGED <<clean, here, reply, sent, items, again, store, world>>

\* Again: the sender did not hear the answer and sends the transfer again: it
\* is answered from the stage; with none it is a new one.
Again ==
    /\ step = "told" /\ ~again /\ ~away /\ again' = TRUE
    /\ step' = IF up # 0 THEN "placing" ELSE "recv"
    /\ UNCHANGED <<clean, here, reply, sent, items, disk, store, world>>

\* Leave: the sender never comes back.
Leave ==
    /\ ~away /\ away' = TRUE
    /\ UNCHANGED <<step, clean, here, reply, sent, items, again, disk, store, dies, drops>>

\* Sweep: a transfer nobody goes on with ends, its upload aborted first
\* (mutant "sweep-local": only what is here is deleted).
Sweep ==
    /\ step = "recv" /\ away /\ clean /\ reply = 0
    /\ step' = "over"
    /\ IF Mutant = "sweep-local" \/ up = 0 THEN UNCHANGED <<state, has>>
       ELSE /\ state' = [state EXCEPT ![up] = IF @ = "open" THEN "gone" ELSE @]
            /\ has' = [has EXCEPT ![up] = IF state[up] = "open" THEN {} ELSE @]
    /\ here' = {} /\ begun' = FALSE /\ up' = 0 /\ noted' = {} /\ sent' = {}
    /\ UNCHANGED <<clean, reply, objects, half, items, again, world>>

\* Die: the process ends; what it only knew is gone.
Die ==
    /\ step \notin {"over"} /\ dies < MaxDie /\ dies' = dies + 1
    /\ clean' = FALSE /\ reply' = 0 /\ sent' = {}
    /\ step' = IF step \in {"seen", "listed"} THEN "placing" ELSE step
    /\ UNCHANGED <<here, items, again, disk, store, away, drops>>

\* Drop: the store ends an upload that waited for too long.
Drop(u) ==
    /\ drops < MaxDrop /\ drops' = drops + 1 /\ state[u] = "open"
    /\ state' = [state EXCEPT ![u] = "gone"] /\ has' = [has EXCEPT ![u] = {}]
    /\ UNCHANGED <<step, clean, here, reply, sent, items, again, disk, objects, half, away, dies>>

Ended == step \in {"told", "over"} /\ UNCHANGED vars

Work == Begin \/ NoteUpload \/ Clean \/ Lost \/ Place \/ Complete \/ See \/ List \/ Tell \/ Sweep
        \/ (\E u \in Ups : Create(u)) \/ \E p \in Parts : Arrive(p) \/ Send(p) \/ Note(p)

Next == Work \/ Again \/ Leave \/ Die \/ Ended \/ \E u \in Ups : Drop(u)

Spec == Init /\ [][Next]_vars /\ WF_vars(Work)

\* Whole: no object without all its parts.
Whole == ~half
\* NotedIsThere: the journal never says more than the store has, unless the
\* store dropped the upload.
NotedIsThere == \A p \in noted : up # 0 /\ (p \in has[up] \/ state[up] = "gone")
\* ToldIsThere: a sender is answered, and the transfer listed, only with the
\* object there.
ToldIsThere == (step \in {"listed", "told"} \/ items > 0) => objects # {}
\* One: one object and one line in the list, however often the process ended
\* and the sender came.
One == Cardinality(objects) <= 1 /\ items <= 1
\* NoneLeft: once the transfer is over, no part is left that somebody pays for.
NoneLeft == step \in {"told", "over"} => \A u \in Ups : state[u] # "open"
\* Ends: every transfer is answered or swept.
Ends == <>(step \in {"told", "over"})

\* Witnesses (each must be violated).
WitnessCompletedUnseen == ~(step = "placing" /\ objects # {} /\ dies = 1 /\ ~clean)
WitnessOrphan == ~(begun /\ up = 0 /\ ~clean /\ \E u \in Ups : state[u] = "open")
WitnessSentAgain == ~(\E u, v \in Ups : u # v /\ state[u] = "gone" /\ state[v] = "done")
WitnessTwiceTold == ~(again /\ step = "told")
WitnessSwept == ~(step = "over" /\ \E u \in Ups : state[u] = "gone")
=============================================================================

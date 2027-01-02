--------------------------- MODULE TracePhoneBuffer ---------------------------
\* Copyright 2026 nfltr
\* SPDX-License-Identifier: Apache-2.0
\*
\* Trace validation of PhoneBuffer.tla: the steps that a computer and a phone
\* took on one item (nfltr cmd/nfltr/internal/inboxd -tags buffertrace,
\* <item>-phonebuffer.ndjson) must be a behaviour of PhoneBuffer. A line is the
\* name of a step; Told says, before the first Put, that the sender was told of
\* a readable copy, and at is the computer of a step, 1 or 2 in the order that
\* they had the item (none: 1). A step that finds its work done is a line too and changes
\* nothing (the same question asked again, the answer to it lost). Some steps are
\* not lines: an answer that is heard (Hear), and one that is no line (Answer, a refusal), a crash (ComputerDies, PhoneDies), which nobody can write down, and
\* Late, the computer's clock, all taken only towards the next line. So a trace
\* does not show that an item ended early: the Go tests of its time do. Four
\* lines are of what the model leaves out: Lost, an item that the computer's owner
\* deleted by hand; CopyLost, a copy that failed and is
\* gone; Expire with the copy on the disk (a crash between the copy and the note
\* that the item is gone; the phone did not come again); and the last bytes on
\* their way (Fetch, Whole) while the item's time ends. Accepted when a behaviour
\* takes every line (TraceNotDone violated).
EXTENDS TraceLog, PhoneBuffer, TLC

TraceCopied == IF \E j \in DOMAIN Lines : Lines[j].ev = "Told" THEN {1} ELSE {}
TraceKeeps == IF TraceCopied = {} THEN {} ELSE Computers
TraceDies == Len(Lines) + 1

VARIABLE l
E == Lines[l]
NE == IF l <= Len(Lines) THEN E.ev ELSE "none"
Is(ev) == NE = ev /\ l' = l + 1
C == IF l <= Len(Lines) /\ "at" \in DOMAIN E THEN E.at ELSE 1 \* the computer
Hid(evs) == NE \in evs /\ UNCHANGED l

TTold == Is("Told") /\ UNCHANGED vars
TPut == Is("Put") /\ Put(C, 1)
TSync == Is("Sync") /\ Sync(C, 1)
TDrop == Is("Drop") /\ IF st[C, 1] = "none" THEN UNCHANGED vars ELSE Drop(C, 1)
TSay == Is("Say") /\ IF said[C, 1] /\ st[C, 1] = "there" THEN UNCHANGED vars ELSE Say(C, 1)
TEnd == Is("End") /\ IF auth[C] = "ended" THEN UNCHANGED vars ELSE End(C)
TExpire == Is("Expire") /\ IF why[C, 1] = "time" THEN UNCHANGED vars ELSE Expire(C, 1)
TExpireCopied == Is("Expire") /\ st[C, 1] = "there" /\ copy[C, 1] = "disk" /\ 1 \in late
                 /\ st' = [st EXCEPT ![C, 1] = "gone"] /\ why' = [why EXCEPT ![C, 1] = "time"]
                 /\ UNCHANGED <<auth, away, said, late, copy, phone, held, sender, dies, bad>>
TRemove == Is("Remove") /\ Remove(C, 1)

\* What the computer sent before the item's time was over still comes.
Sent == \E c \in Computers : st[c, 1] = "there" \/ why[c, 1] \in {"time", "sender"}
TFetch == Is("Fetch") /\ Sent /\ ph[1] # "disk"
          /\ ph' = [ph EXCEPT ![1] = IF @ = "none" THEN "part" ELSE @]
          /\ UNCHANGED <<computer, sender, files, signed, dies, bad>>
TWhole == Is("Whole") /\ Sent /\ ph[1] \in {"part", "mem"} /\ ph' = [ph EXCEPT ![1] = "mem"]
          /\ UNCHANGED <<computer, sender, files, signed, dies, bad>>
TLand == Is("Land") /\ IF ph[1] = "disk" THEN UNCHANGED vars ELSE Land(1)
TForget == Is("Forget") /\ IF ph[1] = "none" THEN UNCHANGED vars ELSE Forget(1)
TSign == Is("Sign") /\ IF signed[1] THEN UNCHANGED vars ELSE Sign(1)

TConfirm == Is("Confirm") /\ IF copy[C, 1] = "disk" /\ st[C, 1] = "there" THEN UNCHANGED vars ELSE Confirm(C, 1)
TCopyLost == Is("CopyLost") /\ copy[C, 1] \in {"mem", "disk"}
             /\ copy' = [copy EXCEPT ![C, 1] = IF @ = "mem" THEN "none" ELSE @]
             /\ UNCHANGED <<auth, away, st, why, said, late, phone, held, sender, dies, bad>>
TCopySync == Is("CopySync") /\ IF copy[C, 1] = "disk" THEN UNCHANGED vars ELSE CopySync(C, 1)
TSwap == Is("Swap") /\ Swap(C, 1)

\* What the computer answers its sender, also to a question that the sender's list
\* did not ask (a test's own). Done and Over are the sender's list.
TAnswer(w) ==
    /\ w \in Says(C, 1)
    /\ word' = IF may[C, 1] THEN [word EXCEPT ![C, 1] = w] ELSE word
    /\ st' = IF st[C, 1] = "mem" THEN [st EXCEPT ![C, 1] = "none"] ELSE st
    /\ UNCHANGED <<auth, away, why, said, late, copy, phone, held, may, row, dies, bad>>
TAnswerWaits == Is("AnswerWaits") /\ TAnswer("waits")
TAnswerFetched == Is("AnswerFetched") /\ TAnswer("fetched")
TAnswerGone == Is("AnswerGone") /\ TAnswer("gone")
TDone == Is("Done") /\ row[1] = "done" /\ UNCHANGED vars
TOver == Is("Over") /\ row[1] = "over" /\ UNCHANGED vars
TShed == Is("Shed") /\ IF held[C, 1] THEN Shed(C, 1) ELSE UNCHANGED vars
TLost == Is("Lost") /\ st' = [st EXCEPT ![C, 1] = "none"] /\ why' = [why EXCEPT ![C, 1] = "-"]
         /\ said' = [said EXCEPT ![C, 1] = FALSE] /\ held' = [held EXCEPT ![C, 1] = FALSE]
         /\ copy' = [copy EXCEPT ![C, 1] = "none"] /\ UNCHANGED <<auth, away, late, phone, sender, dies, bad>>
HAnswer == Hid({"Done", "Over"}) /\ \E c \in Computers : Answer(c, 1)
HHear == Hid({"Done", "Over", "AnswerWaits", "AnswerFetched", "AnswerGone"}) /\ \E c \in Computers : Hear(c, 1)

HComputerDies == Hid({"Put", "Confirm", "Expire"}) /\ (st[C, 1] = "mem" \/ copy[C, 1] = "mem") /\ ComputerDies(C)
HPhoneDies == Hid({"Fetch"}) /\ ph[1] \in {"part", "mem"} /\ PhoneDies
HLate == Hid({"Expire", "Forget", "AnswerGone", "Shed"}) /\ Late(1)
\* An item whose time is over is gone for the phone before a sweep notes it.
HExpire == Hid({"Forget"}) /\ ph[1] = "part" /\ \E c \in Computers : Expire(c, 1)

TraceInit == Init /\ l = 1
TraceNext == TTold \/ TPut \/ TSync \/ TDrop \/ TSay \/ TEnd \/ TExpire \/ TExpireCopied \/ TRemove
             \/ TFetch \/ TWhole \/ TLand \/ TForget \/ TSign
             \/ TConfirm \/ TCopyLost \/ TCopySync \/ TSwap
             \/ TAnswerWaits \/ TAnswerFetched \/ TAnswerGone \/ TDone \/ TOver \/ TShed \/ TLost
             \/ HAnswer \/ HHear \/ HComputerDies \/ HPhoneDies \/ HLate \/ HExpire
TraceNotDone == l <= Len(Lines)
=============================================================================

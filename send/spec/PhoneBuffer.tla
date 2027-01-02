-------------------------- MODULE PhoneBuffer --------------------------
\* Copyright 2026 nfltr
\* SPDX-License-Identifier: Apache-2.0
\*
\* A person's own computers keep files for their phone until its app opens
\* (spec/README.md "PhoneBuffer.tla"):
\* when an item is there, who fetches it, what deletes it, the readable copy,
\* its end by time, and a crash of any machine at any step. A sender leaves an
\* item at one computer; it may end up whole at two, when the last word of the
\* first was lost. Who can read an item, and who can sign what, is relay
\* spec/proverif/phone_buffer.pv: here a receipt is the phone's. Nothing is on a
\* disk before it was synced. The sender asks each computer that it may have left an
\* item at what became of it (Answer, Hear).

EXTENDS Naturals, FiniteSets

CONSTANTS Items,     \* the items of one sender to one phone
          Copied,    \* those whose sender was told of a readable copy
          Computers, \* that the phone said yes to
          Keeps,     \* those of them that keep a readable copy
          MaxDie,    \* crashes of any machine, and times that a computer goes off
          Mutant     \* "none", or the planted failure (README)

At == Computers \X Items

VARIABLES auth,   \* the sender's authorisation, on each computer's disk: "live" | "ended"
          away,   \* the computers that are off
          st,     \* the sealed item there: "none" | "mem" | "there" | "gone"
          why,    \* why it is gone: "-" | "receipt" | "time" | "sender"
          said,   \* the sender was told that it is there
          late,   \* items whose time is over
          copy,   \* the readable copy there: "none" | "mem" | "disk"
          ph,     \* the phone's file: "none" | "part" | "mem" (whole) | "disk"
          files,  \* how many files of it the phone's person has
          signed, \* the phone signed the receipt; it may reach any computer at any time, again too
          held,   \* the computer has the phone's receipt for the item, on its disk
          may,    \* the sender counts on that computer: the item may lie there
          word,   \* its answer, on the way to the sender: "-" | "waits" | "fetched" | "gone", or "claims": fetched, with no good receipt
          row,    \* what the sender's person reads: "waits" | "done" | "over" (no longer waiting)
          dies,
          bad     \* what must never happen and did: "read" | "after" | "told"

sender == <<may, word, row>>
vars == <<auth, away, st, why, said, late, copy, ph, files, signed, held, sender, dies, bad>>
computer == <<auth, away, st, why, said, late, copy, held>>
phone == <<ph, files, signed>>

TypeOK ==
    /\ auth \in [Computers -> {"live", "ended"}] /\ away \subseteq Computers
    /\ st \in [At -> {"none", "mem", "there", "gone"}]
    /\ why \in [At -> {"-", "receipt", "time", "sender"}] /\ said \in [At -> BOOLEAN] /\ late \subseteq Items
    /\ copy \in [At -> {"none", "mem", "disk"}] /\ ph \in [Items -> {"none", "part", "mem", "disk"}]
    /\ files \in [Items -> 0..2] /\ signed \in [Items -> BOOLEAN] /\ dies \in 0..MaxDie
    /\ held \in [At -> BOOLEAN] /\ may \in [At -> BOOLEAN]
    /\ word \in [At -> {"-", "waits", "fetched", "gone", "claims"}] /\ row \in [Items -> {"waits", "done", "over"}]
    /\ bad \subseteq {"read", "after", "told"}

Init ==
    /\ auth = [c \in Computers |-> "live"] /\ away = {}
    /\ st = [p \in At |-> "none"] /\ why = [p \in At |-> "-"]
    /\ said = [p \in At |-> FALSE] /\ late = {} /\ copy = [p \in At |-> "none"]
    /\ ph = [i \in Items |-> "none"] /\ files = [i \in Items |-> 0] /\ signed = [i \in Items |-> FALSE]
    /\ held = [p \in At |-> FALSE] /\ may = [p \in At |-> FALSE]
    /\ word = [p \in At |-> "-"] /\ row = [i \in Items |-> "waits"]
    /\ dies = 0 /\ bad = {}

---------------------------------------------------------------------------
\* The sender and a computer.

\* Put: the item's bytes come in under a good authorisation. The sender goes on
\* to the next computer when one is off, refuses, or gave no last word; and its
\* person may send the same files again, whatever was said of them. An item goes
\* only to one that does with a copy what its sender was told (mutant
\* "copy-at-locked": not looked at). The sender counts on that computer from
\* before the first byte, and what it said of the item before that is void (mutant
\* "stale-word": it is not).
Put(c, i) ==
    /\ c \notin away /\ st[c, i] = "none" /\ i \notin late
    /\ (c \in Keeps) = (i \in Copied) \/ Mutant = "copy-at-locked"
    /\ auth[c] = "live" \/ Mutant = "auth-unread"
    /\ st' = [st EXCEPT ![c, i] = "mem"]
    /\ bad' = IF auth[c] = "live" THEN bad ELSE bad \cup {"after"}
    /\ may' = [may EXCEPT ![c, i] = TRUE]
    /\ word' = IF Mutant = "stale-word" THEN word ELSE [word EXCEPT ![c, i] = "-"]
    /\ row' = [row EXCEPT ![i] = IF @ = "over" THEN "waits" ELSE @]
    /\ UNCHANGED <<auth, away, why, said, late, copy, phone, held, dies>>

\* Sync: they are whole and on disk; the authorisation is read again (mutant
\* "land-unread": it is not).
Sync(c, i) ==
    /\ c \notin away /\ st[c, i] = "mem" /\ (auth[c] = "live" \/ Mutant \in {"land-unread", "auth-unread"})
    /\ st' = [st EXCEPT ![c, i] = "there"]
    /\ bad' = IF auth[c] = "live" THEN bad ELSE bad \cup {"after"}
    /\ UNCHANGED <<auth, away, why, said, late, copy, phone, held, sender, dies>>

\* Drop: a part of an ended sender goes, and one whose sender went away.
Drop(c, i) ==
    /\ c \notin away /\ st[c, i] = "mem" /\ st' = [st EXCEPT ![c, i] = "none"]
    /\ UNCHANGED <<auth, away, why, said, late, copy, phone, held, sender, dies, bad>>

\* Say: the sender is told that it is there (mutant "say-early": before the
\* sync).
Say(c, i) ==
    /\ c \notin away /\ ~said[c, i] /\ st[c, i] \in (IF Mutant = "say-early" THEN {"mem", "there"} ELSE {"there"})
    /\ said' = [said EXCEPT ![c, i] = TRUE]
    /\ UNCHANGED <<auth, away, st, why, late, copy, phone, held, sender, dies, bad>>

\* End: the phone ended the sender there or said no to that computer, its owner
\* ended the phone, or its time is over.
End(c) ==
    /\ c \notin away /\ auth[c] = "live" /\ auth' = [auth EXCEPT ![c] = "ended"]
    /\ UNCHANGED <<away, st, why, said, late, copy, phone, held, sender, dies, bad>>

\* Its phone removed the sender: what waits from it is deleted, once the end is
\* on the disk. The phone takes none of it any more.
Remove(c, i) ==
    /\ c \notin away /\ st[c, i] = "there" /\ copy[c, i] = "none" /\ (auth[c] = "ended" \/ Mutant = "remove-live")
    /\ st' = [st EXCEPT ![c, i] = "gone"] /\ why' = [why EXCEPT ![c, i] = "sender"]
    /\ UNCHANGED <<auth, away, said, late, copy, phone, held, sender, dies, bad>>

\* Late: the item's time is over. Expire: a computer deletes it for that. It
\* does not while a confirmed item's copy is being made. (mutant "early-end":
\* it deletes one whose time is not over, for want of space; mutant
\* "part-holds": a fetch that began holds the item for ever.)
Late(i) ==
    /\ i \notin late /\ late' = late \cup {i}
    /\ UNCHANGED <<auth, away, st, why, said, copy, phone, held, sender, dies, bad>>

Expire(c, i) ==
    /\ c \notin away /\ st[c, i] = "there" /\ copy[c, i] = "none" /\ (i \in late \/ Mutant = "early-end")
    /\ Mutant = "part-holds" => ph[i] = "none"
    /\ st' = [st EXCEPT ![c, i] = "gone"] /\ why' = [why EXCEPT ![c, i] = "time"]
    /\ UNCHANGED <<auth, away, said, late, copy, phone, held, sender, dies, bad>>

---------------------------------------------------------------------------
\* The phone. It asks each computer on its own.

\* Ask: somebody else with a key the computer knows, the sender for one, asks
\* for the item (mutant "any-holder": it gets it).
Ask(c, i) ==
    /\ st[c, i] = "there" /\ Mutant = "any-holder" /\ bad' = bad \cup {"read"}
    /\ UNCHANGED <<computer, sender, phone, dies>>

\* Fetch: bytes come; Whole: the last one did, and the hash and every sealed
\* part hold. A cut leaves the part, and the next session goes on. Another
\* computer has the same bytes.
Fetch(c, i) ==
    /\ c \notin away /\ st[c, i] = "there" /\ ph[i] = "none" /\ ph' = [ph EXCEPT ![i] = "part"]
    /\ UNCHANGED <<computer, sender, files, signed, dies, bad>>

Whole(c, i) ==
    /\ c \notin away /\ st[c, i] = "there" /\ ph[i] = "part" /\ ph' = [ph EXCEPT ![i] = "mem"]
    /\ IF Mutant = "delete-on-sent"
       THEN st' = [st EXCEPT ![c, i] = "gone"] /\ why' = [why EXCEPT ![c, i] = "receipt"]
       ELSE UNCHANGED <<st, why>>
    /\ UNCHANGED <<auth, away, said, late, copy, files, signed, held, sender, dies, bad>>

\* Mutant "other-has-it": the phone takes the item from another computer, and
\* this one deletes it for that. The other may go off before the rest came.
Yield(c, i) ==
    /\ Mutant = "other-has-it" /\ st[c, i] = "there" /\ ph[i] = "part"
    /\ \E d \in Computers \ {c} : st[d, i] = "there"
    /\ st' = [st EXCEPT ![c, i] = "gone"] /\ why' = [why EXCEPT ![c, i] = "receipt"]
    /\ UNCHANGED <<auth, away, said, late, copy, phone, held, sender, dies, bad>>

\* Land: the file and the item's name are on the phone's disk in one step.
Land(i) ==
    /\ ph[i] = "mem" /\ ph' = [ph EXCEPT ![i] = "disk"] /\ files' = [files EXCEPT ![i] = @ + 1]
    /\ UNCHANGED <<computer, sender, signed, dies, bad>>

\* Again: the item is still listed after it landed, since the receipt or its
\* answer was lost, or by another computer that has it too: its name is known, so
\* only the receipt goes (mutant "twice": it lands as another file; mutant
\* "twice-other": what a second computer has does).
Again(c, i) ==
    /\ st[c, i] = "there" /\ ph[i] = "disk" /\ files[i] < 2
    /\ Mutant = "twice" \/ (Mutant = "twice-other" /\ \E d \in Computers \ {c} : why[d, i] = "receipt")
    /\ files' = [files EXCEPT ![i] = @ + 1]
    /\ UNCHANGED <<computer, sender, ph, signed, dies, bad>>

\* Forget: an item that ended while a part of it was here.
Forget(i) ==
    /\ ph[i] = "part" /\ (\E c \in Computers : st[c, i] = "gone") /\ ph' = [ph EXCEPT ![i] = "none"]
    /\ UNCHANGED <<computer, sender, files, signed, dies, bad>>

\* Sign: the receipt, for the whole file on disk (mutants "sign-part",
\* "sign-early").
Sign(i) ==
    /\ ~signed[i]
    /\ ph[i] \in CASE Mutant = "sign-part" -> {"part", "mem", "disk"}
                   [] Mutant = "sign-early" -> {"mem", "disk"}
                   [] OTHER -> {"disk"}
    /\ signed' = [signed EXCEPT ![i] = TRUE]
    /\ UNCHANGED <<computer, sender, ph, files, dies, bad>>

---------------------------------------------------------------------------
\* The receipt at a computer.

\* Confirm: the receipt comes, with the key when a copy is to be kept. With no
\* copy the item is deleted at once.
Confirm(c, i) ==
    /\ c \notin away /\ signed[i] /\ st[c, i] = "there" /\ copy[c, i] = "none"
    /\ IF i \in Copied \/ (Mutant = "copy-at-locked" /\ c \in Keeps)
       THEN copy' = [copy EXCEPT ![c, i] = "mem"] /\ UNCHANGED <<st, why>>
       ELSE /\ st' = [st EXCEPT ![c, i] = "gone"] /\ why' = [why EXCEPT ![c, i] = "receipt"]
            /\ copy' = IF Mutant = "copy-untold" THEN [copy EXCEPT ![c, i] = "disk"] ELSE copy
    /\ held' = [held EXCEPT ![c, i] = @ \/ st'[c, i] = "gone"]
    /\ UNCHANGED <<auth, away, said, late, phone, sender, dies, bad>>

CopySync(c, i) ==
    /\ c \notin away /\ copy[c, i] = "mem" /\ copy' = [copy EXCEPT ![c, i] = "disk"]
    /\ UNCHANGED <<auth, away, st, why, said, late, phone, held, sender, dies, bad>>

\* Swap: the sealed item goes once the copy is on disk (mutant "copy-late":
\* before).
Swap(c, i) ==
    /\ c \notin away /\ st[c, i] = "there" /\ copy[c, i] \in (IF Mutant = "copy-late" THEN {"mem", "disk"} ELSE {"disk"})
    /\ st' = [st EXCEPT ![c, i] = "gone"] /\ why' = [why EXCEPT ![c, i] = "receipt"]
    /\ held' = [held EXCEPT ![c, i] = TRUE]
    /\ UNCHANGED <<auth, away, said, late, copy, phone, sender, dies, bad>>

\* Shed: the receipt goes once the item's time is over (mutant "receipt-early":
\* before).
Shed(c, i) ==
    /\ c \notin away /\ held[c, i] /\ (i \in late \/ Mutant = "receipt-early")
    /\ held' = [held EXCEPT ![c, i] = FALSE]
    /\ UNCHANGED <<auth, away, st, why, said, late, copy, phone, sender, dies, bad>>

---------------------------------------------------------------------------
\* The sender asks what became of its item.

\* Answer: what the computer has of it now. A part is no item, and goes: the
\* answer is one that nothing on its way undoes (mutant "part-stays": it may still
\* become whole). One whose sender was ended hears "gone" too: it is refused.
Says(c, i) ==
    {CASE i \in late -> "gone" [] st[c, i] = "there" -> "waits" [] held[c, i] -> "fetched" [] OTHER -> "gone"}
        \cup (IF auth[c] = "ended" THEN {"gone"} ELSE {})
Answer(c, i) ==
    /\ c \notin away /\ may[c, i] /\ word[c, i] = "-"
    /\ \E w \in Says(c, i) : word' = [word EXCEPT ![c, i] = w]
    /\ st' = IF st[c, i] = "mem" /\ Mutant # "part-stays" THEN [st EXCEPT ![c, i] = "none"] ELSE st
    /\ UNCHANGED <<auth, away, why, said, late, copy, phone, held, may, row, dies, bad>>

\* Claim: a computer that lies says "fetched", with no receipt of the phone for
\* this item.
Claim(c, i) ==
    /\ c \notin away /\ may[c, i] /\ word[c, i] = "-" /\ word' = [word EXCEPT ![c, i] = "claims"]
    /\ UNCHANGED <<computer, phone, may, row, dies, bad>>

\* Hear: the sender takes the answer. Only a good receipt is "done" (mutant
\* "done-unsigned": the word is); "gone" ends it once no other computer may have
\* it (mutant "one-gone": at once).
Hear(c, i) ==
    /\ word[c, i] # "-" /\ word' = [word EXCEPT ![c, i] = "-"]
    /\ may' = IF word[c, i] = "gone" THEN [may EXCEPT ![c, i] = FALSE] ELSE may
    /\ row' = [row EXCEPT ![i] =
         CASE word[c, i] = "fetched" \/ (word[c, i] = "claims" /\ Mutant = "done-unsigned") -> "done"
           [] word[c, i] = "gone" /\ @ = "waits" /\ (Mutant = "one-gone" \/ \A d \in Computers : ~may'[d, i]) -> "over"
           [] OTHER -> @]
    /\ UNCHANGED <<computer, phone, dies, bad>>

\* AskOther: another sender asks for the item (mutant "other-answered": it hears
\* what became of it; else "gone", as for an item that never was).
AskOther(c, i) ==
    /\ st[c, i] # "none" /\ Mutant = "other-answered" /\ bad' = bad \cup {"told"}
    /\ UNCHANGED <<computer, phone, sender, dies>>

---------------------------------------------------------------------------
\* Crashes: what was not synced is lost. A receipt that was signed may still
\* arrive; the phone signs it again when the item is still listed.
Lost(c) ==
    /\ st' = [p \in At |-> IF p[1] = c /\ st[p] = "mem" THEN "none" ELSE st[p]]
    /\ copy' = [p \in At |-> IF p[1] = c /\ copy[p] = "mem" THEN "none" ELSE copy[p]]
    /\ UNCHANGED <<auth, why, said, late, phone, held, sender, bad>>

ComputerDies(c) == dies < MaxDie /\ dies' = dies + 1 /\ c \notin away /\ Lost(c) /\ UNCHANGED away
\* Off: it goes off, as a crash, and stays off as long as it likes.
Off(c) == dies < MaxDie /\ dies' = dies + 1 /\ c \notin away /\ Lost(c) /\ away' = away \cup {c}
On(c) == c \in away /\ away' = away \ {c} /\ UNCHANGED <<auth, st, why, said, late, copy, phone, held, sender, dies, bad>>

PhoneDies ==
    /\ dies < MaxDie /\ dies' = dies + 1
    /\ ph' = [i \in Items |-> IF ph[i] \in {"part", "mem"} THEN "none" ELSE ph[i]]
    /\ UNCHANGED <<computer, sender, files, signed, bad>>

Next ==
    \/ PhoneDies
    \/ \E i \in Items : (Late(i) \/ Land(i) \/ Forget(i) \/ Sign(i))
    \/ \E c \in Computers : (End(c) \/ ComputerDies(c) \/ Off(c) \/ On(c))
    \/ \E c \in Computers, i \in Items :
        \/ Put(c, i) \/ Sync(c, i) \/ Drop(c, i) \/ Say(c, i) \/ Expire(c, i) \/ Remove(c, i)
        \/ Ask(c, i) \/ Fetch(c, i) \/ Whole(c, i) \/ Yield(c, i) \/ Again(c, i)
        \/ Confirm(c, i) \/ CopySync(c, i) \/ Swap(c, i) \/ Shed(c, i)
        \/ Answer(c, i) \/ Claim(c, i) \/ Hear(c, i) \/ AskOther(c, i)

\* Fair: the clock, a computer's sweep and its own steps, and that one which is
\* off comes back. The phone may stay closed for ever.
Spec ==
    /\ Init /\ [][Next]_vars
    /\ \A i \in Items : WF_vars(Late(i))
    /\ \A c \in Computers : WF_vars(On(c))
    /\ \A p \in At : WF_vars(Expire(p[1], p[2])) /\ WF_vars(CopySync(p[1], p[2])) /\ WF_vars(Swap(p[1], p[2]))

---------------------------------------------------------------------------
\* OnlyAddressee: nobody but the phone is handed an item.
OnlyAddressee == "read" \notin bad
\* NoneAfterEnd: no item comes in from a sender that was ended or whose time is over.
NoneAfterEnd == "after" \notin bad
\* DeletedAsSaid: an item goes on the receipt of a phone that has the whole
\* file on its disk, or when its time is over, and for nothing else.
DeletedAsSaid == \A c \in Computers, i \in Items : st[c, i] = "gone" =>
    \/ why[c, i] = "receipt" /\ signed[i] /\ ph[i] = "disk"
    \/ why[c, i] = "time" /\ i \in late
    \/ why[c, i] = "sender" /\ auth[c] = "ended"
\* ConfirmedStays: what the phone confirmed is on its disk, over any crash.
ConfirmedStays == \A i \in Items : signed[i] => ph[i] = "disk"
\* SaidStays: what the sender was told is there, is there until it ends.
SaidStays == \A p \in At : said[p] => st[p] \in {"there", "gone"}
\* CopyAsTold: a readable copy is made only of a released item whose sender
\* was told so, and then the sealed one goes only once the copy is on disk.
CopyAsTold == \A c \in Computers, i \in Items :
    /\ copy[c, i] # "none" => i \in Copied /\ signed[i]
    /\ (i \in Copied /\ why[c, i] = "receipt") => copy[c, i] = "disk"
\* Once: however often it is fetched, and from however many, the person has one file.
Once == \A i \in Items : files[i] <= 1
\* DoneByPhone: the sender reads "done" only when the phone has the whole file on
\* its disk and signed that.
DoneByPhone == \A i \in Items : row[i] = "done" => signed[i] /\ ph[i] = "disk"
\* OverIsOver: it reads "no longer waiting" only when the phone can fetch the item
\* from no computer any more, or its sender was ended there.
OverIsOver == \A c \in Computers, i \in Items : row[i] = "over" /\ st[c, i] = "there" => i \in late \/ auth[c] = "ended"
\* ReceiptStays: a computer that deleted an item on the receipt has that one until
\* the item's time is over.
ReceiptStays == \A c \in Computers, i \in Items : why[c, i] = "receipt" /\ i \notin late => held[c, i]
\* OwnOnly: no sender hears of another one's item.
OwnOnly == "told" \notin bad
\* Ends: an item that is there ends, also when the phone never comes.
Ends == \A p \in At : (st[p] = "there") ~> (st[p] = "gone")

\* Witnesses (each must be violated).
Gone(i, w) == \E c \in Computers : why[c, i] = w
WitnessCollected == ~(\E i \in Items \ Copied : Gone(i, "receipt"))
WitnessKept == ~(\E i \in Copied : Gone(i, "receipt"))
WitnessNeverFetched == ~(\E i \in Items : Gone(i, "time") /\ ph[i] = "none" /\ files[i] = 0)
WitnessEndedUnderFetch == ~(\E i \in Items : Gone(i, "time") /\ ph[i] = "part")
WitnessTimeBeatsReceipt == ~(\E i \in Items : Gone(i, "time") /\ signed[i])
WitnessCopyAfterCrash == ~(\E i \in Copied : Gone(i, "receipt") /\ dies = MaxDie)
WitnessRemoved == ~(\E p \in At : why[p] = "sender" /\ said[p])
WitnessWaitsAfterEnd == ~(\E c \in Computers, i \in Items : auth[c] = "ended" /\ why[c, i] = "receipt")
\* The last word was lost: two had it, and the one receipt ends it at both.
WitnessBothEnd == ~(\E i \in Items : Cardinality({c \in Computers : why[c, i] = "receipt"}) = 2)
\* One is off with the item, and the phone has it from the other.
WitnessOneIsOff == ~(\E c \in away, i \in Items : st[c, i] = "there" /\ Gone(i, "receipt"))
\* The sender hears of the receipt after the item went, and with the other
\* computer off; and that nothing waits any more, which nobody fetched.
WitnessDone == ~(\E i \in Items : row[i] = "done" /\ \A c \in Computers : st[c, i] # "there")
WitnessDoneOneIsOff == ~(\E c \in away, i \in Items : row[i] = "done" /\ st[c, i] = "there")
WitnessOver == ~(\E i \in Items : row[i] = "over" /\ i \notin late /\ \E c \in Computers : said[c, i])
=============================================================================

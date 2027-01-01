------------------------------ MODULE PlusLend ------------------------------
(***************************************************************************)
(* A Plus pass lent for one transfer between paired devices. The device    *)
(* that receives opens the share (send/spec/OwnInbox.tla Asked), so the    *)
(* sender's pass has to reach it: the sender asks for a share, and only    *)
(* when the free plan refused it asks again with one pass, inside the      *)
(* pairing's encrypted session. The receiver opens the share with it, and  *)
(* never writes it down. The sender says over the share whether the        *)
(* transfer used the pass up, and the receiver passes that on to its relay *)
(* before the share ends. What relays and issuer do with a pass is         *)
(* PlusPass.tla's: a pass opens one share id for good, so a share that the *)
(* sender opens later with a pass it took back is a retry of the lent one. *)
(* With no pass of the sender's, the receiver's own pays when the sender   *)
(* is the same person's device, as the pairing says; a link never does.    *)
(* A rogue receiver keeps the pass, or opens a share of its own with it.   *)
(* Files for a phone that is closed go to its person's computer            *)
(* (send/spec/PhoneBuffer.tla), by the same rules: that computer is the    *)
(* receiver here, the files are one sealed item (Units = 1), and "own"     *)
(* asks whose device the sender is, not the phone. The answer to a         *)
(* transfer that is there may be lost, and the same files may be sent once *)
(* more after they arrived: either way they are paid for once at most.     *)
(* The phone fetches them from that computer later: a transfer of its own. *)
(* The computer still opens the share, so the phone is the one that lends  *)
(* ("sender" here), and the computer's own pass never pays, whoever sent   *)
(* the files. The phone alone knows that they arrived: which pass they     *)
(* came by last is noted beside them before a byte comes, and is settled   *)
(* once they are in place, also by the app that starts after one that died *)
(* between the two.                                                        *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Mine,    \* the sender's passes
          Units,   \* the transfer, in files that arrive complete
          Turns,   \* cuts, deaths of the sender's app and changes of the network
          Mutant   \* "none", or a bug put back

None == "none"
Theirs == "theirs"            \* the receiver's own pass
Passes == Mine \cup {Theirs}

VARIABLES
    knows,   \* the receiver's version knows the second question
    fetch,   \* it is a phone's fetch of what waits at its computer
    due,     \* a fetch: the pass its last bytes came by, noted on the phone's disk
    own,     \* the pairing says: the same person's device
    rogue,   \* the receiver keeps or uses what it was lent
    free,    \* the relay carries the transfer with no pass
    held,    \* the passes their owners hold, in use or not
    for,     \* the sender's pass noted for this transfer, None
    lent,    \* the passes the receiver was given
    ph,      \* the sender: "ask", "refused", "again", "share", "done", "end", "dead"
    share,   \* the pass of the live share, "free", or None
    got,     \* the units that arrived complete
    byrelay, \* the last of them came by the relay
    spent,   \* the passes ended at the issuer
    stolen,  \* those that a rogue receiver ended
    need,    \* ghost: the free plan refused before each pass was given
    over,    \* the sender knows that the transfer arrived, and settled it
    paid,    \* ghost: the passes that this transfer used up
    turns

vars == <<knows, fetch, due, own, rogue, free, held, for, lent, ph, share, got, byrelay, spent, stolen, need, over, paid, turns>>

TypeOK ==
    /\ knows \in BOOLEAN /\ own \in BOOLEAN /\ rogue \in BOOLEAN /\ free \in BOOLEAN
    /\ held \subseteq Passes /\ for \in Mine \cup {None} /\ lent \subseteq Mine
    /\ ph \in {"ask", "refused", "again", "share", "settled", "done", "end", "dead"}
    /\ share \in Passes \cup {"free", None} /\ got \in 0..Units /\ byrelay \in BOOLEAN
    /\ spent \subseteq Passes /\ stolen \subseteq Mine /\ need \in BOOLEAN /\ turns \in 0..Turns
    /\ fetch \in BOOLEAN /\ due \in Passes \cup {None}
    /\ over \in BOOLEAN /\ paid \in 0..Cardinality(Passes)

Init ==
    /\ knows \in BOOLEAN /\ own \in BOOLEAN /\ rogue \in BOOLEAN /\ free \in BOOLEAN
    /\ held \in SUBSET Passes /\ for = None /\ lent = {}
    /\ ph = "ask" /\ share = None /\ got = 0 /\ byrelay = FALSE
    /\ spent = {} /\ stolen = {} /\ need = TRUE /\ turns = 0
    /\ over = FALSE /\ paid = 0
    /\ fetch \in BOOLEAN /\ due = None

\* The first question names no pass: a share of the free plan, or its refusal.
\* A receiver from before the second question says no more ("end": the free
\* limit, in words).
Ask ==
    /\ ph = "ask"
    /\ \/ for # None /\ ph' = "refused" /\ UNCHANGED share \* lent in this run before: that pass at once
       \/ free /\ ph' = "share" /\ share' = "free"
       \/ ~free /\ ph' = (IF knows THEN "refused" ELSE "end") /\ UNCHANGED share
    /\ UNCHANGED <<knows, fetch, due, own, rogue, free, held, for, lent, got, byrelay, spent, stolen, need, over, paid, turns>>

\* The second question, with one pass: the one of this transfer, else any.
\* It stays noted in the sender's store, so an app that dies has it.
Lend(p) ==
    /\ ph = "refused" \/ (Mutant = "lend-first" /\ ph = "ask")
    /\ p \in Mine \cap held
    /\ for \in {None, p} \/ Mutant = "another-pass"
    /\ for' = p /\ lent' = lent \cup {p} /\ ph' = "again"
    /\ need' = (need /\ (ph = "refused"))
    /\ held' = IF Mutant = "gives-away" THEN held \ {p} ELSE held
    /\ UNCHANGED <<knows, fetch, due, own, rogue, free, share, got, byrelay, spent, stolen, over, paid, turns>>

\* The second question with none.
Bare ==
    /\ ph = "refused" /\ Mine \cap held = {}
    /\ ph' = "again" /\ for' = None
    /\ UNCHANGED <<knows, fetch, due, own, rogue, free, held, lent, share, got, byrelay, spent, stolen, need, over, paid, turns>>

\* The receiver opens the share: with the lent pass, else with its own when
\* the sender is its person's device and this is no fetch, else not at all. The issuer refuses a
\* pass that ended.
Open ==
    /\ ph = "again" /\ share = None
    /\ LET p == IF for # None /\ Mutant # "own-first" THEN for
                ELSE IF Theirs \in held /\ (own \/ Mutant = "stranger-pays")
                        /\ (~fetch \/ Mutant = "computer-pays") THEN Theirs
                ELSE for
       IN IF p = None \/ p \in spent THEN ph' = "end" /\ UNCHANGED share
          ELSE ph' = "share" /\ share' = p
    /\ UNCHANGED <<knows, fetch, due, own, rogue, free, held, for, lent, got, byrelay, spent, stolen, need, over, paid, turns>>

\* A rogue receiver never opens (the sender gives up), or uses the pass up
\* with a share of its own.
GiveUp ==
    /\ ph = "again" /\ rogue /\ ph' = "end"
    /\ UNCHANGED <<knows, fetch, due, own, rogue, free, held, for, lent, share, got, byrelay, spent, stolen, need, over, paid, turns>>
Steal(p) ==
    /\ rogue /\ p \in lent \ spent /\ share # p
    /\ spent' = spent \cup {p} /\ stolen' = stolen \cup {p}
    /\ UNCHANGED <<knows, fetch, due, own, rogue, free, held, for, lent, ph, share, got, byrelay, need, over, paid, turns>>

Carry(r) ==
    /\ got < Units /\ (r => share # None) /\ ph \in {"ask", "refused", "again", "share"}
    /\ r => ph = "share"
    /\ got' = got + 1 /\ byrelay' = r
    /\ due' = IF fetch /\ r /\ share \in Passes THEN share ELSE None
    /\ UNCHANGED <<knows, fetch, own, rogue, free, held, for, lent, ph, share, spent, stolen, need, over, paid, turns>>

\* Every file arrived: the sender knows by which way it ended, drops the pass
\* a relayed one used, and says so over the share, which the relay's end of
\* the share takes to the issuer. A direct one's pass is as it was.
Finish ==
    /\ ~fetch /\ got = Units /\ ph \in {"ask", "refused", "again", "share"} /\ ph' = "done"
    /\ LET used == share \in Passes /\ (byrelay \/ Mutant = "direct-counts") /\ (~over \/ Mutant = "counts-again") IN
       /\ spent' = IF used THEN spent \cup {share} ELSE spent
       /\ held' = IF used THEN held \ {share} ELSE held
       /\ paid' = IF used THEN paid + 1 ELSE paid
    /\ share' = None /\ for' = None /\ over' = TRUE
    /\ UNCHANGED <<knows, fetch, due, own, rogue, free, lent, got, byrelay, stolen, need, turns>>

\* A fetch whose files are in place drops the pass that is due, if it still has
\* that one, and then the note of it. An app that dies between the two finds
\* the note and no such pass (mutant: it takes the next one for it).
Settle ==
    /\ fetch /\ got = Units /\ ph \in {"ask", "refused", "again", "share"} /\ ph' = "settled"
    /\ LET pays == IF due = None THEN {}
                   ELSE IF Mutant = "settles-again" /\ due \notin held /\ Mine \cap held # {}
                        THEN {CHOOSE p \in Mine \cap held : TRUE}
                   ELSE {due} \cap held
       IN /\ spent' = spent \cup pays /\ held' = held \ pays /\ paid' = paid + Cardinality(pays)
          /\ stolen' = stolen \ pays \* one that a thief ended too: this transfer had its use of it
    /\ share' = None /\ for' = None /\ over' = TRUE
    /\ UNCHANGED <<knows, fetch, due, own, rogue, free, lent, got, byrelay, need, turns>>
Clear ==
    /\ ph = "settled" /\ ph' = "done" /\ due' = None
    /\ UNCHANGED <<knows, fetch, own, rogue, free, held, for, lent, share, got, byrelay, spent, stolen, need, over, paid, turns>>

\* The share ends before the files are there: its pass is released, unless
\* the receiver took the end of a share for the end of its transfer.
Cut ==
    /\ ph = "share" /\ turns < Turns /\ turns' = turns + 1
    /\ ph' = "ask" /\ share' = None
    /\ IF Mutant = "cut-counts" /\ share \in Passes
       THEN spent' = spent \cup {share} /\ held' = held \ {share}
       ELSE UNCHANGED <<spent, held>>
    /\ UNCHANGED <<knows, fetch, due, own, rogue, free, for, lent, got, byrelay, stolen, need, over, paid>>

\* The sender's app dies: its store is on disk (mutant: a pass it lent is
\* only in memory), the share ends with its peer.
Die ==
    /\ ph \in {"ask", "refused", "again", "share", "settled"} /\ turns < Turns /\ turns' = turns + 1
    /\ ph' = "dead" /\ share' = None
    /\ held' = IF Mutant = "lent-in-memory" /\ for # None THEN held \ {for} ELSE held
    /\ UNCHANGED <<knows, fetch, due, own, rogue, free, for, lent, got, byrelay, spent, stolen, need, over, paid>>
\* Opened again, or the person sends the same files again.
Again ==
    /\ ph \in {"dead", "end"} /\ turns < Turns /\ turns' = turns + 1 /\ ph' = "ask"
    /\ for' = IF Mutant = "forgets-which" THEN None ELSE for
    /\ lent' = IF over /\ fetch THEN {} ELSE lent \* a fetch that was settled, as SendAgain
    /\ UNCHANGED <<knows, fetch, due, own, rogue, free, held, share, got, byrelay, spent, stolen, need, over, paid>>

\* The person sends the same files once more after they arrived: they are
\* there, no byte goes, and a pass that opened a share to hear so comes back.
\* Of a fetch: the computer did not hear that the phone has them, and lists them.
\* What was lent before is settled: OnePass is a send's.
SendAgain ==
    /\ ph = "done" /\ turns < Turns /\ turns' = turns + 1 /\ ph' = "ask"
    /\ lent' = {}
    /\ UNCHANGED <<knows, fetch, due, own, rogue, free, held, for, share, got, byrelay, spent, stolen, need, over, paid>>

\* The network's free limit of the day is used up, or is a new one.
Limit ==
    /\ turns < Turns /\ turns' = turns + 1 /\ free' = ~free
    /\ UNCHANGED <<knows, fetch, due, own, rogue, held, for, lent, ph, share, got, byrelay, spent, stolen, need, over, paid>>

Next ==
    \/ Ask \/ Bare \/ Open \/ GiveUp \/ Finish \/ Settle \/ Clear \/ Cut \/ Die \/ Again \/ SendAgain \/ Limit
    \/ \E p \in Mine : Lend(p) \/ Steal(p)
    \/ \E r \in BOOLEAN : Carry(r)

Spec == Init /\ [][Next]_vars

\* However often it asks, fails and starts again, a transfer has one of the
\* sender's passes at most out: a receiver that keeps it costs that one.
OnePass == Cardinality(lent) <= 1
\* A pass leaves the sender only after the free plan refused.
OnlyNeeded == need
\* No pass ends but by a transfer that finished by the relay, or by a thief.
CountedOnlyArrived == spent \ stolen # {} => over /\ byrelay
\* A transfer is paid for once, however often its files are sent.
PaidOnce == paid <= 1
\* The owner has every pass that did not end so: nothing is to be fetched back.
Kept == \A p \in lent : p \in held \/ p \in spent \ stolen
\* The receiver's own pass pays for its own person's device alone, only where
\* the sender had none, and never for a phone's fetch.
OwnPays == Theirs \in spent \/ share = Theirs => own /\ lent = {} /\ ~fetch
\* A receiver from before this never sees a pass.
OldSeesNone == ~knows => lent = {}

WitnessLent == ~(ph = "done" /\ spent \ stolen \in SUBSET Mine \ {{}})
WitnessOwn == Theirs \notin spent
WitnessBack == ~(ph = "done" /\ lent # {} /\ spent = {})
WitnessResumed == ~(ph = "done" /\ lent # {} /\ turns = Turns /\ spent \ stolen # {})
WitnessStolen == stolen = {}
\* Every file was there before the share that a retry heard so over.
WitnessLostAnswer == ~(ph = "share" /\ got = Units /\ share \in Mine /\ turns > 0)
WitnessFetched == ~(fetch /\ ph = "done" /\ paid = 1)
\* The app died after the pass was dropped and before its note was.
WitnessSettledLate == ~(fetch /\ ph = "share" /\ due # None /\ paid = 1)
WitnessSentAgain == ~(ph = "share" /\ over /\ share \in Mine /\ paid = 1)
=============================================================================

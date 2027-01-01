--------------------------- MODULE InboxLink ---------------------------
\* Copyright 2026 nfltr
\* SPDX-License-Identifier: Apache-2.0
\*
\* The link an inbox makes for what it received (spec/README.md
\* "InboxLink.tla"): the steps from the files in place to the answer that
\* carries the link, with the receiving process ended at any step, the list
\* deleted by hand, and the link ended or expired. Two transfers, one after
\* the other: 1 asked for a link, 2 did not. An item's number is its place
\* in the list, so a transfer that was not listed leaves its number to the
\* next one. The link of 1 may be for one device (once): two devices want it,
\* and the first that accepts claims it with a key it made itself.

EXTENDS Naturals, FiniteSets

CONSTANTS MaxDie, \* ends of the receiving process
          Mutant  \* "none", or the planted failure (README "Mutants")

VARIABLES step,   \* the transfer under way: "land" | "kept" | "listed" | "linked" | "told" | "over"
          cur,    \* which: 1 or 2
          num,    \* its number (0: none yet)
          listed, \* how many numbers the list gave
          item,   \* number -> the transfer its item file names (0: none)
          link,   \* number -> "none" | "live" | "ended"
          late,   \* the live links' time is over
          served, \* number -> what the process does at the link's address (memory):
                  \* "no" | "files" | "word" (it says that the link is over)
          told,   \* the sender of 1 was given a link
          gave,   \* the transfers whose files a download got
          wrong,  \* a download began after the link's end
          false,  \* a link that was good was said to be over
          dies, lost,
          once,     \* the link of 1 is for one device
          claim,    \* its claim's file: the device whose key it names (0: none)
          sess,     \* device -> "none" | "asked" | "again" (not its first try) | "free" | "fed"
          owner,    \* the first device admitted (0: none)
          accepted, \* the devices whose person accepted
          had,      \* the devices that got bytes
          barred    \* the first one was turned away from a link that is not over

dev == <<once, claim, sess, owner, accepted, had, barred>>
vars == <<step, cur, num, listed, item, link, late, served, told, gave, wrong, false, dies, lost, dev>>

Nums == 1..2
Devices == 1..2
Asked(t) == t = 1

TypeOK ==
    /\ step \in {"land", "kept", "listed", "linked", "told", "over"}
    /\ cur \in 1..2 /\ num \in 0..2 /\ listed \in 0..2
    /\ item \in [Nums -> 0..2] /\ link \in [Nums -> {"none", "live", "ended"}]
    /\ late \in BOOLEAN /\ served \in [Nums -> {"no", "files", "word"}] /\ told \in BOOLEAN
    /\ gave \subseteq 1..2 /\ wrong \in BOOLEAN /\ false \in BOOLEAN /\ dies \in 0..MaxDie /\ lost \in BOOLEAN
    /\ once \in BOOLEAN /\ claim \in 0..2 /\ sess \in [Devices -> {"none", "asked", "again", "free", "fed"}]
    /\ owner \in 0..2 /\ accepted \subseteq Devices /\ had \subseteq Devices /\ barred \in BOOLEAN

Init ==
    /\ step = "land" /\ cur = 1 /\ num = 0 /\ listed = 0
    /\ item = [n \in Nums |-> 0] /\ link = [n \in Nums |-> "none"]
    /\ late = FALSE /\ served = [n \in Nums |-> "no"] /\ told = FALSE
    /\ gave = {} /\ wrong = FALSE /\ false = FALSE /\ dies = 0 /\ lost = FALSE
    /\ once \in BOOLEAN /\ claim = 0 /\ sess = [d \in Devices |-> "none"] /\ owner = 0
    /\ accepted = {} /\ had = {} /\ barred = FALSE

\* Keep: the files are in place; what an earlier item of this number left is
\* removed and the item's file is written (mutant "stale-link": a link file
\* that is there stays).
Keep ==
    /\ step = "land"
    /\ num' = listed + 1
    /\ link' = IF Mutant = "stale-link" THEN link ELSE [link EXCEPT ![num'] = "none"]
    /\ item' = [item EXCEPT ![num'] = cur]
    /\ step' = "kept"
    /\ claim' = (IF num' = 1 THEN 0 ELSE claim)
    /\ UNCHANGED <<cur, listed, late, served, told, gave, wrong, false, dies, lost, once, sess, owner, accepted, had, barred>>

List ==
    /\ step = "kept"
    /\ listed' = num /\ step' = "listed"
    /\ UNCHANGED <<cur, num, item, link, late, served, told, gave, wrong, false, dies, lost, dev>>

\* Link: only for the transfer that asked (mutant "links-all").
Link ==
    /\ step = "listed" /\ (Asked(cur) \/ Mutant = "links-all")
    /\ link' = [link EXCEPT ![num] = "live"] /\ step' = "linked"
    /\ UNCHANGED <<cur, num, listed, item, late, served, told, gave, wrong, false, dies, lost, dev>>

\* Serve: the process serves each link it finds, after a restart too, while
\* it has not ended (mutant "serves-ended": whatever the file says, as one
\* that kept the key and only a mark in memory would).
Serve(n) ==
    /\ served[n] # "files"
    /\ IF Mutant = "serves-ended" THEN link[n] # "none" ELSE link[n] = "live" /\ ~late
    /\ served' = [served EXCEPT ![n] = "files"]
    /\ UNCHANGED <<step, cur, num, listed, item, link, late, told, gave, wrong, false, dies, lost, dev>>

\* Answer: at the address of a link that is over the process says so, and has
\* no file there, after a restart too (mutant "end-forgets": the end removes
\* the key, so nobody answers and the link reads like a machine that is off;
\* mutant "word-unread": the link's file is not read first).
Overdue(n) == link[n] = "ended" \/ (link[n] = "live" /\ late)
Answer(n) ==
    /\ served[n] = "no" /\ Mutant # "end-forgets"
    /\ Overdue(n) \/ (Mutant = "word-unread" /\ link[n] = "live")
    /\ served' = [served EXCEPT ![n] = "word"]
    /\ UNCHANGED <<step, cur, num, listed, item, link, late, told, gave, wrong, false, dies, lost, dev>>

\* Hear: somebody opens a link and is told that it is over.
Hear(n) ==
    /\ served[n] = "word" /\ link[n] # "none"
    /\ false' = (false \/ ~Overdue(n))
    /\ UNCHANGED <<step, cur, num, listed, item, link, late, served, told, gave, wrong, dies, lost, dev>>

\* Tell: the answer goes once the relay serves the link (mutant
\* "told-unserved": as soon as it is kept), or, for the transfer that did
\* not ask, once it is listed. A link ended meanwhile is told as an error.
Tell ==
    /\ \/ step = "linked" /\ (served[num] = "files" \/ Mutant = "told-unserved") /\ link[num] = "live" /\ told' = TRUE
       \/ step = "linked" /\ (link[num] # "live" \/ late) /\ UNCHANGED told
       \/ step = "listed" /\ ~Asked(cur) /\ UNCHANGED told
    /\ step' = "told"
    /\ UNCHANGED <<cur, num, listed, item, link, late, served, gave, wrong, false, dies, lost, dev>>

NextOne ==
    /\ step = "told"
    /\ IF cur = 1 THEN cur' = 2 /\ step' = "land" ELSE step' = "over" /\ UNCHANGED cur
    /\ num' = 0
    /\ UNCHANGED <<listed, item, link, late, served, told, gave, wrong, false, dies, lost, dev>>

\* Get: a download starts: the link's file is read again at each start
\* (mutant "open-unchecked": what is served is given).
Get(n) ==
    /\ served[n] = "files" /\ ~(once /\ n = 1)
    /\ (link[n] = "live" /\ ~late) \/ Mutant \in {"open-unchecked", "serves-ended"}
    /\ gave' = gave \cup {item[n]}
    /\ wrong' = (wrong \/ link[n] # "live" \/ late)
    /\ UNCHANGED <<step, cur, num, listed, item, link, late, served, told, false, dies, lost, dev>>

\* A link for one device (item 1's, once). Look: who only opens it, or a
\* messenger's preview, claims nothing (mutant "look-claims"). (Mutant
\* "claim-late" writes here the claim of a device that got bytes already.)
Look(d) ==
    /\ once /\ served[1] = "files"
    /\ claim' = IF claim = 0 /\ (Mutant = "look-claims" \/ (Mutant = "claim-late" /\ sess[d] = "fed")) THEN d ELSE claim
    /\ UNCHANGED <<step, cur, num, listed, item, link, late, served, told, gave, wrong, false, dies, lost, once, sess, owner, accepted, had, barred>>

\* Accept: device d's person accepts, or its receive goes on: a session that
\* names d's key, the same at each try (mutant "new-key": one made anew).
Accept(d) ==
    /\ once /\ served[1] = "files" /\ sess[d] = "none"
    /\ sess' = [sess EXCEPT ![d] = IF d \in accepted THEN "again" ELSE "asked"]
    /\ accepted' = accepted \cup {d}
    /\ UNCHANGED <<step, cur, num, listed, item, link, late, served, told, gave, wrong, false, dies, lost, once, claim, owner, had, barred>>

\* Admit: the machine reads the claim's file and, when there is none, writes
\* it whole before a byte goes, one session at a time (mutant "claim-race":
\* two sessions read, then both write; mutant "claim-late": the bytes go
\* first).
Good1 == served[1] = "files" /\ link[1] = "live" /\ ~late
Feed(d) == /\ sess' = [sess EXCEPT ![d] = "fed"] /\ had' = had \cup {d} /\ gave' = gave \cup {item[1]}
           /\ owner' = IF owner = 0 THEN d ELSE owner
Admit(d) ==
    /\ once /\ sess[d] \in {"asked", "again", "free"} /\ Good1
    /\ \/ /\ claim = 0 /\ Mutant = "claim-race" /\ sess[d] # "free"
          /\ sess' = [sess EXCEPT ![d] = "free"] /\ UNCHANGED <<claim, had, gave, owner, barred>>
       \/ /\ sess[d] = "free" \/ (claim = 0 /\ Mutant # "claim-race")
          /\ Feed(d) /\ claim' = (IF Mutant = "claim-late" THEN 0 ELSE d) /\ UNCHANGED barred
       \/ /\ sess[d] # "free" /\ claim = d /\ (Mutant # "new-key" \/ sess[d] = "asked")
          /\ Feed(d) /\ UNCHANGED <<claim, barred>>
       \/ /\ sess[d] # "free" /\ claim # 0 /\ (claim # d \/ (Mutant = "new-key" /\ sess[d] = "again"))
          /\ sess' = [sess EXCEPT ![d] = "none"] /\ barred' = (barred \/ owner = d)
          /\ UNCHANGED <<claim, had, gave, owner>>
    /\ UNCHANGED <<step, cur, num, listed, item, link, late, served, told, wrong, false, dies, lost, once, accepted>>

\* Cut: a session ends anywhere: a lost connection, a lost answer, a page
\* that was reloaded.
Cut(d) ==
    /\ sess[d] # "none" /\ sess' = [sess EXCEPT ![d] = "none"]
    /\ UNCHANGED <<step, cur, num, listed, item, link, late, served, told, gave, wrong, false, dies, lost, once, claim, owner, accepted, had, barred>>

\* Finish: its download is whole, and the link is over.
Finish(d) ==
    /\ sess[d] = "fed" /\ link[1] = "live"
    /\ sess' = [sess EXCEPT ![d] = "none"] /\ link' = [link EXCEPT ![1] = "ended"]
    /\ UNCHANGED <<step, cur, num, listed, item, late, served, told, gave, wrong, false, dies, lost, once, claim, owner, accepted, had, barred>>

End(n) ==
    /\ link[n] = "live"
    /\ link' = [link EXCEPT ![n] = "ended"]
    /\ UNCHANGED <<step, cur, num, listed, item, late, served, told, gave, wrong, false, dies, lost, dev>>

Expire ==
    /\ ~late /\ late' = TRUE
    /\ UNCHANGED <<step, cur, num, listed, item, link, served, told, gave, wrong, false, dies, lost, dev>>

\* Scan: the process sees that a link is over, or gone, and ends what it does
\* at its address.
Scan(n) ==
    /\ \/ served[n] = "files" /\ (link[n] # "live" \/ late)
       \/ served[n] = "word" /\ ~Overdue(n)
    /\ served' = [served EXCEPT ![n] = "no"]
    /\ UNCHANGED <<step, cur, num, listed, item, link, late, told, gave, wrong, false, dies, lost, dev>>

\* Die: the process ends and starts again: the transfer under way is over for
\* its sender, what is on disk stays (mutant "claim-in-memory": the claim is
\* not on disk).
Die ==
    /\ dies < MaxDie /\ dies' = dies + 1
    /\ served' = [n \in Nums |-> "no"]
    /\ IF step \in {"told", "over"} THEN UNCHANGED <<step, num>> ELSE step' = "told" /\ num' = num
    /\ sess' = [d \in Devices |-> "none"]
    /\ claim' = IF Mutant = "claim-in-memory" THEN 0 ELSE claim
    /\ UNCHANGED <<cur, listed, item, link, late, told, gave, wrong, false, lost, once, owner, accepted, had, barred>>

\* Lose: somebody deletes the list; numbers start again.
Lose ==
    /\ ~lost /\ step = "told" /\ cur = 1 /\ lost' = TRUE /\ listed' = 0
    /\ UNCHANGED <<step, cur, num, item, link, late, served, told, gave, wrong, false, dies, dev>>

Over == step = "over" /\ UNCHANGED vars

Next == Keep \/ List \/ Link \/ Tell \/ NextOne \/ Expire \/ Die \/ Lose \/ Over
        \/ \E n \in Nums : Serve(n) \/ Answer(n) \/ Hear(n) \/ Get(n) \/ End(n) \/ Scan(n)
        \/ \E d \in Devices : Look(d) \/ Accept(d) \/ Admit(d) \/ Cut(d) \/ Finish(d)

Spec == Init /\ [][Next]_vars /\ WF_vars(Keep) /\ WF_vars(List) /\ WF_vars(Link)
        /\ WF_vars(Tell) /\ WF_vars(NextOne) /\ \A n \in Nums : WF_vars(Serve(n)) /\ WF_vars(Answer(n)) /\ WF_vars(Scan(n))

\* OnlyAsked: no download ever gets files whose sender asked for no link.
OnlyAsked == gave \subseteq {1}
\* EndIsEnd: no download starts once the link ended or expired, whatever
\* restarted since.
EndIsEnd == ~wrong
\* ToldWorks: a sender is given a link only once it was served, so a
\* download works from then on.
ToldWorks == [][told' /\ ~told => served[num] = "files"]_vars
\* Answered: both senders get their answer, or their process ended.
Answered == <>(step = "over")

\* OverIsTrue: nobody is told that a good link is over.
OverIsTrue == ~false
\* OverIsSaid: once a link ended, its address says so, or its number was given
\* again.
OverIsSaid == \A n \in Nums : (link[n] = "ended") ~> (served[n] = "word" \/ link[n] = "none")

\* OneDevice: at most one device ever gets bytes of a link for one device.
OneDevice == Cardinality(had) <= 1
\* WinnerGoesOn: that device is never turned away while the link is not over:
\* not after a restart, a lost answer or a reload.
WinnerGoesOn == ~barred
\* LookIsFree: a claim is by a device whose person accepted.
LookIsFree == claim = 0 \/ claim \in accepted

\* Witnesses (each must be violated).
WitnessServedAgain == ~(dies > 0 /\ told /\ served[1] = "files" /\ 1 \in gave)
WitnessListedNoLink == ~(listed = 1 /\ link[1] = "none" /\ dies = 1 /\ step = "told")
WitnessSaidAfterRestart == ~(dies > 0 /\ link[1] = "ended" /\ served[1] = "word")
WitnessGoesOnAfterRestart == ~(dies > 0 /\ owner = 1 /\ sess[1] = "fed" /\ 2 \in accepted)
WitnessNumberAgain == ~(item[1] = 2)
=============================================================================

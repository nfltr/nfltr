---------------------------- MODULE CopyEnd ----------------------------
\* Copyright 2026 nfltr
\* SPDX-License-Identifier: Apache-2.0
\*
\* The end of one nfltr cp to a machine's inbox (spec/README.md
\* "CopyEnd.tla"): what cp says when the inbox is switched off, its process
\* ends or restarts, or the connection is cut at any step, and when the
\* receiving machine lists the file. Here the sender dials (End.tla is
\* nfltr-send, whose receiver dials). One file, one session at a time
\* (Stripe.tla has the striping, Commit.tla the renames).

EXTENDS Naturals

CONSTANTS MaxFaults, \* cuts, process ends and restarts, together
          Mutant     \* "none", or the planted failure (README "Mutants")

VARIABLES cp,     \* "send" | "asked" (its last byte went: it waits for the answer) | "cut"
                  \* | its exit: "sent" | "refused" | "notsent" | "unknown" | "gone" (killed)
          own,    \* an earlier session of this cp was cut while it waited for the answer
          held,   \* opens that waited out the open bound on a machine not online, since the cut
          rx,     \* the receive: "recv" | "landed" | "listed" | "refused" | "none" (no process)
          knows,  \* the process that serves is the one that ran this cp's receive
          file,   \* the file is in the directory, whole
          entry,  \* nfltr inbox lists it
          off,    \* the inbox was switched off
          wire,   \* the answer on its way to cp: "none" | "ok" | "part" | "off" | "exists"
          faults

vars == <<cp, own, held, rx, knows, file, entry, off, wire, faults>>

Exits == {"sent", "refused", "notsent", "unknown", "gone"}

TypeOK ==
    /\ cp \in {"send", "asked", "cut"} \cup Exits
    /\ own \in BOOLEAN /\ held \in 0..10
    /\ rx \in {"recv", "landed", "listed", "refused", "none"}
    /\ knows \in BOOLEAN /\ file \in BOOLEAN /\ entry \in BOOLEAN /\ off \in BOOLEAN
    /\ wire \in {"none", "ok", "part", "off", "exists"}
    /\ faults \in 0..MaxFaults

Init ==
    /\ cp = "send" /\ own = FALSE /\ held = 0
    /\ rx = "recv" /\ knows = TRUE /\ file = FALSE /\ entry = FALSE /\ off = FALSE
    /\ wire = "none" /\ faults = 0

Live == cp \in {"send", "asked"} \* its session is open

\* Last: cp sent its last byte; from here on the receiver may commit.
Last ==
    /\ cp = "send" /\ rx = "recv"
    /\ cp' = "asked"
    /\ UNCHANGED <<own, held, rx, knows, file, entry, off, wire, faults>>

\* Commit: the file is renamed into the directory. The bytes may be the
\* ones a session cut since had already delivered.
Commit ==
    /\ rx = "recv" /\ (cp = "asked" \/ own)
    /\ rx' = "landed" /\ file' = TRUE
    /\ UNCHANGED <<cp, own, held, knows, entry, off, wire, faults>>

\* List: the entry is written as soon as the file is there. Mutant
\* "list-after-close": once the sender confirmed the session's end.
List ==
    /\ rx = "landed"
    /\ Mutant = "list-after-close" => cp = "sent"
    /\ rx' = "listed" /\ entry' = TRUE
    /\ UNCHANGED <<cp, own, held, knows, file, off, wire, faults>>

\* Answer: after the entry (mutant "list-after-close": before it). A
\* session opened after a cut, while the bytes of the one before were still
\* being taken, has nothing to send: "part".
Answer ==
    /\ rx = "listed" \/ (rx = "landed" /\ Mutant = "list-after-close")
    /\ Live /\ wire = "none"
    /\ wire' = IF cp = "asked" THEN "ok" ELSE "part"
    /\ UNCHANGED <<cp, own, held, rx, knows, file, entry, off, faults>>

\* Off: nfltr inbox off. A receive that did not commit is refused, on its
\* open session; one that did goes on to its entry and its answer. Mutant
\* "off-cuts": the session is only cut, as before.
Off ==
    /\ ~off /\ off' = TRUE
    /\ IF rx = "recv"
          THEN /\ rx' = "refused"
               /\ IF Mutant = "off-cuts"
                     THEN /\ cp' = IF Live THEN "cut" ELSE cp
                          /\ own' = (own \/ cp = "asked")
                          /\ wire' = "none"
                     ELSE /\ wire' = IF Live THEN "off" ELSE wire
                          /\ UNCHANGED <<cp, own>>
          ELSE UNCHANGED <<cp, own, rx, wire>>
    /\ UNCHANGED <<held, knows, file, entry, faults>>

\* Read: cp reads the answer on the session it asked on: it says what that
\* session's receive did. A refusal after an own session was cut unanswered
\* says nothing of that one: its file may have landed before the process
\* that refuses now started (the name exists, or the inbox went off since).
\* Mutant "refusal-is-all": taken as the whole answer. After a "part" on its
\* last session cp asks once more (mutant "part-is-the-end": it fails).
Read ==
    /\ Live /\ wire # "none"
    /\ cp' = CASE wire = "ok"  -> "sent"
               [] wire = "part" -> IF Mutant = "part-is-the-end" THEN "notsent" ELSE "cut"
               [] own /\ Mutant # "refusal-is-all" -> "unknown"
               [] OTHER        -> "refused"
    /\ wire' = "none"
    /\ UNCHANGED <<own, held, rx, knows, file, entry, off, faults>>

\* Cut: the connection is lost; an answer on its way may be lost with it.
Cut ==
    /\ Live /\ faults < MaxFaults
    /\ cp' = "cut" /\ own' = (own \/ cp = "asked") /\ wire' = "none"
    /\ faults' = faults + 1
    /\ UNCHANGED <<held, rx, knows, file, entry, off>>

\* Die: the receiving process ends, at any step (its sessions with it).
Die ==
    /\ rx # "none" /\ faults < MaxFaults
    /\ rx' = "none" /\ knows' = FALSE
    /\ cp' = IF Live THEN "cut" ELSE cp
    /\ own' = (own \/ cp = "asked") /\ wire' = "none"
    /\ faults' = faults + 1
    /\ UNCHANGED <<held, file, entry, off>>

\* Back: it starts again, the inbox still on. A file that landed and was
\* not listed stays unlisted (the process ended between the two).
Back ==
    /\ rx = "none" /\ ~off /\ faults < MaxFaults
    /\ rx' = "recv" /\ faults' = faults + 1
    /\ UNCHANGED <<cp, own, held, knows, file, entry, off, wire>>

Online == rx # "none" /\ ~off

\* Reopen: cp opens a session again. The process that ran its receive tells
\* it how that ended; another one refuses a name that exists.
Reopen ==
    /\ cp = "cut" /\ Online
    /\ held' = 0
    /\ cp' = IF file THEN "asked" ELSE "send"
    /\ wire' = IF ~file THEN "none" ELSE IF knows THEN "ok" ELSE "exists"
    /\ rx # "landed" \* the retell waits for the entry
    /\ UNCHANGED <<own, rx, knows, file, entry, off, faults>>

\* Offline: the open waited the open bound out and the machine is not
\* online: cp ends (mutant "ten-opens": it opens ten times). It says that
\* the file may be there when a session of its was cut unanswered (mutant
\* "cut-is-failed": it says that nothing was delivered).
Offline ==
    /\ cp = "cut" /\ ~Online
    /\ held' = held + 1
    /\ cp' = IF Mutant = "ten-opens" /\ held < 9 THEN "cut"
             ELSE IF own /\ Mutant # "cut-is-failed" THEN "unknown" ELSE "notsent"
    /\ UNCHANGED <<own, rx, knows, file, entry, off, wire, faults>>

\* Gone: the sender is killed or its machine goes.
Gone ==
    /\ cp \notin Exits
    /\ cp' = "gone" /\ wire' = "none" /\ own' = (own \/ cp = "asked")
    /\ UNCHANGED <<held, rx, knows, file, entry, off, faults>>

Over == cp \in Exits /\ UNCHANGED vars

Next == Last \/ Commit \/ List \/ Answer \/ Off \/ Read \/ Cut \/ Die \/ Back
        \/ Reopen \/ Offline \/ Gone \/ Over

Spec == Init /\ [][Next]_vars /\ WF_vars(Last) /\ WF_vars(Commit) /\ WF_vars(List)
        /\ WF_vars(Answer) /\ WF_vars(Read) /\ WF_vars(Reopen) /\ WF_vars(Offline)

\* SentIsThere: cp says sent only of a file that is there whole.
SentIsThere == cp = "sent" => file
\* SentIsListed: and nfltr inbox lists it by then.
SentIsListed == cp = "sent" => entry
\* FailedIsNotThere: cp says that nothing was delivered, or that it was
\* refused, only when its file is not there.
FailedIsNotThere == cp \in {"notsent", "refused"} => ~file
\* OneWait: a machine that is not online is waited for once.
OneWait == held <= 1
\* OffIsSaid: a cp whose open session met the switch reads that it is off:
\* it never waits for the machine to come back.
OffIsSaid == (off /\ rx = "refused" /\ cp = "cut") => faults > 0

\* Ends: every cp ends, whatever happens on the other side.
Ends == <>(cp \in Exits)
\* Listed: a file that landed is listed, whatever the sender does, unless
\* the process ended right between the two.
Listed == rx = "landed" ~> (entry \/ rx = "none")

\* Witnesses (each must be violated).
WitnessUnknownThere == ~(cp = "unknown" /\ file)
WitnessUnknownNotThere == ~(cp = "unknown" /\ ~file)
WitnessSentAfterCut == ~(cp = "sent" /\ own)
WitnessOffTooLate == ~(off /\ cp = "sent")
WitnessListedWithoutSender == ~(cp = "gone" /\ entry)
=============================================================================

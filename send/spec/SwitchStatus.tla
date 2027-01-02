---------------------------- MODULE SwitchStatus ----------------------------
\* A stripe's terminal status across its switch to the direct path
\* (README "SwitchStatus.tla"). The receiver opens the stripe on the relay
\* and, at its end, writes its terminal status (its answer: OK, a refusal
\* such as "no space") and closes. The sender accepts the stripe and moves
\* it direct whenever its direct path is up (pathswitch Move: an OPEN on
\* the new stream; the receiver's direct server finds the stripe by its
\* number and Attaches, and pathswitch resends every byte not acknowledged
\* there, or Refuses an unknown one with an ABORT, which resets the
\* sender's stripe). The status must reach the sender whatever the move's
\* timing: the receiver knows the stripe from the moment its OPEN goes out
\* until the sender acknowledged everything on it, and the sender ends the
\* stripe only on the status (a reset with no status is the failure).
EXTENDS Naturals

CONSTANT Mutant \* "none" | "register-after-open" | "remove-before-acked" | "sender-ends-early"

VARIABLES
    reg,     \* receiver's registry of the stripe: "none" | "pending" | "known" | "gone"
    opened,  \* the receiver's OPEN went out on the relay
    acc,     \* the sender accepted the stripe
    status,  \* the receiver's status: "none" | "unacked" | "acked"
    inflight,\* the status is on the stripe's current path, not yet read
    got,     \* the sender read the status
    moving,  \* the sender's Move is out, not yet answered
    moved,   \* the stripe moved direct
    resent,  \* ghost: the status went again on the direct path
    reset,   \* the sender's stripe was reset (the receiver's ABORT)
    out      \* the sender's end: "none" | "status" | "lost"

vars == <<reg, opened, acc, status, inflight, got, moving, moved, resent, reset, out>>

TypeOK ==
    /\ reg \in {"none", "pending", "known", "gone"}
    /\ opened \in BOOLEAN /\ acc \in BOOLEAN /\ got \in BOOLEAN
    /\ status \in {"none", "unacked", "acked"}
    /\ inflight \in BOOLEAN /\ moving \in BOOLEAN /\ moved \in BOOLEAN
    /\ resent \in BOOLEAN /\ reset \in BOOLEAN
    /\ out \in {"none", "status", "lost"}

Init ==
    /\ reg = "none" /\ opened = FALSE /\ acc = FALSE /\ status = "none"
    /\ inflight = FALSE /\ got = FALSE /\ moving = FALSE /\ moved = FALSE
    /\ resent = FALSE /\ reset = FALSE /\ out = "none"

\* Open: the receiver's OpenStripe sends the stripe's OPEN on the relay.
\* The stripe is known (pending) to the direct server before it goes out;
\* register-after-open knows it only once OpenStripe returned (Register).
Open ==
    /\ ~opened
    /\ opened' = TRUE
    /\ reg' = IF Mutant = "register-after-open" THEN "none" ELSE "pending"
    /\ UNCHANGED <<acc, status, inflight, got, moving, moved, resent, reset, out>>

\* Register: OpenStripe returned; the stripe is live (add).
Register ==
    /\ opened /\ reg \in {"none", "pending"}
    /\ reg' = "known"
    /\ UNCHANGED <<opened, acc, status, inflight, got, moving, moved, resent, reset, out>>

\* Accept: the sender takes the stripe's OPEN off the relay.
Accept ==
    /\ opened /\ ~acc
    /\ acc' = TRUE
    /\ UNCHANGED <<reg, opened, status, inflight, got, moving, moved, resent, reset, out>>

\* Status: the receiver writes its terminal status and closes (Close
\* waits for the acknowledgement).
Status ==
    /\ reg = "known" /\ status = "none"
    /\ status' = "unacked" /\ inflight' = TRUE
    /\ UNCHANGED <<reg, opened, acc, got, moving, moved, resent, reset, out>>

\* Move: the sender's direct path is up; it moves the stripe (any time
\* after it accepted it, before its end).
Move ==
    /\ acc /\ ~moving /\ ~moved /\ ~reset /\ out = "none"
    /\ moving' = TRUE
    /\ UNCHANGED <<reg, opened, acc, status, inflight, got, moved, resent, reset, out>>

\* Attach: the receiver's direct server answers the move. A stripe still
\* pending (its OPEN out, OpenStripe not returned) is waited for: the
\* action is not enabled until Register. A known stripe takes the stream
\* and resends what is not acknowledged; an unknown one is refused
\* (ABORT): the sender's stripe resets and what was in flight is lost.
Attach ==
    /\ moving /\ reg /= "pending"
    /\ moving' = FALSE
    /\ IF reg = "known"
         THEN /\ moved' = TRUE
              /\ inflight' = (status = "unacked")
              /\ resent' = (resent \/ status = "unacked")
              /\ UNCHANGED reset
         ELSE /\ reset' = TRUE /\ inflight' = FALSE
              /\ UNCHANGED <<moved, resent>>
    /\ UNCHANGED <<reg, opened, acc, status, got, out>>

\* Read: the sender reads the status on the current path.
Read ==
    /\ inflight /\ acc /\ ~reset
    /\ inflight' = FALSE /\ got' = TRUE
    /\ UNCHANGED <<reg, opened, acc, status, moving, moved, resent, reset, out>>

\* Ack: the sender's acknowledgement reaches the receiver.
Ack ==
    /\ got /\ status = "unacked" /\ ~reset
    /\ status' = "acked"
    /\ UNCHANGED <<reg, opened, acc, inflight, got, moving, moved, resent, reset, out>>

\* Remove: the receiver's Close returned; the stripe is no longer live.
\* remove-before-acked: removed as soon as the status is written
\* (an earlier bug: the live set dropped it before Close's wait).
Remove ==
    /\ reg = "known"
    /\ IF Mutant = "remove-before-acked" THEN status /= "none" ELSE status = "acked"
    /\ reg' = "gone"
    /\ UNCHANGED <<opened, acc, status, inflight, got, moving, moved, resent, reset, out>>

\* End: the sender's stripe ends: on the status, or reset without it.
\* sender-ends-early: the sender also ends a live stripe without the status.
End ==
    /\ out = "none" /\ acc
    /\ \/ got
       \/ reset
       \/ Mutant = "sender-ends-early" /\ ~moving
    /\ out' = IF got THEN "status" ELSE "lost"
    /\ UNCHANGED <<reg, opened, acc, status, inflight, got, moving, moved, resent, reset>>

\* Over: the sender ended the stripe; nothing else matters.
Over == out /= "none" /\ UNCHANGED vars

Next == Open \/ Register \/ Accept \/ Status \/ Move \/ Attach \/ Read \/ Ack \/ Remove \/ End \/ Over

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* StatusKept: the sender never ends a stripe without the receiver's status.
StatusKept == out /= "lost"

\* Done: the sender ends the stripe with the status.
Done == <>(out = "status")

\* Witnesses (TLC must violate each: the model reaches the interesting case).
WitnessResent == ~(out = "status" /\ resent)
WitnessRefusedAfterStatus == ~(out = "status" /\ reset)
WitnessReadOnRelay == ~(out = "status" /\ moved /\ ~resent)
=============================================================================

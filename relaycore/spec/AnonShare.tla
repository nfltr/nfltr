------------------------------ MODULE AnonShare -----------------------------
(* Anonymous share between two phones (spec/README.md "AnonShare.tla",   *)
(* spec/README.md): one session's claim,                                   *)
(* burn and expiry. The sender opens a session at the relay and shows its  *)
(* QR or code; a receiver claims it and both run ONE PAKE through the      *)
(* relay's mailbox (spec/proverif/anon_share.pv checks the PAKE itself:    *)
(* here it succeeds exactly when the claimant knows the password). The     *)
(* relay sees only ciphertext, so the first claim burns the code: it       *)
(* admits one claim per session ever, and a failed PAKE (the sender's      *)
(* close) ends the session for good; the sender runs the PAKE at most once *)
(* whatever the relay does (RelayHonest = FALSE: the relay hands out       *)
(* claims at will, and may also play the sender to the honest receiver,    *)
(* which runs its PAKE once per code and never retries: so one guess per   *)
(* party, two per code). After the                                         *)
(* PAKE the receiver sees name and size and taps Accept; only then the     *)
(* bytes flow, until the transfer ends or the session expires: Unclaimed   *)
(* the end is an authenticated END the receiver checks against             *)
(* what it got, answered by an authenticated ACK; a CLOSE frame is the     *)
(* relay's to forge, so a CLOSE before them is "incomplete" on both sides. *)
(* ticks unclaimed (10 min), Claimed ticks after the claim (1 h), the     *)
(* share's life for joins; past it a claimed session lives on only while  *)
(* it moves: Quiet ticks (2 min) with no unit delivered end                *)
(* it, Life ticks (24 h) after the claim at the latest. The relay enforces *)
(* the progress rule; the relay and the sender both enforce Life, each on  *)
(* its own state.                                                          *)
(* The relay's mailbox stays flat: at most Window units queued   *)
(* per direction (the sender is held until there is room); an end with no  *)
(* stream attached for Abandon ticks closes the session as abandoned; a   *)
(* claim not confirmed within HsLimit ticks closes it; and every close     *)
(* drops the queue and frees the channel in the same step (the deadline    *)
(* is only the ceiling).                                                   *)
(* A freed channel is quarantined: no new share gets it for   *)
(* Quarantine ticks after the session ends, so a stale code typed within  *)
(* that time is refused instead of reaching (and burning) a new share.     *)
(* The relay is a pipe (PIPE, 2026-12-09): Window is 1 and a unit stays   *)
(* held until its write to the receiver returned (Deliver); a held unit   *)
(* not written for Abandon ticks is no progress and abandons the session. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Receivers,   \* parties that may claim (honest receivers and guessers)
          Knowers,     \* those that hold the QR's secret or the code
          Unclaimed,   \* ticks an unclaimed session lives
          Claimed,     \* ticks after the claim a session lives without moving
          Quiet,       \* ticks without progress that end it past Claimed
          Life,        \* ticks after the claim a session lives at most
          MaxUnits,    \* units one transfer moves
          Window,      \* units the relay queues per direction
          Abandon,     \* ticks an end may stay detached
          HsLimit,     \* ticks from the claim to the confirmations
          Quarantine,  \* ticks a freed channel is held from new shares
          RelayHonest, \* FALSE: the relay admits claims at will
          Mutant       \* "none", or a bug put back (spec/README.md)

None == "none"
Live == {"open", "claimed"}
Ends == {"s", "r"}

VARIABLES
    rs,      \* relay: "open", "claimed", "burned", "expired", "closed"
    claim,   \* the claimant the relay last handed to the sender, None
    ss,      \* sender: "wait", "pake", "paired", "accepted", "done", "burned", "expired"
    peer,    \* the claimant the sender ran its PAKE with, None
    runs,    \* PAKE runs of the sender
    age,     \* ticks since the session opened
    cat,     \* tick of the sender's PAKE (its claim), NoTick before
    units,   \* units delivered
    admitted,\* ghost: every claimant the relay admitted
    got,     \* ghost: every party that received a unit
    late,    \* ghost: a unit delivered past the sender's deadline
    burnt,   \* ghost: the session was burned
    q,       \* units the relay holds for the receiver
    sent,    \* units the sender handed the relay
    att,     \* the ends with a stream attached
    idle,    \* ticks each end has been detached
    rcat,    \* tick of the relay's claim, NoTick before
    conf,    \* the relay passed both confirmations
    chan,    \* the relay holds the session's channel
    qt,      \* ticks since the relay freed the session
    reuse,   \* a new share holds the session's old channel
    stale,   \* ghost: a stale code reached a new share
    rruns,   \* PAKE runs of the honest receiver (the relay's other guess)
    rv,      \* receiver's verdict: "none", "recv", "complete", "incomplete"
    sok,     \* the sender reported success (only on the receiver's ACK)
    stuck,   \* ticks a held unit has waited for its write to the receiver
    mv       \* relay: tick of the session's last progress (claim, delivery)

vars == <<rs, claim, ss, peer, runs, age, cat, units, admitted, got, late, burnt,
          q, sent, att, idle, rcat, conf, chan, qt, reuse, stale, rruns, rv, sok, stuck, mv>>
relayVars == <<q, sent, att, idle, rcat, mv, conf, chan, qt, reuse, stale, stuck>>
Honest == CHOOSE r \in Knowers : TRUE  \* the honest receiver

MaxAge == Unclaimed + Life
NoTick == MaxAge + 1  \* cat before the claim
Deadline == IF cat = NoTick THEN Unclaimed ELSE cat + Life
(* The relay's claimed ceiling: Life after its claim (no-cap: none). *)
CapDue == rs = "claimed" /\ age >= rcat + Life /\ Mutant # "no-cap"
(* Past the join life, Quiet ticks with no progress end a claimed session *)
(* (refresh-always: the relay extends it without progress).               *)
QuietDue == rs = "claimed" /\ age >= rcat + Claimed /\ age >= mv + Quiet /\ Mutant # "refresh-always"

TypeOK ==
    /\ rs \in {"open", "claimed", "burned", "expired", "closed", "abandoned", "stalled", "evicted"}
    /\ claim \in Receivers \cup {None}
    /\ ss \in {"wait", "pake", "paired", "accepted", "done", "burned", "expired"}
    /\ peer \in Receivers \cup {None}
    /\ runs \in 0..2
    /\ age \in 0..MaxAge
    /\ cat \in 0..NoTick
    /\ units \in 0..MaxUnits
    /\ admitted \subseteq Receivers /\ got \subseteq Receivers
    /\ late \in BOOLEAN /\ burnt \in BOOLEAN
    /\ q \in 0..MaxUnits /\ sent \in 0..MaxUnits
    /\ att \subseteq Ends /\ idle \in [Ends -> 0..MaxAge]
    /\ rcat \in 0..NoTick /\ conf \in BOOLEAN /\ chan \in BOOLEAN
    /\ qt \in 0..MaxAge /\ reuse \in BOOLEAN /\ stale \in BOOLEAN
    /\ rruns \in 0..2
    /\ rv \in {"none", "recv", "complete", "incomplete"}
    /\ sok \in BOOLEAN
    /\ stuck \in 0..MaxAge
    /\ mv \in 0..NoTick

(* The ends the relay knows: the sender's from OPEN, the receiver's from  *)
(* the claim.                                                              *)
Known == IF rcat = NoTick THEN {"s"} ELSE Ends

Init ==
    /\ rs = "open" /\ claim = None
    /\ ss = "wait" /\ peer = None /\ runs = 0
    /\ age = 0 /\ cat = NoTick /\ units = 0
    /\ admitted = {} /\ got = {} /\ late = FALSE /\ burnt = FALSE
    /\ q = 0 /\ sent = 0 /\ att = {"s"} /\ idle = [e \in Ends |-> 0]
    /\ rcat = NoTick /\ conf = FALSE /\ chan = TRUE
    /\ qt = 0 /\ reuse = FALSE /\ stale = FALSE
    /\ rruns = 0 /\ rv = "none" /\ sok = FALSE /\ stuck = 0 /\ mv = NoTick

(* The relay ends a live session as st: its queue is dropped and its      *)
(* channel freed in the same step (keep-queue, keep-channel: they are     *)
(* not).                                                                   *)
Free(st) ==
    /\ rs' = st
    /\ q' = (IF Mutant = "keep-queue" THEN q ELSE 0)
    /\ chan' = (Mutant = "keep-channel" /\ chan)
    /\ stuck' = 0

(* The relay admits r's claim: one per session; a hostile relay any time. *)
Claim(r) ==
    /\ \/ rs = "open"
       \/ Mutant = "two-claims" /\ rs = "claimed"
       \/ ~RelayHonest
    /\ rs' = (IF rs \in Live THEN "claimed" ELSE rs)
    /\ claim' = r
    /\ admitted' = admitted \cup {r}
    /\ rcat' = (IF rcat = NoTick THEN age ELSE rcat)
    /\ mv' = (IF rcat = NoTick THEN age ELSE mv)
    /\ att' = att \cup {"r"} /\ idle' = [idle EXCEPT !["r"] = 0]
    /\ UNCHANGED <<ss, peer, runs, age, cat, units, got, late, burnt, q, sent, conf, chan, rruns, rv, sok, stuck>>

(* The sender runs its one PAKE with the claimant; the PAKE succeeds      *)
(* exactly when the claimant holds the password.                          *)
Pake ==
    /\ claim # None
    /\ \/ ss = "wait"
       \/ Mutant = "sender-rearm" /\ ss = "burned"
    /\ age < Deadline
    /\ rs \in Live \/ ~RelayHonest
    /\ runs' = runs + 1
    /\ rruns' = (IF claim = Honest THEN rruns + 1 ELSE rruns)
    /\ claim # Honest \/ rruns = 0 \/ Mutant = "receiver-retry"
    /\ peer' = claim
    /\ cat' = (IF cat = NoTick THEN age ELSE cat)
    /\ IF claim \in Knowers
         THEN /\ ss' = "paired" /\ conf' = TRUE
              /\ UNCHANGED <<rs, claim, burnt, q, chan, stuck>>
         ELSE /\ ss' = "burned" /\ burnt' = TRUE /\ conf' = conf
              \* the sender closes; the relay never reopens (no-burn: it does)
              /\ IF Mutant = "no-burn"
                   THEN rs' = "open" /\ claim' = None /\ UNCHANGED <<q, chan, stuck>>
                   ELSE /\ IF rs \in Live THEN Free("burned") ELSE UNCHANGED <<rs, q, chan, stuck>>
                        /\ claim' = None
    /\ UNCHANGED <<age, units, admitted, got, late, sent, att, idle, rcat, mv, rv, sok>>

(* A hostile relay plays the sender to the honest receiver with a guessed *)
(* password: the receiver's one run is the relay's second guess. The      *)
(* receiver never retries a code (receiver-retry: it does).               *)
Probe ==
    /\ ~RelayHonest
    /\ rruns = 0 \/ Mutant = "receiver-retry"
    /\ rruns' = rruns + 1
    /\ UNCHANGED <<rs, claim, ss, peer, runs, age, cat, units, admitted, got, late, burnt, rv, sok>>
    /\ UNCHANGED relayVars

(* The receiver sees name and size and taps Accept. *)
Accept ==
    /\ ss = "paired" \/ (Mutant = "skip-pake" /\ ss = "wait" /\ claim # None)
    /\ ss' = "accepted"
    /\ peer' = (IF peer = None THEN claim ELSE peer)
    /\ rv' = "recv"
    /\ UNCHANGED <<rs, claim, runs, age, cat, units, admitted, got, late, burnt, rruns, sok>>
    /\ UNCHANGED relayVars

(* The receiver declines, or the sender cancels (CLOSE): nothing more     *)
(* flows, and the relay frees the session at once.                        *)
Cancel ==
    /\ ss \in {"wait", "paired", "accepted"}
    /\ ss' = "done"
    /\ IF rs \in Live THEN Free("closed") ELSE UNCHANGED <<rs, q, chan, stuck>>
    /\ UNCHANGED <<claim, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv, sok>>
    /\ UNCHANGED <<sent, att, idle, rcat, mv, conf>>

(* The sender hands the relay one unit: only with room in the window     *)
(* (no-window: the relay takes any).                                       *)
Push ==
    /\ ss = "accepted"
    /\ sent < MaxUnits
    /\ rs \in Live \/ ~RelayHonest
    /\ q < Window \/ Mutant = "no-window"
    /\ "s" \in att
    /\ sent' = sent + 1 /\ q' = q + 1
    /\ UNCHANGED <<rs, claim, ss, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv, sok>>
    /\ UNCHANGED <<att, idle, rcat, mv, conf, chan, stuck>>

(* One unit to the peer, while the session lives. *)
Deliver ==
    /\ ss = "accepted"
    /\ q > 0
    /\ "r" \in att
    /\ age < Deadline \/ Mutant = "late-deliver"
    /\ units' = units + 1 /\ q' = q - 1
    /\ got' = got \cup {peer}
    /\ late' = (late \/ age >= Deadline)
    /\ mv' = age
    /\ UNCHANGED <<rs, claim, ss, peer, runs, age, cat, admitted, burnt, rruns, rv, sok>>
    /\ UNCHANGED <<sent, att, idle, rcat, conf, chan>>
    /\ stuck' = 0


(* The sender's END (inside the AEAD, naming the count) reaches the       *)
(* receiver, which checks it against what it got and completes.            *)
End ==
    /\ ss = "accepted" /\ units = MaxUnits /\ rv = "recv"
    /\ rv' = "complete"
    /\ UNCHANGED <<rs, claim, ss, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, sok>>
    /\ UNCHANGED relayVars

(* The receiver's ACK reaches the sender: only now it reports success. *)
Finish ==
    /\ ss = "accepted" /\ rv = "complete"
    /\ ss' = "done" /\ sok' = TRUE
    /\ IF rs \in Live THEN Free("closed") ELSE UNCHANGED <<rs, q, chan, stuck>>
    /\ UNCHANGED <<claim, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv>>
    /\ UNCHANGED <<sent, att, idle, rcat, mv, conf>>

(* A CLOSE (the peer's, or the relay's forgery) reaches a side before END *)
(* or ACK: incomplete (close-is-end: taken as the end).                   *)
CloseToReceiver ==
    /\ rv = "recv"
    /\ rv' = (IF Mutant = "close-is-end" THEN "complete" ELSE "incomplete")
    /\ UNCHANGED <<rs, claim, ss, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, sok>>
    /\ UNCHANGED relayVars
CloseToSender ==
    /\ ss = "accepted"
    /\ ss' = "done"
    /\ sok' = (Mutant = "close-is-end")
    /\ IF rs \in Live THEN Free("closed") ELSE UNCHANGED <<rs, q, chan, stuck>>
    /\ UNCHANGED <<claim, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv>>
    /\ UNCHANGED <<sent, att, idle, rcat, mv, conf>>

(* A party's stream drops (an app in the background, a lost network) or   *)
(* comes back.                                                             *)
Detach(e) ==
    /\ e \in att /\ att' = att \ {e} /\ idle' = [idle EXCEPT ![e] = 0]
    /\ UNCHANGED <<rs, claim, ss, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv, sok>>
    /\ UNCHANGED <<q, sent, rcat, mv, conf, chan, stuck>>
Attach(e) ==
    /\ e \in Known \ att /\ rs \in Live
    /\ att' = att \cup {e}
    /\ UNCHANGED <<rs, claim, ss, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv, sok>>
    /\ UNCHANGED <<q, sent, idle, rcat, mv, conf, chan, stuck>>

(* The relay's timers that come before the deadline. *)
Abandoned == \E e \in Known \ att : idle[e] >= Abandon
(* PIPE: a held unit not written to the receiver for   *)
(* Abandon ticks, both ends attached or not, is no progress: abandoned.   *)
NoProgress == q > 0 /\ stuck >= Abandon
Stalled == rcat # NoTick /\ ~conf /\ age >= rcat + HsLimit

(* Time passes; a live session's clock stops at its deadline until it is *)
(* expired (the timers fire).                                              *)
Tick ==
    /\ age < MaxAge
    /\ qt' = (IF rs \in Live THEN qt ELSE qt + 1)
    /\ \/ ss \notin {"wait", "pake", "paired", "accepted"}
       \/ age < Deadline
       \/ Mutant = "no-expiry" /\ cat = NoTick
       \/ Mutant = "late-deliver"
    /\ \/ rs \notin Live
       \/ IF rs = "open" THEN age < Unclaimed ELSE ~CapDue /\ ~QuietDue
       \/ Mutant = "no-expiry" /\ cat = NoTick
    /\ rs \in Live => (~Abandoned \/ Mutant = "no-abandon") /\ (~NoProgress \/ Mutant = "no-progress") /\ (~Stalled \/ Mutant = "no-hs-deadline")
    /\ age' = age + 1
    /\ idle' = [e \in Ends |-> IF e \in Known \ att /\ rs \in Live THEN idle[e] + 1 ELSE idle[e]]
    /\ UNCHANGED <<rs, claim, ss, peer, runs, cat, units, admitted, got, late, burnt, rruns, rv, sok>>
    /\ UNCHANGED <<q, sent, att, rcat, mv, conf, chan, reuse, stale>>
    /\ stuck' = (IF q > 0 /\ rs \in Live THEN stuck + 1 ELSE 0)

(* The sender's timer: unclaimed past Unclaimed, claimed past Life. *)
ExpireSender ==
    /\ ss \in {"wait", "pake", "paired", "accepted"}
    /\ age >= Deadline
    /\ Mutant # "no-expiry" \/ cat # NoTick
    /\ Mutant # "late-deliver"
    /\ ss' = "expired"
    /\ UNCHANGED <<rs, claim, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv, sok>>
    /\ UNCHANGED relayVars

(* The relay's timer frees the session (and its channel number): open    *)
(* past Unclaimed; claimed past Life, or quiet past the join life         *)
(* (hard-life: at the join life however it moves, the bug F3 removed).    *)
ExpireRelay ==
    /\ rs \in Live
    /\ \/ rs = "open" /\ age >= Unclaimed
       \/ CapDue \/ QuietDue
       \/ Mutant = "hard-life" /\ rs = "claimed" /\ age >= rcat + Claimed
    /\ Mutant # "no-expiry" \/ rs # "open"
    /\ Free("expired") /\ claim' = None
    /\ UNCHANGED <<ss, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv, sok>>
    /\ UNCHANGED <<sent, att, idle, rcat, mv, conf, qt, reuse, stale>>

(* An end detached for Abandon ticks, or a claim not confirmed in HsLimit *)
(* ticks: the relay closes the session (its queue and channel freed).     *)
AbandonRelay ==
    /\ rs \in Live
    /\ (Abandoned /\ Mutant # "no-abandon") \/ (NoProgress /\ Mutant \notin {"no-progress", "stall-holds"})
    /\ Free("abandoned") /\ claim' = None
    /\ UNCHANGED <<ss, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv, sok>>
    /\ UNCHANGED <<sent, att, idle, rcat, mv, conf, qt, reuse, stale>>
StallRelay ==
    /\ rs \in Live /\ Mutant # "no-hs-deadline"
    /\ Stalled
    /\ Free("stalled") /\ claim' = None
    /\ UNCHANGED <<ss, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv, sok>>
    /\ UNCHANGED <<sent, att, idle, rcat, mv, conf, qt, reuse, stale>>
(* EVICT: the relay bounds its memory by a cap on stalled    *)
(* transfers; past it, it closes the oldest stalled one before Abandon.   *)
(* Only a session with a held unit not written for a tick is ever chosen,  *)
(* never a flowing one (evict-flowing: any session with a held unit).     *)
(* Which stalled session is the oldest is the code's (Rendezvous.sweep);  *)
(* here any stalled session may be the one, at any time.                  *)
EvictRelay ==
    /\ rs \in Live
    /\ q > 0 /\ (stuck >= 1 \/ Mutant = "evict-flowing")
    /\ Free("evicted") /\ claim' = None
    /\ UNCHANGED <<ss, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv, sok>>
    /\ UNCHANGED <<sent, att, idle, rcat, mv, conf, qt, reuse, stale>>

(* A new share is handed the freed channel only after Quarantine ticks  *)
(* (no-quarantine: at once, as a CLOSE did before).                        *)
Reuse ==
    /\ rs \notin Live /\ ~reuse
    /\ qt >= Quarantine \/ Mutant = "no-quarantine"
    /\ reuse' = TRUE
    /\ UNCHANGED <<rs, claim, ss, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv, sok>>
    /\ UNCHANGED <<q, sent, att, idle, rcat, mv, conf, chan, qt, stale, stuck>>

(* Someone types the old code within Quarantine ticks of the end: it      *)
(* reaches whatever holds the channel.                                     *)
StaleCode ==
    /\ rs \notin Live /\ qt < Quarantine
    /\ stale' = (stale \/ reuse)
    /\ UNCHANGED <<rs, claim, ss, peer, runs, age, cat, units, admitted, got, late, burnt, rruns, rv, sok>>
    /\ UNCHANGED <<q, sent, att, idle, rcat, mv, conf, chan, qt, reuse, stuck>>

(* The session's steps keep the quarantine's variables. *)
Session ==
    /\ \/ \E r \in Receivers : Claim(r)
       \/ Pake \/ Probe \/ Accept \/ Cancel \/ Push \/ Deliver \/ End \/ Finish
       \/ CloseToReceiver \/ CloseToSender
       \/ \E e \in Ends : Detach(e) \/ Attach(e)
       \/ ExpireSender \/ ExpireRelay \/ AbandonRelay \/ StallRelay \/ EvictRelay
    /\ UNCHANGED <<qt, reuse, stale>>

Next == Session \/ Tick \/ Reuse \/ StaleCode

Spec == Init /\ [][Next]_vars
LiveSpec == Spec /\ WF_vars(Tick) /\ WF_vars(ExpireSender) /\ WF_vars(ExpireRelay)
                 /\ WF_vars(AbandonRelay) /\ WF_vars(StallRelay)

-----------------------------------------------------------------------------
(* At most one receiver ever gets a byte, and only one that held the      *)
(* password and was accepted.                                              *)
OneReceiver ==
    /\ Cardinality(got) <= 1
    /\ got \subseteq Knowers
    /\ got # {} => ss \in {"accepted", "done", "expired"}

(* The sender runs the PAKE once, and the honest receiver once: a relay  *)
(* gets one guess per party, two per code, never more.                    *)
OneGuess == runs <= 1
OneGuessPerParty == runs <= 1 /\ rruns <= 1

(* An honest relay admits one claimant ever, and a burned code stays      *)
(* burned (never claimable again).                                         *)
RelayOneClaim == Cardinality(admitted) <= 1
BurnedStays == burnt => /\ rs \in {"burned", "expired", "closed", "abandoned", "stalled", "evicted"}
                        /\ ss = "burned"

(* The receiver completes only with every unit; the sender reports       *)
(* success only when the receiver completed.                    *)
EndIsAll == rv = "complete" => units = MaxUnits
AckedIsComplete == sok => rv = "complete"

(* Nothing is delivered after the session's deadline. *)
NoLateDelivery == ~late

(* A live session never outlives its deadline (timers fire). *)
ExpiryBounded ==
    /\ ss \in {"wait", "pake", "paired", "accepted"} => age <= Deadline
    /\ rs = "open" => age <= Unclaimed
    /\ rs = "claimed" => age <= rcat + Life

(* F3: past the join life a claimed session lives only while it moves:   *)
(* never more than Quiet ticks since its last progress (refresh only on  *)
(* progress): its age is at most the later of its join life and Quiet    *)
(* past its last progress.                                                 *)
QuietBounded == rs = "claimed" => age <= rcat + Claimed \/ age <= mv + Quiet

(* F3: the relay never expires a claimed session that moved within Quiet *)
(* before its Life (an attached transfer continues while bytes advance).  *)
MovingNotExpired == [][rs = "claimed" /\ rs' = "expired" =>
                       age >= rcat + Life \/ (age >= rcat + Claimed /\ age >= mv + Quiet)]_vars

(* The mailbox stays flat: at most Window units queued; a session the    *)
(* relay no longer serves holds no queue and no channel; no end stays     *)
(* detached past Abandon and no claim unconfirmed past HsLimit while the  *)
(* session lives.                                                          *)
WindowBounded == q <= Window
FreedAtEnd == rs \notin Live => q = 0 /\ ~chan
AbandonBounded == rs \in Live => \A e \in Known \ att : idle[e] <= Abandon
ProgressBounded == rs \in Live => stuck <= Abandon
(* The relay evicts only a stalled transfer (EvictRelay). *)
EvictsStalledOnly == [][rs # "evicted" /\ rs' = "evicted" => rs \in Live /\ q > 0 /\ stuck >= 1]_vars
HandshakeBounded == rs \in Live /\ rcat # NoTick /\ ~conf => age <= rcat + HsLimit

(* Liveness: an unclaimed session expires (or is claimed or cancelled). *)
UnclaimedEnds == (ss = "wait") ~> (ss # "wait")
RelayFrees == (rs = "open") ~> (rs # "open")
(* every live session (open or claimed, flowing or stalled) is            *)
(* freed: no share hangs at the relay. Mutant "stall-holds": a held unit  *)
(* not written stops the clock but never abandons the session (no         *)
(* invariant sees it: nothing grows past its bound, the session just      *)
(* stays).                                                                 *)
LiveEnds == (rs \in Live) ~> (rs \notin Live)

(* Witnesses: each must be violated (reachable). *)
WitnessDelivered == units < MaxUnits
WitnessBurned == ~burnt
WitnessExpiredUnclaimed == ~(ss = "expired" /\ cat = NoTick)
WitnessExpiredClaimed == ~(ss = "expired" /\ cat # NoTick /\ units > 0)
WitnessSecondClaim == Cardinality(admitted) < 2
WitnessWindowFull == q < Window
WitnessAbandoned == rs # "abandoned"
WitnessStalled == rs # "stalled"
WitnessEvicted == rs # "evicted"
WitnessCloseFrees == ~(rs = "closed" /\ sent > units)
WitnessReused == ~reuse
WitnessNoProgress == ~(rs = "abandoned" /\ att = Ends)
WitnessAcked == ~sok
WitnessIncomplete == rv # "incomplete"
WitnessTwoGuesses == runs + rruns < 2
WitnessPastJoinLife == ~(rs = "claimed" /\ age > rcat + Claimed)
WitnessQuietEnd == ~(rs = "expired" /\ rcat # NoTick /\ age < rcat + Life)

(* A stale code never reaches a new share within the quarantine. *)
StaleRefused == ~stale
=============================================================================

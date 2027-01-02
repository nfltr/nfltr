----------------------------- MODULE PunchRound -----------------------------
(* One punch round of a direct path: the control exchanges over the relay,
   the timing of the client's dial and the retries (spec/README.md
   "PunchRound.tla"). Prior art: a simultaneous open timed from an RTT
   measured over the relayed control channel, the dial at RTT/2 after the
   sync, up to three attempts each with its own exchange and measurement
   (a coordinated hole punch: Ford, Srisuresh and Kegel, "Peer-to-Peer
   Communication Across Network Address Translators", USENIX 2005).

   One attempt: the client sends its request on the control session and
   times it; the agent's offer comes back after the relay's round trip
   (rtt); the client sends its candidates (the sync) and dials them rtt/2
   later; the agent probes the client's candidates as soon as it reads
   them, which is about rtt/2 after the sync. So the agent's first probe
   leaves its NAT before the client's first QUIC Initial reaches it: the
   first Initial passes, not a retransmit one PTO later. The attempt's
   dials themselves are DirectPunch.tla: here only its end (won, no
   answer at its bound, a refused certificate) and its first Initial.

   The first attempt sends its candidates with its request (no sync after
   the offer: the agent probes once it read them, dca after the request).
   The control session a new pair's first request goes on may have been
   opened before the session it is for was up (early): beside that
   session's own open and handshake, which take the same round trips.
   Nothing but its handshake goes on it before the session is up: the
   request and the client's candidates leave only for a session that
   authenticated its peer, so a session that is refused reveals no
   address. An early control session that fails (the relay refuses its
   connection, no offer by its bound) says nothing of the path: the
   attempt makes its exchange again on one of its own, as a round without
   an early one does.

   What this module checks, for one pair's round:
   - at most MaxAttempts attempts, each with its own exchange and RTT;
   - a new attempt only after one that no candidate answered (never after
     a refused certificate or a withheld exchange);
   - the client dials no sooner than rtt/2 after its sync, so (under the
     relay's bounded asymmetry, below) its first Initial reaches the
     agent's NAT once the agent's first probe left it;
   - the round ends, direct or relayed, whatever the peer and the network
     do: a peer that vanishes mid-exchange ends it at the control bound,
     mid-punch at the punch bound;
   - the session is never held by the round: it runs relayed from its
     own handshake's end until the round returns direct, whatever an early
     control session does, and moves in the step the punch won (it waits
     for no close of the exchange's session, which the relay may leave
     unanswered);
   - the client asks, and sends its candidates, only once the session is
     up;
   - an early control session never ends the round: only one the attempt
     opened itself says that the exchange was withheld;
   - the exchange never waits behind the session's bulk data: the agent's
     answers go on its relay control connection (pb.TCPData.nf1_control),
     not on the connection its bulk data is queued on, so an offer comes
     back within the relay's round trip even while the bulk connection
     has no credit and a full queue (Bulk); only a vanished agent
     withholds it.

   Environment (assumed; spec/README.md "PunchRound.tla" table): the
   relay's one-way delays are each in Delays and may change between
   attempts; their difference is at most twice the direct one-way delay
   Dd (the bounded asymmetry); the agent answers the request and probes
   on reading the sync at once (no processing time); a NAT either lets a
   punch through (Kind "cone") or never (Kind "symmetric"), and the
   network may drop every packet of an attempt (Lose). Time is ticks. *)
EXTENDS Naturals

CONSTANTS
    Delays,       \* the relay's possible one-way delays, in ticks
    Dd,           \* the direct path's one-way delay
    PTO,          \* the client's QUIC Initial retransmit interval
    PunchBound,   \* one attempt's dial bound (the design's 5 s)
    CtlBound,     \* one exchange's bound (directControlBound)
    MaxAttempts,  \* attempts per round (3)
    Bulk,         \* ticks of bulk data queued ahead on the agent's bulk relay connection
                  \* (Never: its credit zero and its queue full: it does not drain)
    Ups,          \* when the session's own handshake may end, in ticks after the round began
    Kind,         \* "cone": a punch can pass; "symmetric": never
    Mutant        \* "none" or the failure put back (scripts/spec.sh mutants)

Never == 1000
Max(S) == CHOOSE m \in S : \A x \in S : x <= m
Finals == {"direct", "relayed"}
Horizon == Max(Ups) + (MaxAttempts + 2) * (CtlBound + PunchBound + 2 * Dd + 2 * PTO)

VARIABLES
    att,      \* attempts begun
    phase,    \* "idle" | "exchange" | "again" | "sync" | "dialing" | "retry" | "closing" | "direct" | "relayed" | "stuck"
    t,        \* ticks since the round began
    sent,     \* when this attempt's request left
    dca, dac, \* this attempt's relay delays, client to agent and back
    offerAt,  \* when the agent's offer reaches the client (Never: it never does)
    rtt,      \* the round trip this attempt measured
    rtt1,     \* the first attempt's (mutant stale-rtt reuses it)
    syncAt,   \* when the client sent its candidates
    probeAt,  \* when the agent's first probe leaves its NAT (Never: none)
    dialAt,   \* when the client's first Initial left
    reason,   \* the last attempt's end: "" | "no_answer" | "refused" | "withheld"
    began,    \* the reason the current attempt followed ("" for the first)
    gone,     \* the agent vanished
    lost,     \* the network drops this attempt's packets
    path,     \* the session's path: "relayed" | "direct" | "held"
    up,       \* when the session's own handshake ends (the network's choice)
    ran,      \* since when the session runs (Never: not yet)
    early,    \* the current exchange goes on the control session opened before the session was up
    rphase,   \* a re-attach after the direct path died: "none" | "dead" | "asking" | "bound" | "reattached"
    ctl,      \* the setup connection (control, or a re-attach's fresh one): "none" | "asked" | "up"
    setup,    \* where the re-attach's request and answer go: "none" | "ctl" | "bulk" (the old bulk connection)
    bulkOn    \* the relay connection the re-attached bulk runs on: "none" | "fresh" | "old"

rvars == <<rphase, ctl, setup, bulkOn>>
svars == <<up, ran, early>>
pvars == <<att, t, sent, dca, dac, offerAt, rtt, rtt1, syncAt, probeAt, dialAt, reason, began, gone, lost>>
vars == <<att, phase, t, sent, dca, dac, offerAt, rtt, rtt1, syncAt, probeAt, dialAt, reason, began, gone, lost, path, rphase, ctl, setup, bulkOn, up, ran, early>>

\* What the agent's offer waits behind on its way back: nothing on the
\* control connection; the bulk queue on the bulk connection (mutant
\* setup-on-bulk, the exchange on the session's own relay connection).
Behind == IF Mutant = "setup-on-bulk" THEN Bulk ELSE 0

\* The client's wait after its sync before it dials.
Wait == CASE Mutant = "dial-before-sync" -> 0
          [] Mutant = "stale-rtt" -> rtt1 \div 2
          [] OTHER -> rtt \div 2

\* The first Initial at or after the probe left (k retransmits), or Never.
PassAt == IF Kind = "cone" /\ probeAt # Never /\ ~lost
          THEN LET ks == {k \in 0..(PunchBound \div PTO) : dialAt + k * PTO + Dd >= probeAt}
               IN IF ks = {} THEN Never ELSE dialAt + (CHOOSE k \in ks : \A j \in ks : k <= j) * PTO
          ELSE Never

Init ==
    /\ att = 0 /\ phase = "idle" /\ t = 0 /\ sent = 0
    /\ dca = 0 /\ dac = 0 /\ offerAt = Never /\ rtt = 0 /\ rtt1 = 0
    /\ syncAt = 0 /\ probeAt = Never /\ dialAt = 0
    /\ reason = "" /\ began = "" /\ gone = FALSE /\ lost = FALSE
    /\ path = "relayed"
    /\ rphase = "none" /\ ctl = "none" /\ setup = "none" /\ bulkOn = "none"
    /\ up \in Ups /\ ran = Never /\ early = FALSE

\* The session's own handshake ends: it runs, relayed, whatever the
\* round does (mutant session-waits-early: its dial waits for the early
\* control session too).
SessionUp ==
    /\ ran = Never /\ t >= up + (IF Mutant = "session-waits-early" THEN 1 ELSE 0)
    /\ ran' = t
    /\ UNCHANGED <<att, phase, t, sent, dca, dac, offerAt, rtt, rtt1, syncAt, probeAt, dialAt, reason, began, gone, lost, path, up, early>>
    /\ UNCHANGED rvars

\* The client begins an attempt: its request leaves (the relay's delays
\* for this attempt are the network's choice). A retry only after no
\* answer (mutant retry-refused: after any failure), and at most
\* MaxAttempts (mutant unbounded: no cap).
\* An attempt's exchange: its request leaves, the first attempt's with
\* the client's candidates, which the agent probes once it read them.
Ask ==
    /\ \E x, y \in Delays :
        /\ dca' = x /\ dac' = y
        /\ offerAt' = IF gone THEN Never ELSE t + x + y + Behind
        /\ probeAt' = IF gone \/ att' > 1 THEN Never ELSE t + x
    /\ phase' = "exchange"
    /\ sent' = t
\* The round begins once the session is up (mutant ask-before-session: at
\* once, its candidates sent to a peer the session may yet refuse).
Start ==
    /\ ran # Never \/ Mutant = "ask-before-session"
    /\ \/ phase = "idle"
       \/ /\ phase = "retry"
          /\ att < MaxAttempts \/ Mutant = "unbounded"
    /\ t < Horizon
    /\ att' = att + 1
    /\ Ask
    /\ early' \in {FALSE, phase = "idle"}
    /\ began' = reason
    /\ lost' = FALSE
    /\ path' = IF Mutant = "block-during-punch" THEN "held" ELSE path
    /\ UNCHANGED <<t, rtt, rtt1, syncAt, dialAt, reason, gone, up, ran>>
    /\ UNCHANGED rvars

\* The exchange on the early control session fails before its offer: the
\* relay refused its connection (at any time), or its bound passes
\* (mutant early-final: the round ends on it).
EarlyFails ==
    /\ phase = "exchange" /\ early /\ t # offerAt
    /\ offerAt' = Never /\ probeAt' = Never
    /\ IF Mutant = "early-final"
       THEN phase' = "relayed" /\ reason' = "withheld" /\ UNCHANGED early
       ELSE phase' = "again" /\ early' = FALSE /\ UNCHANGED reason
    /\ UNCHANGED <<att, t, sent, dca, dac, rtt, rtt1, syncAt, dialAt, began, gone, lost, path, up, ran>>
    /\ UNCHANGED rvars

\* The same attempt's exchange, made again on a control session of its own.
Again ==
    /\ phase = "again"
    /\ UNCHANGED att
    /\ Ask
    /\ UNCHANGED <<t, rtt, rtt1, syncAt, dialAt, reason, began, gone, lost, path, up, ran, early>>
    /\ UNCHANGED rvars

\* The offer arrives: the client has its RTT. A first attempt's
\* candidates went with its request (that was its sync); a retry sends
\* them now, and the agent reads them dca later and probes.
Sync ==
    /\ phase = "exchange" /\ t = offerAt
    /\ rtt' = t - sent
    /\ rtt1' = IF att = 1 THEN t - sent ELSE rtt1
    /\ syncAt' = IF att = 1 THEN sent ELSE t
    /\ probeAt' = IF att = 1 THEN probeAt ELSE IF gone THEN Never ELSE t + dca
    /\ phase' = "sync"
    /\ UNCHANGED <<att, t, sent, dca, dac, offerAt, dialAt, reason, began, gone, lost, path>>
    /\ UNCHANGED <<rvars, svars>>

\* A retry's offer says that no punch passes (an agent just started knows its
\* NAT's kind only by then), and the attempt before tried the addresses:
\* relayed, with no dial.
GiveUp ==
    /\ phase = "exchange" /\ t = offerAt /\ att > 1
    /\ Kind = "symmetric" \/ Mutant = "give-up-early"
    /\ reason' = "no_answer"
    /\ phase' = "relayed" /\ path' = "relayed"
    /\ UNCHANGED <<att, t, sent, dca, dac, offerAt, rtt, rtt1, syncAt, probeAt, dialAt, began, gone, lost>>
    /\ UNCHANGED <<rvars, svars>>

\* The exchange's bound passes with no offer (the agent vanished, the
\* relay withholds it): the round ends relayed (mutant wait-vanished:
\* the exchange has no bound).
Withheld ==
    /\ phase = "exchange" /\ offerAt = Never /\ ~early
    /\ t >= sent + CtlBound
    /\ Mutant # "wait-vanished"
    /\ reason' = "withheld"
    /\ phase' = "relayed"
    /\ path' = "relayed"
    /\ UNCHANGED <<att, t, sent, dca, dac, offerAt, rtt, rtt1, syncAt, probeAt, dialAt, began, gone, lost>>
    /\ UNCHANGED <<rvars, svars>>

\* rtt/2 after the sync the client dials its candidates.
Dial ==
    /\ phase = "sync" /\ t >= syncAt + Wait
    /\ dialAt' = t
    /\ phase' = "dialing"
    /\ UNCHANGED <<att, t, sent, dca, dac, offerAt, rtt, rtt1, syncAt, probeAt, reason, began, gone, lost, path>>
    /\ UNCHANGED <<rvars, svars>>

\* A handshake completes: an Initial that passed the agent's NAT and its
\* answer (two one-way trips), within the attempt's bound. The session
\* moves at once (mutant close-before-move: only once the relay answered
\* the close of the exchange's session, which it may never do).
Win ==
    /\ phase = "dialing"
    /\ PassAt # Never
    /\ t = PassAt + 2 * Dd
    /\ t <= dialAt + PunchBound
    /\ phase' = IF Mutant = "close-before-move" THEN "closing" ELSE "direct"
    /\ path' = IF Mutant = "close-before-move" THEN path ELSE "direct"
    /\ reason' = ""
    /\ UNCHANGED <<att, t, sent, dca, dac, offerAt, rtt, rtt1, syncAt, probeAt, dialAt, began, gone, lost>>
    /\ UNCHANGED <<rvars, svars>>

\* The attempt's bound passes with no winner: retried, or relayed after
\* the last (mutant no-fallback: the round never returns), or relayed at
\* once where the client knows of both ends that no punch passes (it need not
\* know: both may happen; mutant give-up-early: where one could).
NoAnswer ==
    /\ phase = "dialing"
    /\ t = dialAt + PunchBound
    /\ reason' = "no_answer"
    /\ \/ phase' = IF att < MaxAttempts \/ Mutant = "unbounded" THEN "retry"
                   ELSE IF Mutant = "no-fallback" THEN "stuck" ELSE "relayed"
       \/ /\ Kind = "symmetric" \/ Mutant = "give-up-early"
          /\ att < MaxAttempts
          /\ phase' = "relayed"
    /\ path' = IF phase' = "relayed" THEN "relayed" ELSE path
    /\ UNCHANGED <<att, t, sent, dca, dac, offerAt, rtt, rtt1, syncAt, probeAt, dialAt, began, gone, lost>>
    /\ UNCHANGED <<rvars, svars>>

\* Someone else answered (the certificate check refused it): relayed, no
\* retry (the relay chose the addresses).
Refused ==
    /\ phase = "dialing"
    /\ reason' = "refused"
    /\ phase' = IF Mutant = "retry-refused" /\ att < MaxAttempts THEN "retry" ELSE "relayed"
    /\ path' = IF phase' = "relayed" THEN "relayed" ELSE path
    /\ UNCHANGED <<att, t, sent, dca, dac, offerAt, rtt, rtt1, syncAt, probeAt, dialAt, began, gone, lost>>
    /\ UNCHANGED <<rvars, svars>>

\* The agent vanishes: an offer not yet sent never comes, a probe not yet
\* sent never leaves.
Vanish ==
    /\ ~gone /\ phase \notin Finals \cup {"reattach", "closing"}
    /\ gone' = TRUE
    /\ offerAt' = IF phase = "exchange" /\ t < sent + dca THEN Never ELSE offerAt
    /\ probeAt' = IF probeAt > t THEN Never ELSE probeAt
    /\ UNCHANGED <<att, phase, t, sent, dca, dac, rtt, rtt1, syncAt, dialAt, reason, began, lost, path>>
    /\ UNCHANGED <<rvars, svars>>

\* The network drops the attempt's packets.
Lose ==
    /\ phase \in {"sync", "dialing"} /\ ~lost
    /\ lost' = TRUE
    /\ UNCHANGED <<att, phase, t, sent, dca, dac, offerAt, rtt, rtt1, syncAt, probeAt, dialAt, reason, began, gone, path>>
    /\ UNCHANGED <<rvars, svars>>

\* The next instant a timed action is due.
Due == CASE phase = "exchange" -> IF offerAt # Never THEN offerAt
                                  ELSE IF Mutant = "wait-vanished" /\ ~early THEN Never ELSE sent + CtlBound
         [] phase = "sync" -> syncAt + Wait
         [] phase = "dialing" -> IF PassAt # Never /\ PassAt + 2 * Dd <= dialAt + PunchBound
                                 THEN PassAt + 2 * Dd ELSE dialAt + PunchBound
         [] OTHER -> Never

Tick ==
    /\ phase \in {"exchange", "sync", "dialing"} \/ (phase = "idle" /\ t < up + (IF Mutant = "session-waits-early" THEN 1 ELSE 0))
    /\ t < Due
    /\ t < Horizon
    /\ t' = t + 1
    /\ UNCHANGED <<att, phase, sent, dca, dac, offerAt, rtt, rtt1, syncAt, probeAt, dialAt, reason, began, gone, lost, path>>
    /\ UNCHANGED <<rvars, svars>>

(* The re-attach after the direct path dies (untimed: a fair-lossy
   relay). The session moved direct with the old relay bulk connection
   closed (a signalled close); the bulk data queued on it before the move
   never drains (Bulk = Never). The re-attach's request and answer go on
   a setup connection no bulk is queued on (ctl: the agent's control
   connection for an exchange; for a re-attach the fresh TCP connection
   the relay asks the agent for, which carries that session alone),
   asked for again until one binds (no timer falls back to the bulk
   connection: mutant fallback-timer); the re-attached bulk runs on that
   fresh connection, never on the old (mutant reattach-on-old). *)
OldDrains == Bulk # Never

\* The direct path dies: the session waits for its re-attach.
Die ==
    /\ phase = "direct" /\ rphase = "none"
    /\ phase' = "reattach" /\ path' = "relayed"
    /\ rphase' = "dead"
    /\ UNCHANGED <<pvars, svars, ctl, setup, bulkOn>>

\* The relay asks the agent for its control connection (again).
AskCtl ==
    /\ rphase = "dead" /\ ctl = "none"
    /\ ctl' = "asked"
    /\ UNCHANGED <<pvars, svars, phase, path, rphase, setup, bulkOn>>

\* The agent's control connection binds, or the ask (or the dial) is lost.
CtlUp ==
    /\ ctl = "asked" /\ ctl' = "up"
    /\ UNCHANGED <<pvars, svars, phase, path, rphase, setup, bulkOn>>
CtlLost ==
    /\ ctl \in {"asked", "up"} /\ rphase \in {"dead", "asking"}
    /\ ctl' = "none"
    /\ rphase' = "dead" /\ setup' = "none"
    /\ UNCHANGED <<pvars, svars, phase, path, bulkOn>>

\* The re-attach's request goes on the control connection.
Request ==
    /\ rphase = "dead" /\ ctl = "up"
    /\ rphase' = "asking" /\ setup' = "ctl"
    /\ UNCHANGED <<pvars, svars, phase, path, ctl, bulkOn>>

\* Mutant fallback-timer: with no control connection a second later, the
\* request goes on the old bulk connection.
TimerFallback ==
    /\ Mutant = "fallback-timer"
    /\ rphase = "dead" /\ ctl # "up"
    /\ rphase' = "asking" /\ setup' = "bulk"
    /\ UNCHANGED <<pvars, svars, phase, path, ctl, bulkOn>>

\* The answer comes back on the connection the request went on: the old
\* bulk connection's only once its queue drained. The relay then binds
\* the re-attached bulk to the agent's fresh connection.
Answer ==
    /\ rphase = "asking"
    /\ setup = "ctl" \/ OldDrains
    /\ rphase' = "bound" /\ setup' = "none"
    /\ bulkOn' = IF Mutant = "reattach-on-old" THEN "old" ELSE "fresh"
    /\ UNCHANGED <<pvars, svars, phase, path, ctl>>

\* The re-attached bulk resumes (RESUME at the receiver's offsets) on its
\* connection: the old one's only once its queue drained.
Resume ==
    /\ rphase = "bound"
    /\ bulkOn = "fresh" \/ OldDrains
    /\ rphase' = "reattached" /\ phase' = "relayed"
    /\ UNCHANGED <<pvars, svars, path, ctl, setup, bulkOn>>

Next == SessionUp \/ Start \/ EarlyFails \/ Again \/ Sync \/ GiveUp \/ Withheld \/ Dial \/ Win \/ NoAnswer \/ Refused \/ Vanish \/ Lose \/ Tick
        \/ Die \/ AskCtl \/ CtlUp \/ CtlLost \/ Request \/ TimerFallback \/ Answer \/ Resume

\* Fair: the client and the clock. Not fair: the agent's vanishing, the
\* network's losses, a rogue's answer.
Spec == Init /\ [][Next]_vars
        /\ WF_vars(SessionUp) /\ WF_vars(EarlyFails /\ t >= sent + CtlBound) /\ WF_vars(Again)
        /\ WF_vars(Start) /\ WF_vars(Sync) /\ WF_vars(Withheld) /\ WF_vars(Dial)
        /\ WF_vars(Win) /\ WF_vars(NoAnswer) /\ WF_vars(Tick)
        /\ WF_vars(AskCtl) /\ SF_vars(CtlUp) /\ SF_vars(Request) /\ WF_vars(TimerFallback)
        /\ SF_vars(Answer) /\ WF_vars(Resume)

TypeOK ==
    /\ att \in 0..(MaxAttempts + 1)
    /\ phase \in {"idle", "exchange", "again", "sync", "dialing", "retry", "closing", "direct", "relayed", "stuck", "reattach"}
    /\ up \in Ups /\ ran \in (0..Horizon) \cup {Never} /\ early \in BOOLEAN
    /\ t \in 0..Horizon
    /\ reason \in {"", "no_answer", "refused", "withheld"}
    /\ began \in {"", "no_answer", "refused", "withheld"}
    /\ gone \in BOOLEAN /\ lost \in BOOLEAN
    /\ path \in {"relayed", "direct", "held"}
    /\ rphase \in {"none", "dead", "asking", "bound", "reattached"}
    /\ ctl \in {"none", "asked", "up"}
    /\ setup \in {"none", "ctl", "bulk"}
    /\ bulkOn \in {"none", "fresh", "old"}

\* At most MaxAttempts attempts per round.
RetryBound == att <= MaxAttempts

\* A retry follows only an attempt no candidate answered.
RetryOnlyNoAnswer == att > 1 => began = "no_answer"

\* A round no candidate answered ends before its last attempt only where no
\* punch passes.
GivesUpOnlyHopeless == (phase = "relayed" /\ reason = "no_answer" /\ att < MaxAttempts) => Kind = "symmetric"

\* The client's first Initial reaches the agent's NAT once the agent's
\* first probe left it (the RTT-timed sync).
InitialAfterProbe == phase = "dialing" /\ probeAt # Never => dialAt + Dd >= probeAt

\* The session runs relayed until the round moves it, never held.
NeverHeld == path \in {"relayed", "direct"}
\* The session runs from its own handshake's end, never later.
RunsAtOnce == ran = Never => t <= up
\* It moves in the step its punch won.
MovesAtWin == phase # "closing"
\* The client asks, and sends its candidates, for a session that is up.
AsksForASession == att > 0 => ran # Never
\* No round ends on its early control session.
EarlyNeverFinal == reason = "withheld" => ~early
DirectOnlyWon == path = "direct" <=> phase = "direct"

\* A won attempt won on its first Initial (no retransmit was needed).
FirstInitialWins == phase = "direct" => PassAt = dialAt

\* Only a vanished agent withholds an exchange: the bulk data queued on
\* the agent's relay connection never does.
WithheldOnlyGone == reason = "withheld" => gone

\* The offer comes back within the relay's round trip, whatever is queued.
SetupWithinRTT == phase = "sync" => rtt <= 2 * Max(Delays)

\* No setup message (the re-attach's request, answer or RESUME) is ever
\* queued behind bulk data: never on the old bulk connection while its
\* queue is full.
NoSetupBehindBulk == ~OldDrains => (setup # "bulk" /\ ~(rphase = "bound" /\ bulkOn = "old"))

\* Every round ends, direct or relayed.
Ends == <>(phase \in Finals)

\* A dead direct path is re-attached relayed, whatever the relay loses
\* (fair-lossy).
DirectDiesReattached == rphase = "dead" ~> rphase = "reattached"

\* Witnesses (scripts/spec.sh mutants: each must be violated).
W_DirectFirst == ~(phase = "direct" /\ att = 1)
W_DirectRetry == ~(phase = "direct" /\ att > 1)
W_RelayedAfterRetries == ~(phase = "relayed" /\ att = MaxAttempts /\ reason = "no_answer")
W_GaveUp == ~(phase = "relayed" /\ att = 1 /\ reason = "no_answer")
W_GaveUpAsked == ~(phase = "relayed" /\ att = 2 /\ reason = "no_answer" /\ dialAt < sent)
W_VanishedRelayed == ~(phase = "relayed" /\ gone /\ reason = "withheld")
W_EarlyWon == ~(phase = "direct" /\ early)
W_AgainWon == ~(phase = "direct" /\ att = 1 /\ ~early /\ sent > 0)
W_Refused == ~(phase = "relayed" /\ reason = "refused")
W_Reattached == rphase # "reattached"
=============================================================================

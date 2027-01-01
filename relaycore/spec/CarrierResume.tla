---------------------------- MODULE CarrierResume ----------------------------
(***************************************************************************)
(* A share party's carrier hop to the relay that is cut while frames are   *)
(* in flight (core/anonshare resume.go; README "CarrierResume.tla"). A raw *)
(* mailbox consumer has no record layer, so a frame the cut drops is gone. *)
(* On a relay that drains carriers (the takeover's relays) each side of   *)
(* the hop keeps every frame it wrote until the other side's cumulative   *)
(* ACK covers it, and every new carrier starts with FROM(b): the frames   *)
(* after b follow, b the last one acked; the reader skips the ones it     *)
(* already has. This is XMPP stream management's resumption (XEP-0198,    *)
(* the h counter and the resend of what it does not cover) on one hop.    *)
(* One direction is modelled; the other is the same code reversed (the    *)
(* party's Send and read, the relay's serveDown and serveUp).             *)
(* The reader counts a frame once its consumer took it (or its backlog   *)
(* did): one it holds for a consumer when the carrier dies is dropped,    *)
(* uncounted, and the writer resends it (mutant "count-at-read": counted  *)
(* when read, a frame dropped with the carrier is never resent; keeping   *)
(* it instead held the consumer, and so its Send, for the new carrier's   *)
(* resend: two Conns deadlocked, TestCutUnderConn).                       *)
(* A writer keeps at most K frames; past that it drops the oldest, and a  *)
(* cut then shows a gap: FROM beyond what the reader has, which ends the  *)
(* share loudly (NoSilentGap), never a silent loss.                       *)
(* A relay that drains cuts a carrier for its takeover; any relay's or   *)
(* party's silence bound cuts a starved one (Cut's why). The hop resumes  *)
(* only where the relay drains (reverting the resume between relays *)
(* on every relay: it protects no production path, every data path runs  *)
(* under a Conn that resends end to end, and it cost the relay 2-4x the   *)
(* memory per share; mutant "resume-everywhere", ResumeOnlyWhereDrains).  *)
(* On a relay that does not drain (production's) a cut is unresumed: no   *)
(* FROM, the writer forgets what it kept, and the raw consumer, nothing   *)
(* resending for it, ends loudly (errHopGap: gap) once a frame went, so   *)
(* it gets every frame or that error, never a silent gap (Kept and        *)
(* Completes; mutant "silent-gap": the unresumed cut not made loud, the   *)
(* code before, TestUnresumedCutEndsRawLoudly).                           *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS
    \* @type: Int;
    N,       \* frames the consumer sends
    \* @type: Int;
    K,       \* frames the writer keeps unacked at most
    \* @type: Int;
    MaxCuts, \* carrier cuts
    \* @type: Str;
    Mutant   \* "none" | "no-resend" | "no-skip" | "trim-on-write" | "count-at-read" | "resume-everywhere" | "silent-gap"

VARIABLES
    \* @type: Int;
    acc,    \* frames accepted by the writer (Send returned): 1..acc
    \* @type: Int;
    base,   \* the writer keeps base+1..acc (the last ACK it read, or a drop)
    \* @type: Int;
    pos,    \* the next frame the writer writes on the carrier
    \* @type: Seq({ k: Str, v: Int });
    wire,   \* the carrier's frames: [k |-> "from" | "data", v |-> n]
    \* @type: Seq(Int);
    acks,   \* the reader's ACKs on the carrier, back to the writer
    \* @type: Int;
    rcv,    \* the frames the reader counted (its consumer took): 1..rcv
    \* @type: Int;
    skip,   \* data frames still to skip after a FROM (duplicates)
    \* @type: Int;
    held,   \* the frame read for a consumer that has not taken it, uncounted (0: none)
    \* @type: Seq(Int);
    got,    \* the frames the consumer took, in order
    \* @type: Bool;
    on,     \* the carrier is up
    \* @type: Int;
    cuts,   \* cuts so far
    \* @type: Bool;
    gap,    \* the share ends loudly: FROM beyond rcv, or an unresumed cut (errHopGap)
    \* @type: Bool;
    dropped,\* ghost: the writer dropped an unacked frame (past K)
    \* @type: Bool;
    duped,  \* ghost: a resent frame was skipped
    \* @type: Bool;
    hcut,   \* ghost: a cut dropped the frame the reader held
    \* @type: Bool;
    drains, \* the relay drains carriers (its takeover); fixed from Init
    \* @type: Str;
    why,    \* what cut the carrier last: "none" | "drain" | "silence"
    \* @type: Bool;
    resumed,\* ghost: a reopen resumed the hop (FROM and the resend)
    \* @type: Bool;
    ucut    \* ghost: a reopen after a cut was unresumed

vars == <<acc, base, pos, wire, acks, rcv, skip, held, got, on, cuts, gap, dropped, duped, hcut, drains, why, resumed, ucut>>

Msg == [k : {"from", "data"}, v : 0..N]

TypeOK ==
    /\ acc \in 0..N /\ base \in 0..N /\ pos \in 1..N+1
    /\ wire \in Seq(Msg) /\ acks \in Seq(0..N)
    /\ rcv \in 0..N /\ skip \in 0..N /\ held \in 0..N /\ got \in Seq(1..N)
    /\ on \in BOOLEAN /\ cuts \in 0..MaxCuts
    /\ gap \in BOOLEAN /\ dropped \in BOOLEAN /\ duped \in BOOLEAN /\ hcut \in BOOLEAN
    /\ drains \in BOOLEAN /\ why \in {"none", "drain", "silence"}
    /\ resumed \in BOOLEAN /\ ucut \in BOOLEAN

Init ==
    /\ acc = 0 /\ base = 0 /\ pos = 1 /\ wire = <<[k |-> "from", v |-> 0]>> /\ acks = <<>>
    /\ rcv = 0 /\ skip = 0 /\ held = 0 /\ got = <<>>
    /\ on = TRUE /\ cuts = 0 /\ gap = FALSE /\ dropped = FALSE /\ duped = FALSE /\ hcut = FALSE
    /\ drains \in BOOLEAN /\ why = "none" /\ resumed = FALSE /\ ucut = FALSE

\* Accept: Send keeps the next frame (and drops the oldest past K).
Accept ==
    /\ acc < N /\ ~gap
    /\ acc' = acc + 1
    /\ IF acc + 1 - base > K THEN base' = acc + 1 - K /\ dropped' = TRUE ELSE UNCHANGED <<base, dropped>>
    /\ UNCHANGED <<pos, wire, acks, rcv, skip, held, got, on, cuts, gap, duped, hcut, drains, why, resumed, ucut>>

\* Write: the writer writes its next kept frame on the carrier (mutant
\* trim-on-write: it forgets the frame once written, as without ACKs).
Write ==
    /\ on /\ pos <= acc /\ ~gap
    /\ wire' = Append(wire, [k |-> "data", v |-> pos])
    /\ pos' = pos + 1
    /\ base' = (IF Mutant = "trim-on-write" THEN pos ELSE base)
    /\ UNCHANGED <<acc, acks, rcv, skip, held, got, on, cuts, gap, dropped, duped, hcut, drains, why, resumed, ucut>>

\* Read: the reader reads the carrier's next frame. FROM(b): the frames
\* after b follow; b beyond rcv is a gap (the share ends), else the
\* rcv - b already read are skipped (mutant no-skip: delivered again).
Read ==
    /\ on /\ wire /= <<>> /\ held = 0 /\ ~gap
    /\ LET m == Head(wire) IN
       IF m.k = "from"
         THEN IF m.v > rcv
                THEN gap' = TRUE /\ UNCHANGED <<skip, rcv, held, duped>>
                ELSE /\ skip' = (IF Mutant = "no-skip" THEN 0 ELSE rcv - m.v)
                     /\ UNCHANGED <<gap, rcv, held, duped>>
         ELSE IF skip > 0
                THEN skip' = skip - 1 /\ duped' = TRUE /\ UNCHANGED <<gap, rcv, held>>
                ELSE /\ held' = m.v
                     /\ rcv' = (IF Mutant = "count-at-read" THEN rcv + 1 ELSE rcv)
                     /\ UNCHANGED <<gap, skip, duped>>
    /\ wire' = Tail(wire)
    /\ UNCHANGED <<acc, base, pos, acks, got, on, cuts, dropped, hcut, drains, why, resumed, ucut>>

\* Take: the consumer takes the frame the reader holds: counted.
Take ==
    /\ held /= 0
    /\ got' = Append(got, held) /\ held' = 0
    /\ rcv' = (IF Mutant = "count-at-read" THEN rcv ELSE rcv + 1)
    /\ UNCHANGED <<acc, base, pos, wire, acks, skip, on, cuts, gap, dropped, duped, hcut, drains, why, resumed, ucut>>

\* Ack: the reader writes ACK(rcv) back on the carrier.
Ack ==
    /\ on /\ ~gap /\ rcv > 0 /\ (IF acks = <<>> THEN TRUE ELSE acks[Len(acks)] < rcv)
    /\ acks' = Append(acks, rcv)
    /\ UNCHANGED <<acc, base, pos, wire, rcv, skip, held, got, on, cuts, gap, dropped, duped, hcut, drains, why, resumed, ucut>>

\* TakeAck: the writer reads an ACK: it forgets what it covers.
TakeAck ==
    /\ on /\ acks /= <<>>
    /\ base' = (IF Head(acks) > base THEN Head(acks) ELSE base)
    /\ acks' = Tail(acks)
    /\ UNCHANGED <<acc, pos, wire, rcv, skip, held, got, on, cuts, gap, dropped, duped, hcut, drains, why, resumed, ucut>>

\* Cut: the carrier dies (w: a relay that drains cut it for its takeover;
\* a silence bound, a network gone on any relay): what is on it either way
\* is lost, and the frame the reader holds for its consumer.
Cut(w) ==
    /\ on /\ cuts < MaxCuts /\ ~gap
    /\ w = "drain" => drains
    /\ on' = FALSE /\ cuts' = cuts + 1 /\ wire' = <<>> /\ acks' = <<>> /\ held' = 0
    /\ hcut' = (hcut \/ held /= 0) /\ why' = w
    /\ UNCHANGED <<acc, base, pos, rcv, skip, got, gap, dropped, duped, drains, resumed, ucut>>

\* Reopen: the next carrier. On a relay that drains (mutant
\* resume-everywhere: on any relay) it resumes: FROM(base), then every
\* kept frame (mutant no-resend: the writer goes on where it was, FROM
\* naming that). Elsewhere it is unresumed: no FROM, the writer forgets
\* what it kept (what the cut lost is gone), and the raw consumer ends
\* with errHopGap once a frame went (mutant silent-gap: it goes on).
Reopen ==
    /\ ~on /\ ~gap
    /\ on' = TRUE /\ acks' = <<>>
    /\ IF drains \/ Mutant = "resume-everywhere"
         THEN /\ IF Mutant = "no-resend"
                    THEN wire' = <<[k |-> "from", v |-> pos - 1]>> /\ UNCHANGED <<pos, base>>
                    ELSE wire' = <<[k |-> "from", v |-> base]>> /\ pos' = base + 1 /\ UNCHANGED base
              /\ resumed' = TRUE /\ UNCHANGED <<gap, ucut>>
         ELSE /\ wire' = <<>> /\ base' = (IF pos - 1 > base THEN pos - 1 ELSE base) /\ UNCHANGED pos
              /\ gap' = (pos > 1 /\ Mutant /= "silent-gap")
              /\ ucut' = TRUE /\ UNCHANGED resumed
    /\ UNCHANGED <<acc, rcv, skip, held, got, cuts, dropped, duped, hcut, drains, why>>

Done == Len(got) = N

Finished == (Done \/ gap) /\ UNCHANGED vars

Next == Accept \/ Write \/ Read \/ Take \/ Ack \/ TakeAck \/ Cut("drain") \/ Cut("silence") \/ Reopen \/ Finished

Spec == Init /\ [][Next]_vars /\ WF_vars(Accept) /\ WF_vars(Write) /\ WF_vars(Read)
          /\ WF_vars(Take) /\ WF_vars(Ack) /\ WF_vars(TakeAck) /\ WF_vars(Reopen)

\* Kept: what the consumer took is 1..n in order: nothing lost,
\* duplicated or reordered, cuts or not.
Kept == \A i \in 1..Len(got) : got[i] = i
\* NoSilentGap: a gap (the share ends, loudly) only after the writer
\* dropped a frame no ACK covered or an unresumed cut; with Kept and
\* Completes the raw consumer gets every frame or errHopGap.
NoSilentGap == gap => (dropped \/ ucut)
\* ResumeOnlyWhereDrains: the hop resumes only on a relay that drains.
ResumeOnlyWhereDrains == resumed => drains
\* Completes: every frame arrives, or the share ended at a gap.
Completes == <>(Done \/ gap)

\* Witnesses (TLC must violate each).
\* Every frame arrived across a cut, a resent one skipped.
WitnessResent == ~(Done /\ cuts > 0 /\ duped)
\* A cut dropped a frame the reader held for its consumer, and every
\* frame arrived.
WitnessHeldAcrossCut == ~(Done /\ hcut)
\* A gap after a drop (K small).
WitnessGap == ~gap
\* On a relay that drains, every frame arrived across a silence cut, a
\* resent one skipped (a silence cut resumes there as a drain's does).
WitnessSilenceResumed == ~(Done /\ drains /\ why = "silence" /\ duped)
\* On a relay that does not drain, a cut ended the raw consumer loudly
\* (errHopGap), nothing dropped past K.
WitnessUnresumedGap == ~(gap /\ ~drains /\ ~dropped)
=============================================================================

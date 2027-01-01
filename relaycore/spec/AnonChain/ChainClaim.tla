------------------------------ MODULE ChainClaim ------------------------------
(* The start of a share over a carrier that is cut (README "ChainClaim.tla"). *)
(* A receiver claims a code through another relay (the entry), or at the      *)
(* code's relay (home) itself, and the two sides pair on the carrier the      *)
(* claim came up on: PAKE up, PAKE down, CONFIRM up, then CONFIRM, ADDRESS    *)
(* and OFFER down. Nothing sends a frame of it again by itself: each side     *)
(* waits for the other's. The receiver's connection is cut at any moment, up  *)
(* to Cuts times. It comes back to home: before it read the claim's answer    *)
(* with the claim's id, which only it and the relays know (ClaimCarrier.tla), *)
(* after that with the end's token, which came in the answer. Both are the    *)
(* proof that it is the same receiver; there is no other.                     *)
(* What a cut carrier held comes again on the next one when both ends of the  *)
(* hop keep it until it was read (CarrierResume.tla; its counters are one     *)
(* number a direction here). A chained carrier ends at home, not at the       *)
(* entry, so the entry says on both its legs that the receiver asked for the  *)
(* resume, and home says in the claim's answer that it does it: else one side *)
(* keeps and the other does not. A WebSocket's subprotocol says the same in   *)
(* one step (direct claims).                                                  *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Claimers,  \* who enter the code: r, the sender's receiver, and others that guessed it or read it
          Cuts,      \* cuts one behaviour takes
          Relays,    \* the relays that know the resume: subset of {"entry", "home"} (an older one does not)
          Mutant     \* "none", or a bug put back

None == "none"
Up == 2      \* frames up: PAKE, CONFIRM
Down == 4    \* frames down: PAKE, CONFIRM, ADDRESS, OFFER

VARIABLES
    box,     \* the share at home: "open", "claimed", "over"
    owner,   \* the claim id it was claimed for
    claims,  \* ghost: times it went from open to claimed
    st,      \* st[c]: "idle", "asking", "has" (the answer), "refused", "over" (it was told the start ended)
    way,     \* way[c]: the relay its live connection goes to: "entry", "home", None (cut)
    req,     \* req[c]: requests at a relay, not served yet: subset of {"entry", "home"} \X {"live", "late"}
    ans,     \* ans[c]: the claim's answer is on c's live connection
    at,      \* the carrier home serves: [c, live: its party still reads it]; c None: none
    tokleg,  \* the entry holds the token for a carrier leg it opens after its party was cut
    keepR,   \* the receiver keeps and resends (home's answer said so)
    keepH,   \* home keeps and resends on the carrier it serves (its request asked)
    upq, dnq,\* the frames on the live carrier each way
    wr,      \* frames the receiver wrote
    got,     \* the frames the receiver read, in order
    sgot,    \* the frames that reached the sender, in order
    swr,     \* frames the sender wrote (home's box)
    asked,   \* ghost: times the receiver's person was asked (the OFFER read)
    cuts

vars == <<box, owner, claims, st, way, req, ans, at, tokleg, keepR, keepH, upq, dnq, wr, got, sgot, swr, asked, cuts>>
conv == <<wr, got, sgot, swr, asked>>
Free == [c |-> None, live |-> FALSE]
Rng(a, b) == [i \in 1..(IF b >= a THEN b - a + 1 ELSE 0) |-> a + i - 1]
Mine(c) == c = owner
Vias == {"entry", "home"}

TypeOK ==
    /\ box \in {"open", "claimed", "over"} /\ owner \in Claimers \cup {None}
    /\ st \in [Claimers -> {"idle", "asking", "has", "refused", "over"}]
    /\ way \in [Claimers -> Vias \cup {None}]
    /\ req \in [Claimers -> SUBSET (Vias \X {"live", "late"})]
    /\ at \in [c : Claimers \cup {None}, live : BOOLEAN]
    /\ wr \in 0..Up /\ swr \in 0..Down

Init ==
    /\ box = "open" /\ owner = None /\ claims = 0
    /\ st = [c \in Claimers |-> "idle"] /\ way = [c \in Claimers |-> None]
    /\ req = [c \in Claimers |-> {}] /\ ans = [c \in Claimers |-> FALSE]
    /\ at = Free /\ tokleg = FALSE /\ keepR = FALSE /\ keepH = FALSE
    /\ upq = <<>> /\ dnq = <<>> /\ wr = 0 /\ got = <<>> /\ sgot = <<>> /\ swr = 0
    /\ asked = 0 /\ cuts = 0

(* c asks: first through either relay, again (cut before it read the        *)
(* answer) at home, with the same id.                                       *)
Ask(c, v) ==
    /\ \/ st[c] = "idle"
       \/ st[c] = "asking" /\ way[c] = None /\ v = "home"
    /\ st' = [st EXCEPT ![c] = "asking"] /\ way' = [way EXCEPT ![c] = v]
    /\ req' = [req EXCEPT ![c] = @ \cup {<<v, "live">>}]
    /\ UNCHANGED <<box, owner, claims, ans, at, tokleg, keepR, keepH, upq, dnq, cuts>> /\ UNCHANGED conv

(* Home resumes a carrier whose request asked: the receiver always does; the *)
(* entry passes it on when it knows how. Mutant "entry-drops-ask": it does   *)
(* not, on the carrier's leg only (home's answer already said yes).          *)
Asks(v) == v = "home" \/ ("entry" \in Relays /\ Mutant # "chain-unresumed")
Resumes(v) == "home" \in Relays /\ Asks(v)
OnLeg(v) == Resumes(v) /\ ~(v = "entry" /\ Mutant = "entry-drops-ask")
Says(v) == Resumes(v) /\ Mutant # "home-silent"

\* What home's box holds for the receiver goes on the carrier it now serves:
\* kept, from the first the receiver has not; else only what it had not written.
Serve(c, live, k) ==
    /\ at' = [c |-> c, live |-> live]
    /\ keepH' = k
    /\ upq' = <<>>
    /\ dnq' = IF live /\ k /\ keepH THEN Rng(Len(got) + 1, swr) ELSE <<>>

(* Home reads a claim: the first takes the box; the same id has the end     *)
(* again while its claimer sent nothing; any other is refused.              *)
Take(c, v, l) ==
    /\ <<v, l>> \in req[c]
    /\ req' = [req EXCEPT ![c] = @ \ {<<v, l>>}]
    /\ LET same == \/ Mine(c) /\ sgot = <<>> \* what a later one breaks: ClaimCarrier.tla, mutant late-takes
                   \/ Mutant = "any-id" /\ sgot = <<>>
           take == box = "open" \/ (box = "claimed" /\ same) \/ (Mutant = "rearm" /\ box # "over")
       IN IF take
          THEN /\ box' = "claimed" /\ owner' = c
               /\ claims' = IF box = "open" \/ Mutant = "rearm" THEN claims + 1 ELSE claims
               /\ IF v = "entry" /\ l = "late"
                  \* the entry has home's answer, and opens the carrier's leg after it
                  THEN tokleg' = TRUE /\ UNCHANGED <<at, keepH, upq, dnq, ans, way>>
                  ELSE /\ Serve(c, l = "live", OnLeg(v))
                       /\ ans' = [ans EXCEPT ![c] = IF l = "live" THEN TRUE ELSE @]
                       \* the relay ends the carrier it served before
                       /\ way' = [d \in Claimers |-> IF at.c = d /\ at.live /\ ~(d = c /\ l = "live") THEN None ELSE way[d]]
                       /\ UNCHANGED tokleg
               /\ UNCHANGED st
          ELSE /\ st' = IF l = "live" THEN [st EXCEPT ![c] = "refused"] ELSE st
               /\ way' = IF l = "live" THEN [way EXCEPT ![c] = None] ELSE way
               /\ UNCHANGED <<box, owner, claims, at, tokleg, keepH, upq, dnq, ans>>
    /\ keepR' = IF l = "live" /\ ans'[c] /\ c = owner' THEN Says(v) ELSE keepR
    /\ UNCHANGED cuts /\ UNCHANGED conv

(* The entry opens the leg for a party that is gone: home serves it, which  *)
(* ends the receiver's own carrier; nobody reads it.                        *)
LateLeg ==
    /\ tokleg /\ tokleg' = FALSE /\ box = "claimed"
    /\ Serve(owner, FALSE, OnLeg("entry") /\ keepH)
    /\ way' = [d \in Claimers |-> IF at.c = d /\ at.live THEN None ELSE way[d]]
    /\ UNCHANGED <<box, owner, claims, st, req, ans, keepR, cuts>> /\ UNCHANGED conv

\* The receiver reads the answer: the token.
Read(c) ==
    /\ st[c] = "asking" /\ ans[c] /\ way[c] # None
    /\ st' = [st EXCEPT ![c] = "has"] /\ ans' = [ans EXCEPT ![c] = FALSE]
    /\ UNCHANGED <<box, owner, claims, way, req, at, tokleg, keepR, keepH, upq, dnq, cuts>> /\ UNCHANGED conv

(* Cut after the answer, it opens the next carrier at home with the token;  *)
(* what it wrote and home did not read goes again. Mutant "no-skip": home   *)
(* takes a frame it already has once more.                                  *)
Reopen(c) ==
    /\ st[c] = "has" /\ way[c] = None /\ box = "claimed" /\ Mine(c)
    /\ way' = [way EXCEPT ![c] = "home"]
    /\ at' = [c |-> c, live |-> TRUE]
    /\ LET n == IF Mutant = "no-skip" THEN 0 ELSE Len(sgot) IN upq' = IF keepR THEN Rng(n + 1, wr) ELSE <<>>
    /\ LET n == IF Mutant = "no-skip" THEN 0 ELSE Len(got) IN dnq' = IF keepH THEN Rng(n + 1, swr) ELSE <<>>
    /\ UNCHANGED <<box, owner, claims, st, req, ans, tokleg, keepR, keepH, cuts>> /\ UNCHANGED conv

On(c) == at.c = c /\ at.live /\ way[c] # None
InTurn == wr = 0 \/ (wr = 1 /\ Len(got) >= 1)
\* The receiver writes its next frame: PAKE at once, CONFIRM after the sender's PAKE.
Write(c) ==
    /\ st[c] = "has" /\ On(c) /\ wr < Up /\ InTurn
    /\ wr' = wr + 1 /\ upq' = Append(upq, wr + 1)
    /\ UNCHANGED <<box, owner, claims, st, way, req, ans, at, tokleg, keepR, keepH, dnq, got, sgot, swr, asked, cuts>>
\* A side that reads a frame past one it never had ends the start, and both
\* are told (a word that does not open, a frame out of turn).
Gap(q, have) == Head(q) > Len(have) + 1
EndsAtGap(c) ==
    /\ On(c) /\ box = "claimed"
    /\ (upq # <<>> /\ Gap(upq, sgot)) \/ (st[c] = "has" /\ dnq # <<>> /\ Gap(dnq, got))
    /\ box' = "over" /\ st' = [st EXCEPT ![c] = "over"] /\ way' = [way EXCEPT ![c] = None]
    /\ UNCHANGED <<owner, claims, req, ans, at, tokleg, keepR, keepH, upq, dnq, cuts>> /\ UNCHANGED conv
\* Home reads a frame and hands it to the sender.
HomeRead(c) ==
    /\ On(c) /\ upq # <<>> /\ ~Gap(upq, sgot)
    /\ sgot' = Append(sgot, Head(upq)) /\ upq' = Tail(upq)
    /\ UNCHANGED <<box, owner, claims, st, way, req, ans, at, tokleg, keepR, keepH, dnq, wr, got, swr, asked, cuts>>
\* The sender's part: its PAKE for the receiver's, the rest once it confirmed.
Say == IF Len(sgot) = 0 THEN 0 ELSE IF Len(sgot) = 1 THEN 1 ELSE Down
SenderSays ==
    /\ box = "claimed" /\ swr < Say /\ swr' = swr + 1
    /\ dnq' = IF at.c # None THEN Append(dnq, swr + 1) ELSE dnq
    \* with no carrier it waits in the box: the next one starts with it
    /\ at.c # None
    /\ UNCHANGED <<box, owner, claims, st, way, req, ans, at, tokleg, keepR, keepH, upq, wr, got, sgot, asked, cuts>>
Take1(c) ==
    /\ st[c] = "has" /\ On(c) /\ dnq # <<>> /\ ~Gap(dnq, got)
    /\ got' = Append(got, Head(dnq)) /\ dnq' = Tail(dnq)
    /\ asked' = IF Head(dnq) = Down THEN asked + 1 ELSE asked
    /\ UNCHANGED <<box, owner, claims, st, way, req, ans, at, tokleg, keepR, keepH, upq, wr, sgot, swr, cuts>>

\* c's connection is cut, whatever is on it. A request that left is late.
Cut(c) ==
    /\ cuts < Cuts /\ cuts' = cuts + 1 /\ way[c] # None
    /\ way' = [way EXCEPT ![c] = None] /\ ans' = [ans EXCEPT ![c] = FALSE]
    /\ \E lost \in BOOLEAN :
         req' = [req EXCEPT ![c] = {<<x[1], "late">> : x \in IF lost THEN {y \in @ : y[2] = "late"} ELSE @}]
    /\ IF at.c = c THEN at' = [at EXCEPT !.live = FALSE] /\ upq' = <<>> /\ dnq' = <<>>
                   ELSE UNCHANGED <<at, upq, dnq>>
    /\ UNCHANGED <<box, owner, claims, st, tokleg, keepR, keepH>> /\ UNCHANGED conv
\* Home finds a carrier nobody reads dead.
Finds ==
    /\ at.c # None /\ ~at.live /\ at' = Free /\ dnq' = <<>> /\ upq' = <<>>
    /\ UNCHANGED <<box, owner, claims, st, way, req, ans, tokleg, keepR, keepH, cuts>> /\ UNCHANGED conv

Started == Len(got) = Down
\* Nothing on the way and nobody's turn: a frame was lost for good.
Stuck(c) == st[c] = "has" /\ On(c) /\ ~Started /\ upq = <<>> /\ dnq = <<>> /\ ~(wr < Up /\ InTurn) /\ swr = Say
(* Each side's wait for the other's next frame is bounded (HandshakeWait).  *)
(* Mutant "no-bound": the wait for the ADDRESS and the OFFER was not.       *)
GiveUp(c) ==
    /\ Stuck(c) /\ box = "claimed"
    /\ Mutant = "no-bound" => Len(got) < 2
    /\ box' = "over" /\ st' = [st EXCEPT ![c] = "over"] /\ way' = [way EXCEPT ![c] = None]
    /\ UNCHANGED <<owner, claims, req, ans, at, tokleg, keepR, keepH, upq, dnq, cuts>> /\ UNCHANGED conv

Next ==
    \/ \E c \in Claimers :
         \/ \E v \in Vias : Ask(c, v) \/ \E l \in {"live", "late"} : Take(c, v, l)
         \/ Read(c) \/ Reopen(c) \/ Write(c) \/ HomeRead(c) \/ Take1(c) \/ Cut(c) \/ GiveUp(c) \/ EndsAtGap(c)
    \/ SenderSays \/ LateLeg \/ Finds

Spec == Init /\ [][Next]_vars
Fair ==
    /\ \A c \in Claimers :
         /\ WF_vars(\E v \in Vias : Ask(c, v)) /\ WF_vars(\E v \in Vias, l \in {"live", "late"} : Take(c, v, l))
         /\ WF_vars(Read(c)) /\ WF_vars(Reopen(c)) /\ WF_vars(Write(c)) /\ WF_vars(HomeRead(c))
         /\ WF_vars(Take1(c)) /\ WF_vars(GiveUp(c)) /\ WF_vars(EndsAtGap(c))
    /\ WF_vars(SenderSays) /\ WF_vars(LateLeg) /\ WF_vars(Finds)
LiveSpec == Spec /\ Fair

-----------------------------------------------------------------------------
\* The code is taken once, for one claimer: nobody has a second guess at it.
OneGuess == claims <= 1
\* Only the claimer that took it is ever served, or has the token.
OnlyItsOwn == /\ at.c # None => at.c = owner
              /\ \A c \in Claimers : st[c] = "has" => c = owner
\* The sender and the receiver read each frame once, in order: one PAKE is
\* answered, one confirmation judged, one offer shown.
EachOnce == /\ \A i \in DOMAIN sgot : sgot[i] = i
            /\ \A i \in DOMAIN got : got[i] = i
OneQuestion == asked <= 1
\* A frame is lost for good only where a relay does not know the resume.
NeverLost == Relays = Vias => box # "over" /\ \A c \in Claimers : ~Stuck(c)
\* The receiver that owns the box is never refused it.
NeverBurned == \A c \in Claimers : st[c] = "refused" => c # owner

\* The one that took the code starts, however it was cut; and wherever a
\* frame may be lost (an older relay), it is told.
Starts == <>(Started \/ box = "over")
AlwaysStarts == <>Started

\* Witnesses, each violated.
W_CutAndStarted == ~(Started /\ cuts = Cuts)
W_AskedAgain == ~(claims = 1 /\ Started /\ <<"entry", "late">> \notin req[owner] /\ way[owner] = "home" /\ cuts > 0)
W_LateLeg == ~(tokleg /\ Len(got) > 0)
W_OtherRefused == ~(\E c \in Claimers : st[c] = "refused" /\ Started)
W_Lost == ~(\E c \in Claimers : Stuck(c))
=============================================================================

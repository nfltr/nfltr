------------------------------ MODULE SharePark ------------------------------
(***************************************************************************)
(* A share whose app is paused by its phone, and goes on (spec/README.md   *)
(* "SharePark.tla"). From the pairing on, an end that is about to be       *)
(* suspended says PARK: a control word sealed under its direction's  *)
(* key with the next sequence number, on a frame kind the relay reads. The *)
(* relay then keeps the share P for that end instead of its Abandon; the   *)
(* other end, once it opened the word, waits P by a timer of its own       *)
(* instead of its PeerLeftAfter. The end that comes back attaches with its *)
(* token and says BACK, sealed the same way: only that word ends the       *)
(* pause at the other end, and the transfer goes on from the receiver's    *)
(* verified offset on a new session. The box's deadline D is never moved.  *)
(* An end that vanishes with no PARK keeps today's bounds (ShareGone.tla). *)
(* Open: the share starts with its code made and nobody there. The sender  *)
(* may be paused then too. No key exists yet, so its PARK and BACK say     *)
(* nothing but their kind, to the relay alone: the code stays claimable,   *)
(* the one claim waits at the relay, and the relay tells the claimer of    *)
(* the pause. That word is believed until the pairing only, and buys the   *)
(* relay at most P of the claimer's time. Nothing is judged while the      *)
(* sender is away. The code's own life U is never moved.                   *)
(* Time is ticks: a word on a live carrier takes less than one, and a      *)
(* timer fires at its time. Hostile: the relay is the attacker: it holds   *)
(* back, repeats, forges and drops what it likes, and ends nothing.        *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    N,         \* PeerLeftAfter (ticks)
    AB,        \* the relay's Abandon, AB > N
    P,         \* one park, P > AB
    D,         \* the box's deadline from the start
    Units,     \* data units of the transfer
    MaxParks,  \* parks an end says at most
    Parkers,   \* the ends whose phone may suspend them
    MaxCuts,   \* carrier cuts beside those a suspension makes
    Cap,       \* parked shares one source may have
    Others,    \* other shares of the source park too
    QMax,      \* PARK and BACK words waiting for one end, past which a PARK is refused
    Dies,      \* an end's process may be killed
    Hostile,   \* the relay is the attacker
    Open,      \* the share starts before its claim; else it is paired
    U,         \* the unclaimed code's life
    H,         \* the relay's bound on a pairing
    W,         \* an end's own bound on it, W > H
    Mutant     \* "none", or a bug put back

E == {"S", "R"}
o(e) == IF e = "S" THEN "R" ELSE "S"

VARIABLES
    run,    \* run, parking (PARK said, no answer), parked, end
    why,    \* how the end ended ("": it has not)
    ice,    \* the phone suspended the app: it takes no step
    dead,   \* the process was killed: it never comes back
    att,    \* the relay holds a carrier of the end
    up,     \* words on the end's carrier the relay has not read
    pend,   \* the last PARK or BACK the end sealed, kept until the relay is known to have it
    told,   \* what the relay said on this carrier of the end's park: none, yes, no, full
    so, si, \* next sequence number sealed, next to open
    view,   \* what the end knows of the other: here, away (told detached), paused (opened its PARK)
    pt,     \* ticks awake in that view
    gr,     \* the parks of its own the end's timer gave N more for (Return)
    box,    \* the relay's box: up, or why it ended
    age,    \* ticks since the start
    rpk,    \* the relay holds a park of the end
    rc,     \* ticks since that PARK, else since the end detached; it stands once the box ended and the end attached
    keep,   \* the box ended, but the end's token still answers why
    q,      \* words the relay holds for the end
    cnt,    \* the source's parked shares as the relay counts them
    oth,    \* those of other shares
    sess,   \* a data session is up
    fly,    \* units on it
    cur,    \* the sender's next unit - 1 on it
    got,    \* the receiver's verified offset
    out,    \* what it wrote, in order
    kept,   \* it committed every unit
    parks, backs, cuts,
    ent,    \* ghost: times the end's view became paused, and times it came back from there
    res,
    hold,   \* ghost: ticks awake in paused, all parks together
    early,  \* ghost: a bound ended a share whose parked end was inside its park
    bw,     \* ghost: a BACK has waited a tick for the end
    lostw,  \* ghost: a parked end that came back inside its park was not told why the share ended
    stage,  \* open (nobody claimed it), claimed (one did; no key yet), paired
    words,  \* the claimer has the code's words, or guesses
    seen,   \* the sender read the claimer's first message
    hs,     \* ticks of the pairing at the relay, none while an end is parked
    wt,     \* each end's own ticks of waiting for it, none while it knows the other paused
    aw,     \* the sender's ticks awake since it came back (N: enough)
    un,     \* ghost: the end took the relay's word for a pause
    claims, \* ghost: claims taken
    absent, \* ghost: a claim was judged while the sender was away
    unsaid, \* ghost: a claimer waited a tick for a paused sender and was not told
    fresh,  \* ghost: a BACK was read in this tick
    astray  \* the carrier an end had left took the message that waited for it: nobody reads it

evars == <<run, why, ice, dead, so, si, view, pt>>
cvars == <<att, up, pend, told>>
rvars == <<box, age, rpk, rc, keep, q, cnt, oth>>
dvars == <<sess, fly, cur, got, out, kept>>
gvars == <<bw, gr, parks, backs, cuts, ent, res, hold, early, lostw>>
bvars == <<stage, words, seen, hs, wt, aw, un, claims, absent, unsaid, fresh, astray>>
vars == <<evars, cvars, rvars, dvars, gvars, bvars>>

M(m) == Mutant = m
Word(k, n) == [k |-> k, n |-> n, sealed |-> TRUE]
Plain(k) == [k |-> k, n |-> 0, sealed |-> FALSE]   \* a CLOSE, or a word the relay made up

Init ==
    /\ run = [e \in E |-> "run"] /\ why = [e \in E |-> ""]
    /\ ice = [e \in E |-> FALSE] /\ dead = [e \in E |-> FALSE]
    /\ att = [e \in E |-> e = "S" \/ ~Open] /\ up = [e \in E |-> <<>>]
    /\ pend = [e \in E |-> <<>>] /\ told = [e \in E |-> "none"]
    /\ so = [e \in E |-> 1] /\ si = [e \in E |-> 1]
    /\ view = [e \in E |-> "here"] /\ pt = [e \in E |-> 0]
    /\ box = "up" /\ age = 0
    /\ rpk = [e \in E |-> FALSE] /\ rc = [e \in E |-> 0] /\ keep = [e \in E |-> FALSE]
    /\ q = [e \in E |-> <<>>] /\ cnt = 0 /\ oth = 0
    /\ sess = ~Open /\ fly = <<>> /\ cur = 0 /\ got = 0 /\ out = <<>> /\ kept = FALSE
    /\ parks = [e \in E |-> 0] /\ backs = [e \in E |-> 0] /\ cuts = 0
    /\ ent = [e \in E |-> 0] /\ res = [e \in E |-> 0] /\ hold = [e \in E |-> 0] /\ gr = [e \in E |-> 0]
    /\ early = FALSE /\ lostw = FALSE /\ bw = [e \in E |-> FALSE]
    /\ stage = (IF Open THEN "open" ELSE "paired") /\ words = TRUE /\ seen = ~Open /\ hs = 0
    /\ wt = [e \in E |-> 0] /\ aw = N /\ un = [e \in E |-> FALSE]
    /\ claims = 0 /\ absent = FALSE /\ unsaid = FALSE /\ fresh = FALSE /\ astray = FALSE

Paired == stage = "paired"
There(e) == e = "S" \/ stage # "open"   \* before the claim there is no receiver
Awake(e) == There(e) /\ run[e] # "end" /\ ~ice[e] /\ ~dead[e]
AnyParked == rpk["S"] \/ rpk["R"]

\* The data session ends: what is on it is lost. Mutant old-session-lives:
\* it is still read beside the next one.
CutData ==
    /\ sess' = FALSE
    /\ fly' = IF M("old-session-lives") THEN fly ELSE <<>>
    /\ UNCHANGED <<cur, got, out, kept>>

\* e's carrier is gone, and with it what it was told of the other's carriers
\* (ShareGone.tla OwnBreak); a pause it opened stays.
Forgets(e) ==
    /\ view' = [view EXCEPT ![e] = IF @ = "away" THEN "here" ELSE @]
    /\ pt' = [pt EXCEPT ![e] = IF view[e] = "away" THEN 0 ELSE @]

\* A receiver that committed keeps its files however the share ends.
Said(e, w) == IF e = "R" /\ kept THEN "done" ELSE w

\* e ends with w. tell: its CLOSE for the other end (<<>>: none).
Finish(e, w) == run' = [run EXCEPT ![e] = "end"] /\ why' = [why EXCEPT ![e] = Said(e, w)]

\* e's CLOSE k through the relay: the box ends, a parked end reads it when
\* it comes back.
Close(e, k) ==
    IF box = "up" /\ att[e] /\ ~Hostile
    THEN /\ box' = "closed" /\ q' = [q EXCEPT ![o(e)] = IF There(o(e)) THEN Append(@, Plain(k)) ELSE @]
         /\ keep' = [x \in E |-> x = o(e) /\ (att[x] \/ (rpk[x] /\ ~M("end-forgotten")))]
         /\ cnt' = IF AnyParked /\ ~M("cap-leak") THEN cnt - 1 ELSE cnt
         /\ rpk' = [x \in E |-> FALSE]
    ELSE UNCHANGED <<box, q, keep, cnt, rpk>>

\* --- The end that is paused. ---

\* The phone is about to suspend the app: PARK. Its sessions end here. A
\* claimer that is not paired yet says it only while it waits for a paused
\* sender (the person asks them to come back, in another app).
Park(e) ==
    /\ e = "R" /\ ~Paired => view["R"] = "paused"
    /\ e \in Parkers /\ Awake(e) /\ run[e] = "run" /\ att[e] /\ up[e] = <<>> /\ box = "up" /\ parks[e] < MaxParks
    /\ run' = [run EXCEPT ![e] = "parking"]
    /\ LET w == IF Paired THEN Word("PARK", so[e]) ELSE Plain("PARK") IN
       up' = [up EXCEPT ![e] = <<w>>] /\ pend' = [pend EXCEPT ![e] = <<w>>]
    /\ told' = [told EXCEPT ![e] = "none"]
    /\ so' = [so EXCEPT ![e] = IF Paired THEN @ + 1 ELSE @] /\ parks' = [parks EXCEPT ![e] = @ + 1]
    /\ CutData
    /\ UNCHANGED <<bw, gr, why, ice, dead, si, view, pt, att, rvars, backs, cuts, ent, res, hold, early, lostw>>

\* The relay's answer to it: held, or refused (the source's cap, or too many
\* words wait): then the share ends as today, with a CLOSE "suspended".
Answer(e) ==
    /\ Awake(e) /\ run[e] = "parking" /\ att[e] /\ told[e] \in {"yes", "full"}
    /\ IF told[e] = "yes"
       THEN /\ run' = [run EXCEPT ![e] = "parked"]
            /\ UNCHANGED <<why, q, box, att, keep, cnt, rpk>>
       ELSE /\ Finish(e, "suspended") /\ Close(e, "suspended") /\ att' = [att EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<ice, dead, so, si, view, pt, up, pend, told, age, rc, oth, dvars, gvars>>

\* The phone suspends the app (whatever was answered) and kills its
\* sockets: words the relay has not read go with them, and what the end was
\* told of the other's carriers (Forgets): its 20 s start again when it is back.
Freeze(e) ==
    /\ Awake(e) /\ run[e] \in {"parking", "parked"}
    /\ ice' = [ice EXCEPT ![e] = TRUE] /\ att' = [att EXCEPT ![e] = FALSE] /\ up' = [up EXCEPT ![e] = <<>>]
    /\ rc' = [rc EXCEPT ![e] = IF rpk[e] \/ ~att[e] \/ box # "up" THEN @ ELSE 0]
    /\ Forgets(e)
    /\ UNCHANGED <<run, why, dead, so, si, pend, told, box, age, rpk, keep, q, cnt, oth, dvars, gvars>>

\* The app runs again. If the other end was paused too, its BACK may wait at
\* the relay: this end's timer leaves it N awake at least to read that first
\* (mutant late-on-return: it does not), once a park: the phone may wake the
\* app any number of times (mutant grace-each-wake).
Return(e) ==
    /\ ice[e] /\ ~dead[e] /\ run[e] # "end"
    /\ ice' = [ice EXCEPT ![e] = FALSE]
    /\ LET late == view[e] = "paused" /\ pt[e] > P - N /\ ~M("late-on-return")
                   /\ (gr[e] < parks[e] \/ M("grace-each-wake")) IN
       /\ pt' = [pt EXCEPT ![e] = IF late THEN P - N ELSE @]
       /\ gr' = [gr EXCEPT ![e] = IF late THEN parks[e] ELSE @]
    /\ UNCHANGED <<bw, run, why, dead, so, si, view, cvars, rvars, dvars, parks, backs, cuts, ent, res, hold, early, lostw>>

\* An awake end attaches again with its token. The relay says first whether
\* it holds a park of this end; the end sends its last PARK or BACK again,
\* the same sealed bytes, when that says the relay never read it. Mutant
\* blind-back: it does not look, and its next word leaves a gap.
\* The relay replaces the carrier before in this step: it may still be served
\* for a moment, but takes nothing that waits for the end (Left).
Attach(e) ==
    /\ Awake(e) /\ ~att[e] /\ (box = "up" \/ keep[e])
    /\ att' = [att EXCEPT ![e] = TRUE]
    /\ told' = [told EXCEPT ![e] = IF rpk[e] THEN "yes" ELSE "none"]
    /\ up' = [up EXCEPT ![e] =
          IF M("blind-back") \/ pend[e] = <<>> THEN <<>>
          ELSE IF (pend[e][1].k = "PARK") # rpk[e] THEN pend[e] ELSE <<>>]
    /\ rc' = [rc EXCEPT ![e] = IF rpk[e] \/ box # "up" THEN @ ELSE 0]
    /\ UNCHANGED <<evars, pend, box, age, rpk, keep, q, cnt, oth, dvars, gvars>>

\* Mutant left-carrier-takes: the carrier a paused end had left takes the
\* claimer's first message as the end's new one replaces it.
Left(e) ==
    /\ M("left-carrier-takes") /\ e = "S" /\ rpk[e] /\ stage = "claimed" /\ ~seen
    /\ Attach(e) /\ astray' = TRUE

\* BACK: the end is there again, whether it was suspended or not. Only once
\* the relay has its PARK.
Back(e) ==
    /\ Awake(e) /\ run[e] \in {"parking", "parked"} /\ att[e] /\ box = "up" /\ up[e] = <<>>
    /\ told[e] = "yes" \/ M("blind-back") \/ Hostile
    /\ run' = [run EXCEPT ![e] = "run"]
    /\ LET w == IF Paired THEN Word("BACK", so[e]) ELSE Plain("BACK") IN
       up' = [up EXCEPT ![e] = <<w>>] /\ pend' = [pend EXCEPT ![e] = <<w>>]
    /\ so' = [so EXCEPT ![e] = IF Paired THEN @ + 1 ELSE @] /\ backs' = [backs EXCEPT ![e] = @ + 1]
    /\ UNCHANGED <<bw, why, ice, dead, si, view, pt, att, told, rvars, dvars, gr, parks, cuts, ent, res, hold, early, lostw>>

\* The box is gone and no longer answers: an end that comes back from a
\* park says the pause outlasted the share, any other that the relay lost it.
Unknown(e) ==
    /\ Awake(e) /\ ~att[e] /\ box # "up" /\ ~keep[e]
    /\ Finish(e, IF run[e] \in {"parking", "parked"} THEN "pause-over" ELSE "gone")
    /\ lostw' = (lostw \/ (run[e] = "parked" /\ rc[e] < P))
    /\ UNCHANGED <<bw, ice, dead, so, si, view, pt, cvars, rvars, dvars, gr, parks, backs, cuts, ent, res, hold, early>>

\* --- The honest relay. ---

\* The box ends for reason r. A parked end's token answers until its park is
\* over (mutant end-forgotten: it goes with the box, as a detached end's).
EndBox(r) ==
    /\ box' = r
    /\ keep' = [e \in E |-> IF M("end-forgotten") THEN att[e] ELSE att[e] \/ (rpk[e] /\ rc[e] < P)]
    /\ cnt' = IF AnyParked /\ ~M("cap-leak") THEN cnt - 1 ELSE cnt
    /\ rpk' = [e \in E |-> FALSE]

QHas(e) == Len(q[e]) >= QMax
Room(e) == /\ AnyParked \/ cnt < Cap \/ M("cap-unchecked")
           /\ e = "R" /\ ~Paired => rpk["S"]
Queued(w, e) == IF w.sealed THEN [q EXCEPT ![o(e)] = Append(@, w)] ELSE q

\* The relay reads a word. PARK and BACK do not wait for the other end's
\* room (mutant window-holds-back: BACK does, and a park the end has left
\* runs out).
Take(e) ==
    /\ ~Hostile /\ att[e] /\ up[e] # <<>> /\ box = "up"
    /\ LET w == Head(up[e]) IN
       /\ w.k = "BACK" /\ M("window-holds-back") => q[o(e)] = <<>>
       /\ up' = [up EXCEPT ![e] = Tail(@)]
       /\ IF w.k = "PARK"
          THEN IF Room(e) /\ ~QHas(o(e))
               THEN /\ rpk' = [rpk EXCEPT ![e] = TRUE] /\ rc' = [rc EXCEPT ![e] = 0]
                    /\ cnt' = IF AnyParked THEN cnt ELSE cnt + 1
                    /\ told' = [told EXCEPT ![e] = "yes"]
                    /\ q' = Queued(w, e)
               ELSE told' = [told EXCEPT ![e] = "full"] /\ UNCHANGED <<rpk, rc, cnt, q>>
          ELSE /\ rpk' = [rpk EXCEPT ![e] = FALSE] /\ rc' = [rc EXCEPT ![e] = 0]
               /\ cnt' = IF rpk[e] /\ ~rpk[o(e)] /\ ~M("cap-leak") THEN cnt - 1 ELSE cnt
               /\ told' = [told EXCEPT ![e] = "none"]
               /\ q' = Queued(w, e)
    /\ UNCHANGED <<evars, pend, att, box, age, keep, oth, dvars, gvars>>

\* The relay's bounds: the deadline (mutant park-extends-life: not while
\* parked), a park (mutant relay-no-bound), Abandon for an end that said
\* nothing (mutants abandon-parked: a parked end's too; vanish-parks: it
\* gets a park's time; held-word-ends: a word that waits for a parked end
\* counts as one the other end does not read).
Over(e) == rpk[e] /\ rc[e] >= P /\ ~M("relay-no-bound")
Gone(e) ==
    \/ There(e) /\ ~rpk[e] /\ ~att[e] /\ rc[e] >= IF M("vanish-parks") THEN P ELSE AB
    \/ M("abandon-parked") /\ rpk[e] /\ ~att[e] /\ rc[e] >= AB
    \/ M("held-word-ends") /\ rpk[e] /\ q[e] # <<>> /\ rc[e] >= AB
Life == IF stage = "open" THEN U ELSE D
Expired == age >= Life /\ ~(M("park-extends-life") /\ AnyParked)
\* The pairing's bound stands while an end is parked, and starts again with
\* its BACK (mutant pairing-runs-on: it does neither).
Stalled == stage = "claimed" /\ hs >= H /\ (~AnyParked \/ M("pairing-runs-on"))
RelayDue == ~Hostile /\ box = "up" /\ (Expired \/ Stalled \/ \E e \in E : Over(e) \/ Gone(e))

RelayEnds ==
    /\ RelayDue
    /\ EndBox(CASE Expired -> "expired" [] \E e \in E : Over(e) -> "pause-over" [] Stalled -> "stalled" [] OTHER -> "gone")
    /\ early' = (early \/ (~Expired /\ ~(\E e \in E : Over(e))
                           /\ \/ \E e \in E : Gone(e) /\ rpk[e] /\ rc[e] < P
                              \/ Stalled /\ (AnyParked \/ fresh)))
    /\ UNCHANGED <<bw, evars, cvars, age, rc, q, oth, dvars, gr, parks, backs, cuts, ent, res, hold, lostw>>

\* A kept token goes once the park it was kept for is over.
Forget(e) ==
    /\ keep[e] /\ rc[e] >= P
    /\ keep' = [keep EXCEPT ![e] = FALSE] /\ q' = [q EXCEPT ![e] = <<>>] /\ att' = [att EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<evars, up, pend, told, box, age, rpk, rc, cnt, oth, dvars, gvars>>

\* Another share of the source, a running one, parks at the cap: a parked
\* share that nobody claimed is ended for it, and one that is claimed never is
\* (mutant drops-claimed).
Evicted ==
    /\ Others /\ ~Hostile /\ box = "up" /\ cnt >= Cap /\ oth < Cap /\ AnyParked
    /\ stage = "open" \/ M("drops-claimed")
    /\ box' = "full" /\ rpk' = [e \in E |-> FALSE] /\ oth' = oth + 1
    /\ keep' = [e \in E |-> att[e] \/ (rpk[e] /\ rc[e] < P)]
    /\ UNCHANGED <<evars, cvars, age, rc, q, cnt, dvars, gvars>>

\* Other shares of the same source park and come back.
Other ==
    /\ Others /\ ~Hostile
    /\ \/ oth < Cap /\ (cnt < Cap \/ M("cap-unchecked")) /\ oth' = oth + 1 /\ cnt' = cnt + 1
       \/ oth > 0 /\ oth' = oth - 1 /\ cnt' = cnt - 1
    /\ UNCHANGED <<evars, cvars, box, age, rpk, rc, keep, q, dvars, gvars>>

\* --- The end that is awake. ---

\* The relay's notice of the other end's carriers (ShareGone.tla). It moves
\* nothing while the end knows the other is paused (mutant left-while-paused:
\* the 20 s timer runs beside it; back-by-notice: attached ends the pause;
\* park-by-notice: the relay's own word starts one). Before the pairing the
\* relay's word is all there is (Told).
Notice(e) ==
    /\ Awake(e) /\ att[e] /\ box = "up" /\ stage # "open"
    /\ LET a == IF Hostile THEN BOOLEAN ELSE {att[o(e)]} IN
       \E here \in a :
       \/ /\ view[e] = "here" /\ ~here
          /\ view' = [view EXCEPT ![e] = "away"] /\ pt' = [pt EXCEPT ![e] = 0] /\ UNCHANGED <<ent, res>>
       \/ /\ view[e] = "away" /\ here
          /\ view' = [view EXCEPT ![e] = "here"] /\ pt' = [pt EXCEPT ![e] = 0] /\ UNCHANGED <<ent, res>>
       \/ /\ M("left-while-paused") /\ view[e] = "paused" /\ ~here
          /\ view' = [view EXCEPT ![e] = "away"] /\ pt' = [pt EXCEPT ![e] = 0] /\ UNCHANGED <<ent, res>>
       \/ /\ M("back-by-notice") /\ view[e] = "paused" /\ here
          /\ view' = [view EXCEPT ![e] = "here"] /\ pt' = [pt EXCEPT ![e] = 0]
          /\ res' = [res EXCEPT ![e] = @ + 1] /\ UNCHANGED ent
       \/ /\ M("park-by-notice") /\ Hostile /\ ent[e] <= parks[o(e)] /\ view[e] # "paused"
          /\ view' = [view EXCEPT ![e] = "paused"] /\ pt' = [pt EXCEPT ![e] = 0]
          /\ ent' = [ent EXCEPT ![e] = @ + 1] /\ UNCHANGED res
    /\ UNCHANGED <<bw, run, why, ice, dead, so, si, cvars, rvars, dvars, gr, parks, backs, cuts, hold, early, lostw>>

\* Before the pairing the relay says that the other end is paused, and since
\* when, or back; its own clock counts all such pauses as one (mutant
\* told-again: each anew). Mutant claimer-not-told: it does not say.
\* A pause after a pause is said too, though the end missed the BACK between.
SaysParked(e) == /\ stage = "claimed" /\ box = "up" /\ att[e] /\ Awake(e) /\ rpk[o(e)] /\ ~M("claimer-not-told")
                 /\ view[e] # "paused" \/ pt[e] > rc[o(e)]
SaysBack(e) == stage = "claimed" /\ box = "up" /\ att[e] /\ Awake(e) /\ view[e] = "paused" /\ ~rpk[o(e)]
Told(e) ==
    /\ \/ /\ SaysParked(e) \/ (Hostile /\ stage = "claimed" /\ att[e] /\ Awake(e) /\ view[e] # "paused")
          /\ view' = [view EXCEPT ![e] = "paused"] /\ un' = [un EXCEPT ![e] = TRUE]
          /\ pt' = [pt EXCEPT ![e] = IF Hostile THEN 0 ELSE rc[o(e)]]
          /\ UNCHANGED wt
       \/ /\ SaysBack(e) \/ (Hostile /\ stage = "claimed" /\ att[e] /\ Awake(e) /\ view[e] = "paused")
          /\ view' = [view EXCEPT ![e] = "here"] /\ pt' = [pt EXCEPT ![e] = 0]
          /\ wt' = [wt EXCEPT ![e] = IF Hostile THEN @ ELSE 0] /\ UNCHANGED un
    /\ UNCHANGED <<run, why, ice, dead, so, si, cvars, rvars, dvars, gvars, stage, words, seen, hs, aw, claims, absent, unsaid, fresh, astray>>

\* The end reads the next word. A sealed one opens at its number only
\* (mutant any-number: at any, so one the relay repeats opens again); one
\* that does not open ends the share as damaged. A CLOSE is not sealed: it
\* can only end the share, never complete it.
Opens(e, w) == w.sealed /\ (w.n = si[e] \/ M("any-number"))
Read(e) ==
    /\ Awake(e) /\ att[e] /\ q[e] # <<>> /\ (box = "up" \/ keep[e] \/ Hostile)
    /\ LET w == Head(q[e]) IN
       /\ q' = [q EXCEPT ![e] = Tail(@)] /\ bw' = [bw EXCEPT ![e] = @ /\ w.k # "BACK"]
       /\ CASE w.k \in {"PARK", "BACK"} /\ Opens(e, w) ->
                 /\ si' = [si EXCEPT ![e] = w.n + 1]
                 /\ view' = [view EXCEPT ![e] = IF w.k = "PARK" THEN "paused" ELSE "here"]
                 /\ pt' = [pt EXCEPT ![e] = 0]
                 /\ ent' = [ent EXCEPT ![e] = IF w.k = "PARK" THEN @ + 1 ELSE @]
                 /\ res' = [res EXCEPT ![e] = IF w.k = "BACK" THEN @ + 1 ELSE @]
                 /\ IF w.k = "PARK" THEN CutData ELSE UNCHANGED dvars
                 /\ UNCHANGED <<run, why, att>>
            [] OTHER ->
                 /\ Finish(e, IF w.k \in {"PARK", "BACK"} THEN "damaged"
                              ELSE IF w.k = "done" THEN "ended" ELSE w.k)
                 /\ att' = [att EXCEPT ![e] = FALSE]
                 /\ UNCHANGED <<si, view, pt, ent, res, dvars>>
    /\ UNCHANGED <<ice, dead, so, up, pend, told, box, age, rpk, rc, keep, cnt, oth, gr, parks, backs, cuts, hold, early, lostw>>

\* Nothing more to read: the relay's END, and why.
ReadEnd(e) ==
    /\ Awake(e) /\ att[e] /\ box # "up" /\ q[e] = <<>>
    /\ Finish(e, box) /\ att' = [att EXCEPT ![e] = FALSE]
    /\ keep' = [keep EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<ice, dead, so, si, view, pt, up, pend, told, box, age, rpk, rc, q, cnt, oth, dvars, gvars>>

\* The end's timers: the other end detached for N, or its pause lasted P.
\* They count the time this end is awake: one paused itself is not late when
\* it comes back (mutant frozen-clock: they run on while it is suspended). Mutant no-own-bound: a paused other
\* end has only the relay's bound.
LeftDue(e) == Awake(e) /\ view[e] = "away" /\ pt[e] >= N
OverDue(e) == /\ Awake(e) /\ view[e] = "paused" /\ ~M("no-own-bound")
              /\ pt[e] >= P \/ (~Paired /\ hold[e] >= P + N * parks[e] /\ ~M("told-again"))
Timer(e) ==
    /\ LeftDue(e) \/ OverDue(e)
    /\ Finish(e, IF LeftDue(e) THEN "left" ELSE "pause-over")
    /\ Close(e, IF LeftDue(e) THEN "left" ELSE "pause-over")
    /\ att' = [att EXCEPT ![e] = FALSE]
    \* early: the other end is inside its park (a PARK the relay read in this
    \* same tick is as late as one after it), or is back and its BACK waited here;
    \* not a claimer's P, over by several pauses of a sender that never paired
    /\ early' = (early \/ (~Hostile /\ box = "up" /\ ((rpk[o(e)] /\ rc[o(e)] \in 1..(P - 1)) \/ (OverDue(e) /\ bw[e]))
                           /\ ~(~Paired /\ hold[e] >= P)))
    /\ UNCHANGED <<bw, ice, dead, so, si, view, pt, up, pend, told, age, rc, oth, dvars, gr, parks, backs, cuts, ent, res, hold, lostw>>

\* A person cancels, at an end that is awake.
Cancel(e) ==
    /\ Awake(e) /\ run[e] = "run"
    /\ Finish(e, "cancelled") /\ Close(e, "cancel") /\ att' = [att EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<ice, dead, so, si, view, pt, up, pend, told, age, rc, oth, dvars, gvars>>

\* The process is killed, paused or not: no word. One of the two at most.
Vanish(e) ==
    /\ Dies /\ (\A x \in E : ~dead[x]) /\ run[e] # "end"
    /\ dead' = [dead EXCEPT ![e] = TRUE] /\ att' = [att EXCEPT ![e] = FALSE] /\ up' = [up EXCEPT ![e] = <<>>]
    /\ rc' = [rc EXCEPT ![e] = IF rpk[e] \/ ~att[e] \/ box # "up" THEN @ ELSE 0]
    /\ CutData
    /\ UNCHANGED <<run, why, ice, so, si, view, pt, pend, told, box, age, rpk, keep, q, cnt, oth, gvars>>

\* A carrier breaks: words the relay has not read are lost (a chained
\* carrier has no resume; on one that has, they come again).
Cut(e) ==
    /\ cuts < MaxCuts /\ att[e] /\ Awake(e) /\ box = "up"
    /\ cuts' = cuts + 1 /\ att' = [att EXCEPT ![e] = FALSE] /\ up' = [up EXCEPT ![e] = <<>>]
    /\ rc' = [rc EXCEPT ![e] = IF rpk[e] \/ box # "up" THEN @ ELSE 0]
    /\ Forgets(e)
    /\ UNCHANGED <<bw, run, why, ice, dead, so, si, pend, told, box, age, rpk, keep, q, cnt, oth, dvars, gr, parks, backs, ent, res, hold, early, lostw>>

\* --- Before the pairing. ---

\* Somebody enters the code, or guesses one: the first to name the share
\* takes it, paused or not (mutant free-while-paused: while the sender is
\* away a claim that went leaves the code for the next guess).
Claim(right) ==
    /\ box = "up" /\ (~Expired \/ Hostile)
    /\ \/ stage = "open"
       \/ M("free-while-paused") /\ stage = "claimed" /\ rpk["S"] /\ run["R"] = "run" /\ view["R"] = "paused"
    /\ stage' = "claimed" /\ words' = right /\ claims' = claims + 1
    /\ att' = [att EXCEPT !["R"] = TRUE] /\ hs' = 0 /\ wt' = [wt EXCEPT !["R"] = 0]
    /\ rc' = [rc EXCEPT !["R"] = 0]
    /\ UNCHANGED <<evars, up, pend, told, box, age, rpk, keep, q, cnt, oth, dvars, gvars, seen, aw, un, absent, unsaid, fresh, astray>>

\* The sender reads the claimer's first message, which waited at the relay
\* if the sender was away.
Ready(e) == Awake(e) /\ run[e] = "run" /\ att[e] /\ up[e] = <<>>
Seen ==
    /\ stage = "claimed" /\ ~seen /\ ~astray /\ Ready("S") /\ box = "up"
    /\ seen' = TRUE /\ wt' = [wt EXCEPT !["S"] = 0]
    /\ UNCHANGED <<evars, cvars, rvars, dvars, gvars, stage, words, hs, aw, un, claims, absent, unsaid, fresh, astray>>

\* The two prove the words to each other. Only the sender can judge a
\* claim, and it does once (mutant judged-while-away: somebody does for it).
Judged ==
    /\ stage = "claimed" /\ box = "up"
    /\ \/ seen /\ Ready("S")
       \/ M("judged-while-away") /\ ice["S"]
    /\ Ready("R")
    /\ absent' = (absent \/ ice["S"])
    /\ IF words
       THEN /\ stage' = "paired" /\ view' = [e \in E |-> "here"] /\ pt' = [e \in E |-> 0]
            /\ UNCHANGED <<run, why, att, box, q, keep, cnt, rpk>>
       ELSE /\ Finish("S", "guess") /\ Close("S", "used") /\ att' = [att EXCEPT !["S"] = FALSE]
            /\ UNCHANGED <<stage, view, pt>>
    /\ UNCHANGED <<ice, dead, so, si, up, pend, told, age, rc, oth, dvars, gvars, words, seen, hs, wt, aw, un, claims, unsaid, fresh, astray>>

\* The ends' own bounds: the code's life at a sender that knows of no claim,
\* which it judges only once it read what waited (mutant late-claim: at
\* once), and the pairing's, which
\* counts from its own return too (mutant own-wait-runs-on: it does not).
CodeOver == /\ Awake("S") /\ run["S"] = "run" /\ ~seen /\ age >= U /\ (stage = "open" \/ Hostile)
            /\ aw >= N \/ M("late-claim")
CodeLate == /\ M("late-claim") /\ Awake("S") /\ run["S"] = "run" /\ ~seen /\ age >= U /\ aw = 0
WaitOver(e) == stage = "claimed" /\ Awake(e) /\ run[e] = "run" /\ view[e] # "paused" /\ wt[e] >= W /\ (e = "S" => seen)
GiveUp(e) ==
    /\ WaitOver(e) \/ (e = "S" /\ (CodeOver \/ CodeLate))
    /\ Finish(e, IF WaitOver(e) THEN "used" ELSE "expired") /\ Close(e, "used") /\ att' = [att EXCEPT ![e] = FALSE]
    /\ early' = (early \/ (~Hostile /\ box = "up" /\ stage = "claimed"
                           /\ ((rpk[o(e)] /\ rc[o(e)] >= 1) \/ (e = "S" /\ ~seen))))
    /\ UNCHANGED <<ice, dead, so, si, view, pt, up, pend, told, age, rc, oth, dvars, bw, gr, parks, backs, cuts, ent, res, hold, lostw, bvars>>

\* --- The transfer (send spec/Stripe.tla and Resume.tla have it whole). ---

Talk(e) == Paired /\ Awake(e) /\ run[e] = "run" /\ view[e] # "paused"

\* The receiver opens a session and asks from its verified offset (mutants
\* resume-at-sent: the sender goes on where it was; resume-at-written: a unit
\* cut half way counts).
Opened ==
    /\ Talk("S") /\ Talk("R") /\ ~sess
    /\ sess' = TRUE
    /\ cur' = CASE M("resume-at-sent") -> cur
                [] M("resume-at-written") /\ cur > got -> got + 1
                [] OTHER -> got
    /\ got' = IF M("resume-at-written") /\ cur > got THEN got + 1 ELSE got
    /\ UNCHANGED <<fly, out, kept, evars, cvars, rvars, gvars>>
Send ==
    /\ sess /\ Talk("S") /\ cur < Units /\ Len(fly) < 2
    /\ fly' = Append(fly, cur + 1) /\ cur' = cur + 1
    /\ UNCHANGED <<sess, got, out, kept, evars, cvars, rvars, gvars>>
Recv ==
    /\ sess /\ Talk("R") /\ fly # <<>> /\ ~kept
    /\ out' = Append(out, Head(fly)) /\ got' = Head(fly) /\ fly' = Tail(fly)
    /\ UNCHANGED <<sess, cur, kept, evars, cvars, rvars, gvars>>
\* The receiver commits. Mutant pause-completes: when the sender pauses, on
\* what it has.
Commit ==
    /\ Paired /\ Awake("R") /\ run["R"] = "run" /\ ~kept
    /\ got = Units \/ (M("pause-completes") /\ view["R"] = "paused")
    /\ kept' = TRUE
    /\ UNCHANGED <<sess, fly, cur, got, out, evars, cvars, rvars, gvars>>
\* The sender reads that it kept, on a session after the commit (the first,
\* or one opened again after a pause: send spec/End.tla Retold), and closes.
Sent ==
    /\ sess /\ kept /\ Talk("S") /\ Talk("R")
    /\ Finish("S", "done") /\ Close("S", "done") /\ att' = [att EXCEPT !["S"] = FALSE]
    /\ sess' = FALSE /\ fly' = <<>>
    /\ UNCHANGED <<cur, got, out, kept, ice, dead, so, si, view, pt, up, pend, told, age, rc, oth, gvars>>

\* --- Time. ---

TakeOn(e) == /\ att[e] /\ up[e] # <<>> /\ box = "up"
             /\ ~(M("window-holds-back") /\ Head(up[e]).k = "BACK" /\ q[o(e)] # <<>>)
Busy ==
    \/ RelayDue \/ CodeOver
    \/ stage = "claimed" /\ box = "up" /\ ~Hostile /\ Ready("S") /\ ((~seen /\ ~astray) \/ (seen /\ Ready("R")))
    \/ \E e \in E :
        \/ LeftDue(e) \/ OverDue(e) \/ WaitOver(e)
        \/ ~Hostile /\ (SaysParked(e) \/ SaysBack(e))
        \/ ~Hostile /\ ( \/ TakeOn(e)
                         \/ Awake(e) /\ att[e] /\ (q[e] # <<>> \/ box # "up")
                         \/ Awake(e) /\ ~att[e]
                         \/ Awake(e) /\ run[e] = "parking" /\ told[e] \in {"yes", "full"}
                         \/ Awake(e) /\ box = "up" /\ stage # "open" /\ ((view[e] = "here" /\ ~att[o(e)]) \/ (view[e] = "away" /\ att[o(e)]))
                         \/ keep[e] /\ rc[e] >= P)
Up(x, m) == IF x < m THEN x + 1 ELSE x
Tick ==
    /\ ~Busy /\ (box = "up" \/ keep["S"] \/ keep["R"] \/ Hostile)
    /\ age' = IF ~Open THEN (IF box = "up" /\ ~Hostile THEN Up(age, D) ELSE age)
              ELSE IF ~Paired THEN Up(age, U) ELSE age   \* a claimed share's day is far longer than its pairing
    /\ pt' = [e \in E |-> IF view[e] # "here" /\ run[e] # "end" /\ (Awake(e) \/ (M("frozen-clock") /\ ice[e])) THEN Up(pt[e], P) ELSE pt[e]]
    /\ hold' = [e \in E |-> IF view[e] = "paused" /\ Awake(e) THEN Up(hold[e], (P + N) * MaxParks + 1) ELSE hold[e]]
    /\ rc' = [e \in E |-> IF (rpk[e] \/ ~att[e]) /\ There(e) /\ ~Hostile THEN Up(rc[e], P + 1) ELSE rc[e]]
    /\ hs' = IF stage = "claimed" /\ (~AnyParked \/ M("pairing-runs-on")) /\ ~Hostile THEN Up(hs, H) ELSE hs
    /\ wt' = [e \in E |-> IF stage = "claimed" /\ Awake(e) /\ (run[e] = "run" \/ M("own-wait-runs-on")) /\ view[e] # "paused" /\ (e = "S" => seen) THEN Up(wt[e], W) ELSE wt[e]]
    /\ aw' = IF Awake("S") THEN Up(aw, N) ELSE aw
    /\ fresh' = FALSE
    /\ unsaid' = (unsaid \/ (~Hostile /\ stage = "claimed" /\ box = "up" /\ rpk["S"] /\ Awake("R") /\ view["R"] # "paused"))
    /\ UNCHANGED <<stage, words, seen, un, claims, absent, astray>>
    /\ bw' = [e \in E |-> bw[e] \/ (~Hostile /\ \E i \in 1..Len(q[e]) : q[e][i].k = "BACK")]
    \* early too: a word the relay could read waited a tick
    /\ early' = (early \/ (~Hostile /\ box = "up" /\ \E e \in E : att[e] /\ up[e] # <<>>))
    /\ UNCHANGED <<run, why, ice, dead, so, si, view, cvars, box, rpk, keep, q, cnt, oth, dvars, gr, parks, backs, cuts, ent, res, lostw>>

\* --- The relay as the attacker: it has every word that was sent, sends any
\* of them again or none, and words of its own; it can say nothing sealed. ---
Forge(e) ==
    /\ Hostile /\ Paired /\ Len(q[e]) < 1
    /\ \E w \in {Word(k, n) : k \in {"PARK", "BACK"}, n \in 1..(so[o(e)] - 1)} \cup {Plain("PARK"), Plain("BACK")} :
         /\ w.sealed => w.k = (IF w.n % 2 = 1 THEN "PARK" ELSE "BACK") \* what the end sealed at n: they alternate
         /\ q' = [q EXCEPT ![e] = Append(@, w)]
    /\ UNCHANGED <<evars, cvars, box, age, rpk, rc, keep, cnt, oth, dvars, gvars>>
Swallow(e) ==
    /\ Hostile /\ up[e] # <<>> /\ up' = [up EXCEPT ![e] = <<>>]
    /\ told' = [told EXCEPT ![e] = "yes"]
    /\ UNCHANGED <<evars, att, pend, rvars, dvars, gvars>>

-----------------------------------------------------------------------------
\* A BACK the relay read starts the pairing's clock again.
BackAt(e) == /\ ~M("pairing-runs-on") /\ stage = "claimed" /\ rpk[e] /\ ~rpk'[e] /\ box' = "up"
Same == UNCHANGED <<stage, words, seen, un, claims, absent, unsaid, astray>>
Next ==
    \/ /\ \E e \in E : \/ Park(e) \/ Answer(e) \/ Freeze(e) \/ Attach(e) \/ Unknown(e)
                       \/ Forget(e) \/ Notice(e) \/ Read(e) \/ ReadEnd(e) \/ Timer(e)
                       \/ Cancel(e) \/ Vanish(e) \/ Cut(e) \/ Forge(e) \/ Swallow(e)
       /\ UNCHANGED bvars
    \/ (RelayEnds \/ Other \/ Evicted \/ Opened \/ Send \/ Recv \/ Commit \/ Sent) /\ UNCHANGED bvars
    \/ \E e \in E : Back(e) /\ Same /\ wt' = (IF M("own-wait-runs-on") THEN wt ELSE [wt EXCEPT ![e] = 0]) /\ UNCHANGED <<hs, aw, fresh>>
    \/ \E e \in E : Return(e) /\ Same /\ aw' = (IF e = "S" THEN 0 ELSE aw) /\ UNCHANGED <<hs, wt, fresh>>
    \/ \E e \in E : Take(e) /\ Same /\ hs' = (IF BackAt(e) THEN 0 ELSE hs)
                                /\ fresh' = (fresh \/ (stage = "claimed" /\ rpk[e] /\ ~rpk'[e])) /\ UNCHANGED <<wt, aw>>
    \/ \E w \in BOOLEAN : Claim(w)
    \/ Seen \/ Judged \/ Tick
    \/ \E e \in E : Told(e) \/ GiveUp(e)
    \/ \E e \in E : Left(e) /\ UNCHANGED <<stage, words, seen, hs, wt, aw, un, claims, absent, unsaid, fresh>>

Spec == Init /\ [][Next]_vars
\* Fair: time, the timers, an honest relay, and an awake end's own steps,
\* however often its phone suspends it between them. Not a person (Cancel,
\* Return), nor the phone.
\* (With Open: the claimer's steps too, and the one that brings a claimer is
\* a person's.) An action's fairness is over all it changes: Step.
Step(A) == A /\ Next
Own(e) == \/ Answer(e) \/ Unknown(e) \/ Read(e) \/ ReadEnd(e)
Pairs == Seen \/ Judged \/ \E e \in E : Told(e) \/ GiveUp(e)
LiveSpec == Spec
    /\ SF_vars(Tick) /\ WF_vars(Step(RelayEnds))
    /\ (Open => SF_vars(Pairs))
    /\ \A e \in E : SF_vars(Step(Attach(e))) /\ SF_vars(Step(Take(e))) /\ SF_vars(Step(Own(e))) /\ SF_vars(Step(Timer(e))) /\ SF_vars(Step(Notice(e))) /\ WF_vars(Step(Forget(e)))
\* With a hostile relay only time and the end's own timer are fair.
RelayLiveSpec == Spec /\ SF_vars(Tick) /\ \A e \in E : SF_vars(Step(Timer(e)))

\* What of a state matters for what follows (the safety configurations):
\* not the ghosts of a hostile relay with an honest one, nor what is derived
\* from the sequence number, nor what an end that is gone knew.
Rest(e) ==
    IF run[e] = "end" \/ dead[e]
    THEN <<run[e] = "end", why[e], att[e], up[e], Len(q[e]), rpk[e], rc[e], keep[e], so[e]>>
    ELSE <<run[e], ice[e], att[e], up[e], q[e], rpk[e], rc[e], keep[e], so[e], si[e], told[e], view[e], pt[e], gr[e]>>
View == <<Rest("S"), Rest("R"), dead, box, age, cnt, oth, dvars, cuts, bw, early, lostw,
          IF Hostile THEN <<hold, ent, res>> ELSE <<>>,
          IF Open THEN <<stage, words, seen, hs, wt, aw, IF Paired THEN <<>> ELSE hold, un, claims, absent, unsaid, fresh, astray>> ELSE <<>> >>

\* A configuration that stops at the pairing: what follows is the paired share's.
UntilPaired == ~Paired
-----------------------------------------------------------------------------
Reasons == {"", "done", "ended", "suspended", "cancelled", "cancel", "left", "gone", "expired", "pause-over", "damaged", "closed",
            "used", "guess", "stalled", "full"}
TypeOK ==
    /\ run \in [E -> {"run", "parking", "parked", "end"}] /\ why \in [E -> Reasons]
    /\ \A e \in E : (run[e] = "end") = (why[e] # "")
    /\ view \in [E -> {"here", "away", "paused"}] /\ pt \in [E -> 0..P] /\ rc \in [E -> 0..(P + 1)]
    /\ box \in {"up", "closed", "gone", "expired", "pause-over", "stalled", "full"} /\ age \in 0..D
    /\ stage \in {"open", "claimed", "paired"} /\ hs \in 0..H /\ wt \in [E -> 0..W] /\ aw \in 0..N
    /\ \A e \in E : Len(up[e]) <= 1 /\ Len(q[e]) <= QMax + 2
    /\ got \in 0..Units /\ cur \in 0..Units

\* 1. A parked share ends: the relay holds none past P, and nothing past D.
RelayBound == box = "up" => age <= Life /\ \A e \in E : rpk[e] => rc[e] <= P
LifeKept == box = "up" /\ age >= Life /\ (Open => stage = "open" /\ ~Hostile) => Busy
\* 2. A park is the other end's own word: it pauses for no more parks than
\* were sealed, and comes back for no more BACKs.
PausedBySeal == \A e \in E : ent[e] <= parks[o(e)]
BackBySeal == \A e \in E : res[e] <= backs[o(e)]
\* 3. Whatever the relay does, an end waits P a park at most, and N more each
\* time it comes back from a pause of its own.
HeldBound == \A e \in E : hold[e] <= P * (ent[e] + IF un[e] THEN 1 ELSE 0) + N * parks[e]
\* 4. Inside its park no bound ends the share of an end that said PARK, and
\* one that comes back then is told why the share ended.
NotEarly == ~early
ToldWhy == ~lostw
\* An honest relay and an end that comes back never damage a share.
NoDamage == ~Hostile => \A e \in E : why[e] # "damaged"
\* 5. An end that vanished with no PARK is dropped as today.
VanishBound == box = "up" => \A e \in E : There(e) /\ ~rpk[e] /\ ~att[e] => rc[e] <= AB
\* 6. The bytes: in order, each once; complete only when whole; sent only
\* when kept.
InOrder == out = [i \in 1..Len(out) |-> i] /\ got = Len(out)
Whole == (kept \/ why["R"] = "done" \/ why["S"] = "done") => out = [i \in 1..Units |-> i] /\ kept
\* 7. The source's cap, and its count given back.
CapHeld == cnt <= Cap
CapExact == ~Hostile => cnt = oth + IF AnyParked THEN 1 ELSE 0

\* 8. Before the pairing. A code is good for one claim, paused or not; only
\* the sender itself, awake, judges it; a claimer that waits for a paused
\* sender is told at once; and only a share nobody claimed gives its place
\* among the source's paused ones up.
OneClaim == claims <= 1
OnlySender == ~absent /\ (Open /\ Paired => words)
ClaimerTold == ~unsaid
DroppedUnclaimed == box = "full" => stage = "open"
\* What waited for a paused end is there to read once it is back.
WaitedKept == ~astray

\* Every share ends: at the relay, at each awake end, and the tokens go.
RelayEndsIt == <>(box # "up" /\ ~keep["S"] /\ ~keep["R"])
AwakeEnds == \A e \in E : <>(run[e] = "end" \/ ice[e] \/ dead[e])
\* With a hostile relay too, a pause ends.
PauseEnds == \A e \in E : view[e] = "paused" ~> (view[e] # "paused" \/ ~Awake(e))

\* Witnesses (TLC must violate each).
WitnessResumed == ~(why["S"] = "done" /\ parks["S"] = 1 /\ backs["S"] = 1 /\ hold["R"] = P - 1)
WitnessRecvResumed == ~(why["S"] = "done" /\ backs["R"] = 1 /\ Len(out) = Units /\ hold["S"] = P - 1)
WitnessBothParked == ~(why["S"] = "done" /\ backs["S"] = 1 /\ backs["R"] = 1 /\ ent["S"] = 1 /\ ent["R"] = 1)
WitnessCancelRead == ~(why["S"] = "cancel" /\ parks["S"] = 1 /\ backs["S"] = 0)
WitnessPauseOver == ~(why["R"] = "pause-over")
WitnessExpiredParked == ~(why["S"] = "expired" /\ parks["S"] = 1 /\ backs["S"] = 0)
WitnessKeptBefore == ~(why["S"] = "done" /\ kept /\ ent["R"] = 1 /\ backs["S"] = 1 /\ cuts = 0 /\ hold["R"] > 0)
WitnessRefused == ~(why["S"] = "suspended" /\ why["R"] = "suspended")
WitnessResent == ~(why["S"] = "done" /\ cuts = 1 /\ backs["S"] = 1)
\* Open: the code was entered while the sender was away, in the last tick of
\* its park; the claimer was paused as well; the code ran out in the pause;
\* the claimer waited in vain; the claimer cancelled and the sender reads it.
WitnessWaited == ~(Paired /\ backs["S"] = 1 /\ hold["R"] = P - 1)
WitnessBothWaited == ~(Paired /\ backs["S"] = 1 /\ backs["R"] = 1)
WitnessCodeOver == ~(why["S"] = "expired" /\ stage = "open" /\ parks["S"] = 1 /\ backs["S"] = 0)
WitnessWaitOver == ~(why["R"] = "pause-over" /\ stage = "claimed" /\ hold["R"] > 1)
WitnessCancelWaits == ~(why["S"] = "cancel" /\ stage = "claimed" /\ parks["S"] = 1 /\ backs["S"] = 0)
WitnessGuessWaited == ~(why["S"] = "guess" /\ backs["S"] = 1 /\ hold["R"] > 0)
WitnessDropped == ~(why["S"] = "full")
WitnessPausedAfter == ~(why["S"] = "done" /\ backs["S"] = 2 /\ un["R"])
=============================================================================

----------------------------- MODULE PunchAgain -----------------------------
(* When a pair whose direct path did not come up, or was lost, tries again
   (spec/README.md "PunchAgain.tla"). PunchRound.tla is one round; this is
   the time between rounds: the backoff after each failed one, a network
   change, which makes the next one due at once, and a path that was up and
   is no more. Prior art: ICE's
   restart on a network change and its triggered check on a peer's check
   from an unknown address (RFC 8445 sections 2.4 and 7.3.1.4).

   A session waits for a time it read (timer) or for a wake. A change of
   this end's network wakes it. A change of the other end's is told on a
   control session kept open over the relay (watched). Without one, that
   end's probe, sent again from its new network with the last exchange's
   tag, may still reach this one; a NAT between them may drop it, and the
   backoff then runs on.

   A direct path is lost to a change that moves an end's address, or to one
   that no host sees (a router that forgot it, a network that is away). An
   end that knows of its own change gives the path up at once; told of the
   other's, or at the end of its watch, it tests the path first; else the
   path's silence ends it (Dead). The session is relayed then, and punches again.

   Checked, for one pair:
   - one round at a time, and none sooner than Gap after the one before
     began, however often the networks change;
   - a change known here, while the session is relayed, starts a round as
     soon as Gap allows and no round runs;
   - a change of the other end's is known here while that end is watched;
   - a session whose direct path carries is never moved by a change;
   - a lost path is punched for again as soon as Gap allows, the second in
     a row that did not last (Long) no sooner than the first backoff after its
     punch, each later one after a backoff that grows: a mapping that ends
     each minute costs a stall a minute only thrice;
   - a change known here forgets the paths that did not last;
   - a round gives up before its last attempt only on what it learned of
     the network it is on, and then after its first;
   - the first round a changed network fails has the first backoff.

   Assumed: a round's outcome follows the network its attempt began on
   (an attempt that spans a change may fail); a change's burst is one
   change (netSettle). Time is ticks. *)
EXTENDS Naturals, Sequences

CONSTANTS
    Gap,      \* the least time between two rounds' starts (netRepunch)
    First, Second, Third, \* the wait after the first, the second and each later failed round (directBackoff)
    Attempt,  \* an attempt's bound
    Attempts, \* attempts a round makes (punchAttempts)
    Changes,  \* network changes and unseen losses, at most
    Dead,     \* the silence that ends a direct path (directLiveness)
    Long,     \* a path that lived this long lasted (the last backoff)
    Horizon,
    Mutant    \* "none" or the failure put back (scripts/spec.sh mutants)

\* What the two networks do: let a punch through, block it (a permission
\* not given), or map every destination apart at both ends (hopeless).
Nets == {"open", "shut", "hard"}
\* Whose change, and whether this end hears of it.
Sides == {"here", "heard", "unheard"}
\* PunchAgainFlap.cfg's: one good network, whose paths do not last.
OpenNet == {"open"}
Here == {"here"}

VARIABLES
    t,
    net,      \* the networks now
    changes,  \* changes so far
    known,    \* changes known here (this end's, or heard of the other's)
    knownAt,  \* when the last of those came
    seen,     \* known, as the last round began
    kind,     \* what this end believes of the NATs: "unknown" | "hard" | "not"
    runs,     \* rounds running
    start,    \* when the last round began
    prev,     \* and the one before it (start itself: none)
    att,      \* its attempts begun
    attAt,    \* when the current one began
    attNet,   \* the network it began on
    fails,    \* failed rounds in a row
    next,     \* the backoff's end
    failedAt, \* when the last round failed
    timer,    \* the time the waiting session read
    wake,     \* a wake it has not taken
    path,     \* "relayed" | "direct"
    carries,  \* the direct path still does
    lostAt,   \* when it stopped
    watched,  \* the control session for the other end's word is open
    young,    \* direct paths in a row that died within Long of their punch, no change known since (Most: or more)
    lost,     \* relayed since a direct path was given up, no round begun yet
    regain,   \* the last round was begun for a lost path that did not keep dying
    missed,   \* a change of the other end's went unheard though watched
    again,    \* a session on a direct path that carries was moved
    early     \* a round gave up early on a network that is not hopeless

vars == <<t, net, changes, known, knownAt, seen, kind, runs, start, prev, att, attAt, attNet, fails, next, failedAt, timer, wake, path, carries, lostAt, watched, young, lost, regain, missed, again, early>>
direct == <<carries, lostAt, watched, young, lost, regain, missed>>

Backoff == <<First, Second, Third>>
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b

Init ==
    /\ t = 0 /\ net \in Nets /\ changes = 0 /\ known = 0 /\ knownAt = 0 /\ seen = 0
    /\ kind = "unknown" /\ runs = 1 /\ start = 0 /\ prev = 0
    /\ att = 1 /\ attAt = 0 /\ attNet = net
    /\ fails = 0 /\ next = 0 /\ failedAt = 0 /\ timer = 0 /\ wake = FALSE
    /\ path = "relayed" /\ carries = FALSE /\ lostAt = 0 /\ watched = FALSE /\ young = 0 /\ lost = FALSE /\ regain = FALSE /\ missed = FALSE
    /\ again = FALSE /\ early = FALSE

\* When the next round may begin: at the backoff's end, or Gap after the
\* last one began when a change came since (mutant backoff-stays: the
\* change is noted and the backoff runs on; no-gap: at once).
Due == IF known # seen /\ Mutant # "backoff-stays"
       THEN IF Mutant = "no-gap" THEN 0 ELSE Min(next, start + Gap)
       ELSE next

\* The direct path is given up at now: the session is relayed, and the
\* next punch waits Gap after the last one's start, or the first backoff
\* after it once a second path in a row did not last; from the third on it
\* waits the first, the second, the third backoff from now (mutants
\* young-waits: the first one waits so too; young-never: none does;
\* minute-forgiven: one that outlived First is no death to count, which let a
\* mapping that ends each minute stall the session each minute). A path that
\* lived says that the pair can have one: the failures counted before it are
\* none (mutant lost-counts: its loss counts as one). k is what is known here
\* of changes then: one since the path's round began ended it, or came with
\* it, and says nothing of how long the next one lasts.
Most == Len(Backoff) + 2
GiveUp(now, k) ==
    LET y == IF k = seen /\ now - start < Long THEN Min(young + 1, Most) ELSE 0
        c == IF Mutant = "minute-forgiven" /\ now - start >= First THEN 0 ELSE y
        at == CASE Mutant = "young-never" -> start + Gap
                [] c = 2 \/ (c = 1 /\ Mutant = "young-waits") -> start + First
                [] c > 2 -> now + Backoff[c - 2]
                [] OTHER -> start + Gap
    IN /\ path' = "relayed" /\ carries' = FALSE /\ young' = y
       /\ fails' = (IF c >= 2 \/ Mutant = "lost-counts" THEN 1 ELSE 0) /\ next' = Max(now, at) /\ timer' = next'
       /\ failedAt' = now /\ lost' = TRUE

\* A network changes: this end's, or the other's, which tells it where it
\* is watched, else by its probe, which is heard or not (mutants no-wake: the
\* waiting session keeps its timer; word-ignored, probe-ignored: the other
\* end's word or probe is taken for nothing; keep-kind: the old network's
\* NAT is still believed). hits: the direct path left from the address that
\* changed. One that did not carries on: the word has it tested, which
\* moves nothing (mutant untested: the word alone ends it).
Change ==
    /\ changes < Changes /\ t < Horizon
    /\ \E n \in Nets, side \in Sides, hits \in BOOLEAN :
        LET on == path = "direct"
            word == side # "here" /\ watched /\ Mutant # "word-ignored"
            told == (side # "unheard" \/ word) /\ (on => hits)
            acts == told /\ ~(side = "heard" /\ ~word /\ Mutant = "probe-ignored")
            moved == on /\ ~hits /\ carries /\ word /\ Mutant = "untested"
        IN /\ hits \/ on
           /\ on /\ side = "heard" => watched \* the probe is listened for between rounds alone
           /\ side = "unheard" => ~watched \/ Mutant = "word-ignored"
           /\ net' = n
           /\ known' = IF told THEN known + 1 ELSE known
           /\ knownAt' = IF told THEN t ELSE knownAt
           /\ wake' = (wake \/ (acts /\ Mutant # "no-wake"))
           /\ kind' = IF Mutant = "keep-kind" THEN kind ELSE "unknown"
           /\ missed' = (missed \/ (watched /\ side # "here" /\ (on => hits) /\ ~told))
           /\ again' = (again \/ moved)
           /\ IF on /\ (told \/ moved)
              THEN GiveUp(t, known') /\ UNCHANGED lostAt
              ELSE /\ carries' = (carries /\ ~(on /\ hits))
                   /\ lostAt' = IF on /\ hits /\ carries THEN t ELSE lostAt
                   /\ UNCHANGED <<path, young, lost, fails, next, timer, failedAt>>
           /\ IF Mutant = "beside" /\ told /\ runs > 0
              THEN runs' = runs + 1 ELSE UNCHANGED runs
    /\ changes' = changes + 1
    /\ UNCHANGED <<t, seen, start, prev, att, attAt, attNet, watched, regain, early>>

\* The path stops with no change that a host sees.
Lose ==
    /\ changes < Changes /\ t < Horizon /\ path = "direct" /\ carries
    /\ carries' = FALSE /\ lostAt' = t /\ changes' = changes + 1
    /\ UNCHANGED <<t, net, known, knownAt, seen, kind, runs, start, prev, att, attAt, attNet, fails, next, failedAt, timer, wake, path, watched, young, lost, regain, missed, again, early>>

\* Its silence ends it (mutant deaf: only a change does).
Silent ==
    /\ path = "direct" /\ ~carries /\ t = lostAt + Dead /\ Mutant # "deaf"
    /\ GiveUp(t, known)
    /\ UNCHANGED <<t, net, changes, known, knownAt, seen, kind, runs, start, prev, att, attAt, attNet, wake, lostAt, watched, regain, missed, again, early>>

\* The relay ends the watch. This end tests its direct path, which moves
\* nothing that carries, and gives up one that does not (mutant
\* cut-untested: the end alone does). On the relay it starts no round: a
\* relay that ends idle sessions would, one after another.
Cut ==
    /\ watched /\ watched' = FALSE
    /\ LET ends == path = "direct" /\ (~carries \/ Mutant = "cut-untested") IN
       /\ again' = (again \/ (ends /\ carries))
       /\ IF ends THEN GiveUp(t, known) ELSE UNCHANGED <<path, carries, young, lost, fails, next, timer, failedAt>>
    /\ UNCHANGED <<t, net, changes, known, knownAt, seen, kind, runs, start, prev, att, attAt, attNet, wake, lostAt, regain, missed, early>>

\* It is opened again.
Watch ==
    /\ ~watched /\ watched' = TRUE /\ start > 0 /\ changes < Changes
    /\ UNCHANGED <<t, net, changes, known, knownAt, seen, kind, runs, start, prev, att, attAt, attNet, fails, next, failedAt, timer, wake, path, carries, lostAt, young, lost, regain, missed, again, early>>

\* The session looks: its timer passed or it was woken. It begins a round
\* that is due, else reads the time again. On its direct path it takes the
\* wake and stays (mutant wake-moves: it opens a stream and moves again).
Look ==
    /\ runs = 0 /\ t < Horizon
    /\ wake \/ (path = "relayed" /\ t >= timer)
    /\ wake' = FALSE
    /\ IF path = "direct"
       THEN /\ again' = (again \/ (carries /\ Mutant = "wake-moves"))
            /\ UNCHANGED <<seen, runs, start, prev, att, attAt, attNet, fails, timer, young, lost, regain>>
       ELSE /\ UNCHANGED again
            /\ IF t >= Due
               THEN /\ runs' = 1 /\ prev' = start /\ start' = t
                    /\ att' = 1 /\ attAt' = t /\ attNet' = net
                    /\ seen' = known /\ lost' = FALSE /\ regain' = (lost /\ young < 2)
                    /\ fails' = IF known # seen /\ Mutant # "keep-fails" THEN 0 ELSE fails
                    /\ young' = IF known # seen /\ Mutant # "keep-young" THEN 0 ELSE young
                    /\ UNCHANGED timer
               ELSE /\ timer' = Due
                    /\ UNCHANGED <<seen, runs, start, prev, att, attAt, attNet, fails, young, lost, regain>>
    /\ UNCHANGED <<t, net, changes, known, knownAt, kind, next, failedAt, path, early, carries, lostAt, watched, missed>>

\* A punch passes, on an open network.
Win ==
    /\ runs > 0 /\ attNet = "open" /\ net = "open" /\ t = attAt + 1
    /\ path' = "direct" /\ carries' = TRUE /\ watched' = TRUE /\ runs' = 0 /\ fails' = 0
    /\ UNCHANGED <<t, net, changes, known, knownAt, seen, kind, start, prev, att, attAt, attNet, next, failedAt, timer, wake, lostAt, young, lost, regain, missed, again, early>>

\* The attempt's bound passes. It measured this end's network, or did not
\* (the relay's answer lost: what was believed stays). The round ends when
\* it knows itself hopeless, or after its last attempt; else it tries again.
Bound ==
    /\ runs > 0 /\ t = attAt + Attempt
    /\ watched' = TRUE \* its exchange had an offer
    /\ \E k \in {kind, IF net = "hard" THEN "hard" ELSE "not"} :
        /\ kind' = k
        /\ LET stop == (k = "hard" /\ Mutant # "never-early") \/ att = Attempts IN
           IF stop
           THEN /\ runs' = 0 /\ fails' = fails + 1
                /\ next' = t + Backoff[Min(fails + 1, Len(Backoff))]
                /\ timer' = IF known # seen /\ Mutant # "backoff-stays" THEN t ELSE next'
                /\ failedAt' = t
                /\ early' = (early \/ (att < Attempts /\ net # "hard"))
                /\ UNCHANGED <<att, attAt, attNet>>
           ELSE /\ att' = att + 1 /\ attAt' = t /\ attNet' = net
                /\ UNCHANGED <<runs, fails, next, timer, failedAt, early>>
    /\ UNCHANGED <<t, net, changes, known, knownAt, seen, start, prev, wake, path, carries, lostAt, young, lost, regain, missed, again>>

\* The round ends as it began: the relay opened no control session, or the
\* other end took no direct path. Nothing was learned of a NAT. Such rounds
\* are what a storm of changes could start without end (Gap).
Withheld ==
    /\ runs > 0 /\ t = attAt /\ att = 1
    /\ runs' = 0 /\ fails' = fails + 1
    /\ next' = t + Backoff[Min(fails + 1, Len(Backoff))]
    /\ timer' = IF known # seen /\ Mutant # "backoff-stays" THEN t ELSE next'
    /\ failedAt' = t
    /\ UNCHANGED <<t, net, changes, known, knownAt, seen, kind, start, prev, att, attAt, attNet, wake, path, again, early, direct>>

\* Time passes only when no step above is due.
Tick ==
    /\ t < Horizon
    /\ ~(runs = 0 /\ (wake \/ (path = "relayed" /\ t >= timer)))
    /\ runs > 0 => t < attAt + Attempt /\ ~(attNet = "open" /\ net = "open" /\ t = attAt + 1)
    /\ (path = "direct" /\ ~carries /\ Mutant # "deaf") => t < lostAt + Dead
    /\ t' = t + 1
    /\ UNCHANGED <<net, changes, known, knownAt, seen, kind, runs, start, prev, att, attAt, attNet, fails, next, failedAt, timer, wake, path, again, early, direct>>

\* PunchAgainFlap.cfg's: the watch, once open, stays (PunchAgain.cfg ends it).
Watched == watched => watched'

Next == Change \/ Lose \/ Silent \/ Cut \/ Watch \/ Look \/ Win \/ Bound \/ Withheld \/ Tick
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ t \in 0..Horizon /\ net \in Nets /\ changes \in 0..Changes
    /\ known \in 0..changes /\ seen \in 0..known
    /\ kind \in {"unknown", "hard", "not"}
    /\ att \in 1..Attempts /\ path \in {"relayed", "direct"}
    /\ carries \in BOOLEAN /\ watched \in BOOLEAN /\ young \in 0..Most /\ lostAt \in 0..t
    /\ carries => path = "direct"

OneRound == runs <= 1
\* However often the networks change.
StormBounded == start # prev => start - prev >= Gap
\* A change known here waits for the running round and the gap, no longer.
Prompt == (path = "relayed" /\ runs = 0 /\ known # seen) => t <= Max(Max(knownAt, failedAt), start + Gap)
\* With no change known, the backoff still brings the next round.
BackoffStill == (path = "relayed" /\ runs = 0) => t <= next
DirectStays == ~again
\* The other end's change is known here while it is watched.
Told == ~missed
\* A path that carries no more is given up within its silence.
GivenUp == (path = "direct" /\ ~carries) => t <= lostAt + Dead
\* A lost path is punched for again at once, or Gap after its own punch, the
\* first time it did not last; the second in a row waits First from there, and
\* each later one longer, from its loss.
Regain == lost /\ young < 2 => t <= Max(failedAt, start + Gap)
FlapBounded == lost /\ known = seen =>
    /\ young = 2 => next >= start + First
    /\ young > 2 => next >= failedAt + Backoff[young - 2]
\* A round that a change began starts the count anew.
FlapForgotten == (runs > 0 /\ seen > 0 /\ start = knownAt /\ known = seen) => young = 0
\* The first round that fails for a lost path waits the first backoff.
LostFresh == (regain /\ path = "relayed" /\ runs = 0 /\ ~lost) => next - failedAt = Backoff[1]
GivesUpOnlyHere == ~early
\* A round that measured itself hopeless makes no further attempt.
HopelessEnds == (runs > 0 /\ att > 1) => kind # "hard"
\* The first round a changed network fails waits the first backoff.
FreshBackoff == (path = "relayed" /\ runs = 0 /\ ~lost /\ seen > 0 /\ start = knownAt /\ known = seen) => next - failedAt = Backoff[1]

\* Witnesses (scripts/spec.sh mutants: each must be violated).
W_PromptDirect == ~(path = "direct" /\ seen > 0 /\ start = knownAt)
W_AfterThird == ~(path = "direct" /\ seen = 1 /\ start < next /\ next - failedAt = Backoff[3])
W_DuringRound == ~(runs > 0 /\ known # seen)
W_GapHeld == ~(runs = 0 /\ path = "relayed" /\ known # seen /\ ~wake /\ t < start + Gap)
W_WakeOnDirect == ~(path = "direct" /\ wake)
W_Told == ~(path = "direct" /\ carries /\ prev < knownAt /\ start = knownAt /\ regain)
W_ToldRelayed == ~(path = "relayed" /\ runs = 0 /\ watched /\ wake /\ fails = 3)
W_Silence == ~(lost /\ known = seen /\ young = 1)
W_YoungTwice == ~(lost /\ young = 2)
W_FlapsLong == ~(lost /\ young = Most /\ t = next /\ start > prev + Third)
W_LastedLong == ~(lost /\ young = 0 /\ known = seen /\ start > prev)
W_CutUnheard == ~(path = "direct" /\ ~carries /\ ~watched)
W_Unheard == ~(path = "relayed" /\ runs = 0 /\ net = "open" /\ changes > known /\ t + 3 < next)
=============================================================================

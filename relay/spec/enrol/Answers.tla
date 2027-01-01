------------------------- MODULE Answers -------------------------
\* Every request is answered while the issuer is up (spec/enrol/README.md
\* "Answers.tla"). A fleet's certificates all come due while the
\* organisation's issuer is off; when it is back it answers the requests
\* through one bounded mailbox of the relay. An answer is addressed to the
\* machine that asked: only that machine's pull returns it, that pull ends
\* it (kept Grace longer, for a pull whose response was lost), and a newer
\* answer to the same machine replaces it. So the mailbox holds answers on
\* their way, not answers taken, and it empties as fast as it is read.
\*
\* The design before 2026-12-24 kept every answer for TTL as a broadcast to
\* all: the mailbox filled, and a fleet over its bound waited TTL for each
\* mailbox-full of renewals (mutant unacknowledged-broadcast).
\*
\* Certificates, refusals and revocation are Enrol.tla's; what an answer
\* carries is checked by its reader (Join.tla InstallForged). Here only the
\* two mailboxes' room and time count.
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Machines,
    ReqCap,     \* requests the drop box holds
    AnsCap,     \* answers the answers mailbox holds
    TTL,        \* how long the relay keeps an answer nobody took
    Grace,      \* and one its machine pulled
    Bound,      \* a request is answered and taken this long after both it and the issuer are there
    MaxTime,
    MaxDowns,   \* the issuer goes off this often
    MaxGone,    \* machines that ask and then go off
    MaxLost,    \* pulls whose response is lost
    Mutant

VARIABLES
    now,
    up, upAt, downs,
    asked,      \* asked[m]: when m first asked, -1 not yet
    posted,     \* the machines with a request in the drop box (a newer one replaces it)
    ans,        \* ans[m]: when m's answer in the mailbox ends, -1 none
    got,        \* the machines that took their answer
    gone,       \* the machines off for good
    lost,
    wrong       \* history: a request dropped unanswered, an answer ended by another's pull

vars == <<now, up, upAt, downs, asked, posted, ans, got, gone, lost, wrong>>

Perms == Permutations(Machines)

Held == {m \in Machines : ans[m] > now}
Broadcast == Mutant = "unacknowledged-broadcast"
Waiting == {m \in Machines : asked[m] # -1 /\ m \notin got /\ m \notin gone}

TypeOK ==
    /\ now \in 0..MaxTime
    /\ up \in BOOLEAN /\ upAt \in 0..MaxTime /\ downs \in 0..MaxDowns
    /\ asked \in [Machines -> -1..MaxTime]
    /\ posted \subseteq Machines
    /\ ans \in [Machines -> -1..(MaxTime + TTL)]
    /\ got \subseteq Machines /\ gone \subseteq Machines
    /\ lost \in 0..MaxLost /\ wrong \subseteq {"dropped", "ended"}

Init ==
    /\ now = 0
    /\ up = TRUE /\ upAt = 0 /\ downs = 0
    /\ asked = [m \in Machines |-> -1]
    /\ posted = {}
    /\ ans = [m \in Machines |-> -1]
    /\ got = {} /\ gone = {}
    /\ lost = 0 /\ wrong = {}

\* What happens before time passes: a machine that waits and has neither a
\* request nor an answer in the relay asks (its retry), a request there is
\* room for is answered, an answer its machine waits for is pulled (the
\* long-poll is parked).
CanAsk(m) == m \in Waiting /\ m \notin posted /\ m \notin Held /\ Cardinality(posted) < ReqCap
Room(m) == m \in Held \/ Cardinality(Held) < AnsCap \* its older answer is replaced
CanAnswer(m) == up /\ m \in posted /\ Room(m)
CanTake(m) == m \in Waiting /\ m \in Held

Tick ==
    /\ now < MaxTime
    /\ \A m \in Machines : ~CanAsk(m) /\ ~CanAnswer(m) /\ ~CanTake(m)
    /\ now' = now + 1
    /\ UNCHANGED <<up, upAt, downs, asked, posted, ans, got, gone, lost, wrong>>

\* m's certificate is due: its first request, posted or refused (the drop
\* box full: it asks again, Ask).
Due(m) ==
    /\ asked[m] = -1
    /\ asked' = [asked EXCEPT ![m] = now]
    /\ posted' = IF Cardinality(posted) < ReqCap THEN posted \cup {m} ELSE posted
    /\ UNCHANGED <<now, up, upAt, downs, ans, got, gone, lost, wrong>>

Ask(m) ==
    /\ CanAsk(m)
    /\ posted' = posted \cup {m}
    /\ UNCHANGED <<now, up, upAt, downs, asked, ans, got, gone, lost, wrong>>

\* The issuer answers m and acknowledges its request. With no room it
\* keeps the request and tries again; under mailbox-full it acknowledges a
\* request whose answer the relay refused.
Answer(m) ==
    /\ CanAnswer(m)
    /\ ans' = [ans EXCEPT ![m] = now + TTL]
    /\ posted' = posted \ {m}
    /\ UNCHANGED <<now, up, upAt, downs, asked, got, gone, lost, wrong>>

Drop(m) ==
    /\ Mutant = "mailbox-full"
    /\ up /\ m \in posted /\ ~Room(m)
    /\ posted' = posted \ {m}
    /\ wrong' = wrong \cup {"dropped"}
    /\ UNCHANGED <<now, up, upAt, downs, asked, ans, got, gone, lost>>

\* When an answer ends once a pull returned it: a Grace later at most
\* (a broadcast is kept: another may read it).
Ends(m) == IF Broadcast THEN ans[m] ELSE IF ans[m] < now + Grace THEN ans[m] ELSE now + Grace

Take(m) ==
    /\ CanTake(m)
    /\ got' = got \cup {m}
    /\ ans' = [ans EXCEPT ![m] = Ends(m)]
    /\ UNCHANGED <<now, up, upAt, downs, asked, posted, gone, lost, wrong>>

\* The response to m's pull is lost: it pulls again, or asks again once the
\* answer has ended.
LoseTake(m) ==
    /\ CanTake(m) /\ lost < MaxLost
    /\ lost' = lost + 1
    /\ ans' = [ans EXCEPT ![m] = Ends(m)]
    /\ UNCHANGED <<now, up, upAt, downs, asked, posted, got, gone, wrong>>

\* Another machine pulls: it gets nothing of m's and ends nothing.
\* any-pull-ends: the relay ends an answer at whoever's pull.
OtherPull(m) ==
    /\ Mutant = "any-pull-ends"
    /\ m \in Held
    /\ ans' = [ans EXCEPT ![m] = now]
    /\ wrong' = wrong \cup {"ended"}
    /\ UNCHANGED <<now, up, upAt, downs, asked, posted, got, gone, lost>>

Down ==
    /\ up /\ downs < MaxDowns
    /\ up' = FALSE /\ downs' = downs + 1
    /\ UNCHANGED <<now, upAt, asked, posted, ans, got, gone, lost, wrong>>

Up ==
    /\ ~up
    /\ up' = TRUE /\ upAt' = now
    /\ UNCHANGED <<now, downs, asked, posted, ans, got, gone, lost, wrong>>

\* m asked and goes off for good: its answer is taken by no one.
Leave(m) ==
    /\ m \in Waiting /\ Cardinality(gone) < MaxGone
    /\ gone' = gone \cup {m}
    /\ UNCHANGED <<now, up, upAt, downs, asked, posted, ans, got, lost, wrong>>

Next ==
    \/ Tick \/ Down \/ Up
    \/ \E m \in Machines : Due(m) \/ Ask(m) \/ Answer(m) \/ Drop(m) \/ Take(m) \/ LoseTake(m) \/ OtherPull(m) \/ Leave(m)

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
\* The relay's bound on the mailbox is never passed.
MailboxBounded == Cardinality(Held) <= AnsCap /\ Cardinality(posted) <= ReqCap

\* Every machine that asks has its answer within Bound of both its first
\* request and the issuer's return.
AnsweredWhileUp ==
    \A m \in Waiting : up => now <= Bound + (IF asked[m] > upAt THEN asked[m] ELSE upAt)

\* A request leaves the drop box only with an answer in its place.
NoRequestDropped == "dropped" \notin wrong

\* An answer ends early only by its own machine's pull.
AnswerKeptForItsMachine == "ended" \notin wrong

\* Witnesses (each must be violated: the states are reachable).
WitnessMailboxFull == ~(\E m \in posted : up /\ ~Room(m))
WitnessDropBoxFull == ~(\E m \in Waiting : m \notin posted /\ m \notin Held /\ Cardinality(posted) = ReqCap)
WitnessTakenAfterLoss == ~(lost > 0 /\ got = Machines)
WitnessAllAfterOutage == ~(downs > 0 /\ up /\ got = Machines /\ upAt > 0)
WitnessGoneAnswered == ~(\E m \in gone : m \in Held)
=============================================================================

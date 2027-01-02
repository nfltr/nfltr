------------------------------ MODULE PeerMeet ------------------------------
(* Two apps that paired once meet again with no code (README.md             *)
(* "PeerMeet.tla"): OwnInbox.tla's message and share, between two programs  *)
(* of send/peer. The host, who offered the first code, waits at a parked    *)
(* address (relaycore/spec/ParkedAddr.tla). The guest asks there by a       *)
(* message and proves its key; the host opens an ordinary app session       *)
(* (relaycore/spec/AppPool.tla) and answers with its code, which the guest  *)
(* joins with. A guest's file may be in use twice, and a stranger knows the *)
(* address. Codes, and who reads them, are AnonShare.tla's.                 *)
EXTENDS Naturals, FiniteSets

CONSTANTS Guests,  \* the guest's programs, each with its key
          Offers,  \* sessions the host opens in a behaviour
          Cuts,    \* answers lost, joins that fail, programs that end
          Mutant   \* "none", or a bug put back

Stranger == "stranger"   \* has the address, and no key of the pairing
Callers == Guests \cup {Stranger}

VARIABLES
    keeps,   \* the sides that keep the pairing, of "host", "guest"
    host,    \* the host: "idle", "wait" (at its address), "up"
    ph,      \* g -> "idle", "ask", "join", "up"
    code,    \* g -> the offer whose code it has, 0
    opened,  \* offers so far; the newest is the one the host would name
    live,    \* the offers whose box lives
    by,      \* n -> who claimed offer n, "none": a code works once
    at,      \* the offer the host's session is on, 0
    cuts,
    bad      \* what may never happen, as it happened

vars == <<keeps, host, ph, code, opened, live, by, at, cuts, bad>>

TypeOK ==
    /\ keeps \subseteq {"host", "guest"} /\ host \in {"idle", "wait", "up"}
    /\ ph \in [Callers -> {"idle", "ask", "join", "up"}] /\ code \in [Callers -> 0..Offers]
    /\ opened \in 0..Offers /\ live \subseteq 1..Offers
    /\ by \in [1..Offers -> Callers \cup {"none"}]
    /\ at \in 0..Offers /\ cuts \in 0..Cuts /\ bad \subseteq {"removed", "stranger"}

Init ==
    /\ keeps = {"host", "guest"} /\ host = "idle"
    /\ ph = [g \in Callers |-> "idle"] /\ code = [g \in Callers |-> 0]
    /\ opened = 0 /\ live = {} /\ by = [n \in 1..Offers |-> "none"] /\ at = 0
    /\ cuts = 0 /\ bad = {}

Serves == host = "wait" \/ (Mutant = "stays-open" /\ host = "up")

-----------------------------------------------------------------------------
\* Meet, on either side: with the pairing's bytes only.
HostMeets == /\ host = "idle" /\ "host" \in keeps /\ host' = "wait"
             /\ UNCHANGED <<keeps, ph, code, opened, live, by, at, cuts, bad>>
GuestMeets(g) == /\ ph[g] = "idle" /\ (g = Stranger \/ "guest" \in keeps)
                 /\ ph' = [ph EXCEPT ![g] = "ask"]
                 /\ UNCHANGED <<keeps, host, code, opened, live, by, at, cuts, bad>>

\* The newest offer is named again while it lives, claimed or not: a second
\* claim is refused and asks again ("dead-code": it is named though it ended).
Fresh == opened \in live \/ (Mutant = "dead-code" /\ opened > 0)

\* The message: the proof, then a code. An offer that lives is
\* never replaced ("offer-each": each message opens one). The
\* answer may be lost: asked again, the same code is named.
Ask(g) ==
    /\ ph[g] = "ask" /\ Serves
    /\ g \in Guests \/ Mutant = "no-proof"
    /\ \/ /\ Fresh /\ Mutant # "offer-each" /\ UNCHANGED <<opened, live>>
          /\ code' = [code EXCEPT ![g] = opened]
       \/ /\ ~Fresh \/ Mutant = "offer-each"
          /\ opened < Offers /\ opened' = opened + 1 /\ live' = live \cup {opened + 1}
          /\ code' = [code EXCEPT ![g] = opened + 1]
    /\ ph' = [ph EXCEPT ![g] = "join"]
    /\ UNCHANGED <<keeps, host, by, at, cuts, bad>>
AnswerLost(g) == /\ ph[g] = "join" /\ cuts < Cuts /\ cuts' = cuts + 1
                 /\ by[code[g]] # g
                 /\ ph' = [ph EXCEPT ![g] = "ask"] /\ code' = [code EXCEPT ![g] = 0]
                 /\ UNCHANGED <<keeps, host, opened, live, by, at, bad>>

\* The guest joins with the code, once; the host's session comes up with it.
Claim(g) == /\ ph[g] = "join" /\ code[g] \in live /\ by[code[g]] = "none"
            /\ by' = [by EXCEPT ![code[g]] = g]
            /\ UNCHANGED <<keeps, host, ph, code, opened, live, at, cuts, bad>>
Up(g) == /\ ph[g] = "join" /\ code[g] \in live /\ by[code[g]] = g
         /\ Serves
         /\ host' = "up" /\ at' = IF at = 0 THEN code[g] ELSE at
         /\ ph' = [ph EXCEPT ![g] = "up"]
         /\ bad' = bad \cup (IF keeps # {"host", "guest"} THEN {"removed"} ELSE {})
                       \cup (IF g = Stranger THEN {"stranger"} ELSE {})
         /\ UNCHANGED <<keeps, code, opened, live, by, cuts>>
\* The code is used, or its session ended: ask again.
Again(g) == /\ ph[g] = "join" /\ (code[g] \notin live \/ by[code[g]] \notin {g, "none"})
            /\ ph' = [ph EXCEPT ![g] = "ask"] /\ code' = [code EXCEPT ![g] = 0]
            /\ UNCHANGED <<keeps, host, opened, live, by, at, cuts, bad>>

-----------------------------------------------------------------------------
\* A guest's program ends, or its join fails: its box ends, unclaimed or not.
GuestEnds(g) ==
    /\ ph[g] # "idle" /\ cuts < Cuts /\ cuts' = cuts + 1
    /\ ph' = [ph EXCEPT ![g] = "idle"] /\ code' = [code EXCEPT ![g] = 0]
    /\ live' = live \ {n \in live : by[n] = g}
    /\ UNCHANGED <<keeps, host, opened, by, at, bad>>
\* The host's program ends, and every box and the address with it.
HostEnds == /\ host # "idle" /\ cuts < Cuts /\ cuts' = cuts + 1
            /\ host' = "idle" /\ live' = {} /\ at' = 0
            /\ UNCHANGED <<keeps, ph, code, opened, by, bad>>
\* The session's hour is over.
Hour == /\ host = "up" /\ at \in live /\ live' = live \ {at}
        /\ UNCHANGED <<keeps, host, ph, code, opened, by, at, cuts, bad>>
\* A side learns that its session is over (the hour, the other side gone).
HostLearns == /\ host = "up" /\ at \notin live /\ host' = "idle" /\ at' = 0 /\ live' = {}
              /\ UNCHANGED <<keeps, ph, code, opened, by, cuts, bad>>
GuestLearns(g) == /\ ph[g] = "up" /\ code[g] \notin live
                  /\ ph' = [ph EXCEPT ![g] = "idle"] /\ code' = [code EXCEPT ![g] = 0]
                  /\ UNCHANGED <<keeps, host, opened, live, by, at, cuts, bad>>

\* A side forgets the pairing: its bytes are deleted and its Meet is over, with
\* the address and what was offered ("serves-on": the address stays served). A
\* session that is up goes on.
HostForgets == /\ "host" \in keeps /\ keeps' = keeps \ {"host"}
               /\ IF host = "wait" /\ Mutant # "serves-on"
                  THEN host' = "idle" /\ live' = {} ELSE UNCHANGED <<host, live>>
               /\ UNCHANGED <<ph, code, opened, by, at, cuts, bad>>
GuestForgets == /\ "guest" \in keeps /\ keeps' = keeps \ {"guest"}
                /\ LET mine == {g \in Guests : ph[g] \in {"ask", "join"}}
                   IN /\ ph' = [g \in Callers |-> IF g \in mine THEN "idle" ELSE ph[g]]
                      /\ code' = [g \in Callers |-> IF g \in mine THEN 0 ELSE code[g]]
                      /\ live' = live \ {n \in live : by[n] \in mine}
                /\ UNCHANGED <<host, opened, by, at, cuts, bad>>

Next == \/ HostMeets \/ Hour \/ HostEnds \/ HostLearns \/ HostForgets \/ GuestForgets
        \/ \E g \in Callers : \/ GuestMeets(g) \/ Ask(g) \/ AnswerLost(g) \/ Claim(g)
                              \/ Up(g) \/ Again(g) \/ GuestEnds(g) \/ GuestLearns(g)

Spec == Init /\ [][Next]_vars
        /\ WF_vars(HostMeets) /\ WF_vars(HostLearns)
        /\ \A g \in Callers : /\ WF_vars(GuestMeets(g)) /\ WF_vars(Ask(g)) /\ WF_vars(Claim(g))
                              /\ WF_vars(Up(g)) /\ WF_vars(Again(g)) /\ WF_vars(GuestLearns(g))

-----------------------------------------------------------------------------
\* No session comes up once a side forgot the pairing.
RemovedStaysOut == "removed" \notin bad
StrangerStaysOut == "stranger" \notin bad
\* One box at a time, which the relay counts as any app's.
OneOffer == Cardinality(live) <= 1
\* A guest that believes it has a session has the host's: no two at once.
OneSession == \A g \in Callers : ph[g] = "up" /\ code[g] \in live => host = "up" /\ at = code[g]
OneGuest == Cardinality({g \in Callers : ph[g] = "up" /\ code[g] \in live}) <= 1

\* While both keep it, the two meet, or the behaviour's offers are used up.
Meets == <>(\/ host = "up" \/ keeps # {"host", "guest"} \/ opened = Offers)

WitnessMet == ~(host = "up" /\ at \in live)
WitnessMetAgain == ~(host = "up" /\ at = 2 /\ at \in live /\ cuts = 0)
WitnessSameCode == ~(cuts = 1 /\ opened = 1 /\ host = "up" /\ at \in live)
WitnessTwoAsk == ~(\E g, h \in Guests : g # h /\ ph[g] = "up" /\ ph[h] = "join" /\ code[h] = code[g])
WitnessForgotten == ~(keeps = {"guest"} /\ host = "idle" /\ \E g \in Guests : ph[g] = "ask")
WitnessSessionOutlives == ~(keeps = {} /\ host = "up" /\ at \in live)
=============================================================================

------------------------------ MODULE PeerLife ------------------------------
(* How long a session of send/peer lasts (README.md "PeerLife.tla"). The    *)
(* relay holds a box for it, for Life ticks from the claim, and carries its *)
(* bytes only with the box. A direct path needs neither: the session goes   *)
(* on without a box, and gets another through its pairing (PeerMeet.tla)    *)
(* when that path dies. The two sides, the path between them, the relay's   *)
(* box and its place among the apps' (relaycore/spec/AppPool.tla).          *)
(* Out of scope: bytes and streams (link's DirectPath.tla), who may join.   *)
EXTENDS Naturals

CONSTANTS Life,    \* ticks the relay gives a box
          Warn,    \* ticks before its end a relayed session is told
          Idle,    \* ticks a side waits for a silent one
          Boxes,   \* boxes opened in a behaviour, the first included
          Paired,  \* the two kept a pairing
          Changed, \* this program is changed: it does not end at the relay's word
          Mutant   \* "none", or a bug put back

Sides == {"host", "guest"}
Other(s) == IF s = "host" THEN "guest" ELSE "host"

VARIABLES
    path,   \* "relay", "direct", "none"
    box,    \* the relay holds the session's box
    age,    \* its age
    boxes,  \* boxes so far
    full,   \* the apps' part of the relay is taken by others
    up,     \* s -> "up", "dead" (its program died), or why it ended
    said,   \* "", "close", "removed": a side's word, on its way
    told,   \* the app was told of this box's end
    quiet,  \* ticks since a side went silent, or no path came
    carried \* ghost: the relay carried bytes with no box, or past its life

vars == <<path, box, age, boxes, full, up, said, told, quiet, carried>>

Ends == {"closed", "removed", "over", "gone", "full", "nopairing"}
Up(s) == up[s] = "up"
Both == \A s \in Sides : Up(s)
Any == \E s \in Sides : Up(s)
EndAll(why) == up' = [s \in Sides |-> IF Up(s) THEN why ELSE up[s]]

TypeOK ==
    /\ path \in {"relay", "direct", "none"} /\ box \in BOOLEAN /\ age \in 0..Life + 1
    /\ boxes \in 1..Boxes /\ full \in BOOLEAN /\ up \in [Sides -> Ends \cup {"up", "dead"}]
    /\ said \in {"", "close", "removed"} /\ told \in BOOLEAN /\ quiet \in 0..Idle
    /\ carried \in BOOLEAN

Init ==
    /\ path = "relay" /\ box = TRUE /\ age = 0 /\ boxes = 1 /\ full = FALSE
    /\ up = [s \in Sides |-> "up"] /\ said = "" /\ told = FALSE /\ quiet = 0
    /\ carried = FALSE

\* The direct path comes up: its signalling goes through the relay.
Direct == /\ Both /\ path = "relay" /\ box /\ path' = "direct"
          /\ UNCHANGED <<box, age, boxes, full, up, said, told, quiet, carried>>

\* It dies: the relay takes the session on with its box, and only with it
\* ("free-leg": without one too).
DirectDies ==
    /\ Any /\ path = "direct"
    /\ path' = IF box \/ Mutant = "free-leg" THEN "relay" ELSE "none"
    /\ UNCHANGED <<box, age, boxes, full, up, said, told, quiet, carried>>

\* The relay carries bytes of the session.
Carry == /\ path = "relay" /\ Any
         /\ carried' = (carried \/ ~box \/ age > Life)
         /\ UNCHANGED <<path, box, age, boxes, full, up, said, told, quiet>>

\* The app is told Warn ticks ahead, or as soon as the session is relayed.
Near == box /\ path = "relay" /\ age + Warn >= Life /\ Any /\ ~told
Tell == /\ Near /\ Mutant # "no-warning" /\ told' = TRUE
        /\ UNCHANGED <<path, box, age, boxes, full, up, said, quiet, carried>>

\* The box ends: at its Life, which the relay counts ("client-counts": it
\* leaves that to the program), or with the relay (Restart). A session on a
\* direct path goes on ("box-is-session": it ends with its box).
BoxEnds(why) ==
    /\ box' = FALSE
    /\ IF path = "direct" /\ Mutant # "box-is-session"
       THEN UNCHANGED <<path, up>>
       ELSE /\ path' = IF path = "relay" THEN "none" ELSE path
            /\ IF Changed THEN UNCHANGED up ELSE EndAll(why)
Over == /\ box /\ age = Life
        /\ ~(Mutant = "client-counts" /\ Changed)
        /\ ~(Near /\ Mutant # "no-warning")
        /\ BoxEnds("over")
        /\ UNCHANGED <<age, boxes, full, said, told, quiet, carried>>
Restart == /\ box /\ Any /\ path = "direct" /\ BoxEnds("gone")
           /\ UNCHANGED <<age, boxes, full, said, told, quiet, carried>>

\* No path and no box: another box through the pairing, a new Life. The pool
\* counts it as any app's: full, both sides end and say so ("full-silent":
\* they wait on). No pairing: they end, by name.
Rebox ==
    /\ path = "none" /\ ~box
    /\ Both \/ (Mutant = "box-after-removal" /\ said = "removed" /\ Any)
    /\ Paired /\ ~full /\ boxes < Boxes
    /\ box' = TRUE /\ age' = 0 /\ boxes' = boxes + 1 /\ told' = FALSE /\ quiet' = 0
    /\ path' = "relay"
    /\ UNCHANGED <<full, up, said, carried>>
Refused == Both /\ path = "none" /\ ~box /\ Paired /\ full
Full == /\ Refused /\ Mutant # "full-silent"
        /\ EndAll("full")
        /\ UNCHANGED <<path, box, age, boxes, full, said, told, quiet, carried>>
NoPairing == /\ Any /\ path = "none" /\ ~box /\ ~Paired
             /\ EndAll("nopairing")
             /\ UNCHANGED <<path, box, age, boxes, full, said, told, quiet, carried>>
Others == /\ full' = ~full
          /\ UNCHANGED <<path, box, age, boxes, up, said, told, quiet, carried>>

\* A side closes the session, or removes the other: it ends at once, and its
\* word goes on whatever path there is. The box goes with it.
Leaves(s, w) ==
    /\ Up(s) /\ said = ""
    /\ up' = [up EXCEPT ![s] = IF w = "close" THEN "closed" ELSE "removed"]
    /\ said' = w
    /\ UNCHANGED <<path, box, age, boxes, full, told, quiet, carried>>
\* ("removal-waits": the other side goes on with it.)
Hears(s) ==
    /\ Up(s) /\ said # "" /\ path # "none"
    /\ ~(Mutant = "removal-waits" /\ said = "removed")
    /\ up' = [up EXCEPT ![s] = IF said = "close" THEN "closed" ELSE "removed"]
    /\ box' = FALSE
    /\ UNCHANGED <<path, age, boxes, full, said, told, quiet, carried>>

Dies(s) == /\ Up(s) /\ up' = [up EXCEPT ![s] = "dead"]
           /\ UNCHANGED <<path, box, age, boxes, full, said, told, quiet, carried>>

\* Time. A side that hears nothing for Idle ticks ends ("no-idle": never).
Silent == (\E s \in Sides : Up(s) /\ ~Up(Other(s))) \/ (Any /\ path = "none")
Gone == /\ Any /\ quiet = Idle /\ Silent /\ Mutant # "no-idle"
        /\ ~Refused \/ Mutant = "full-silent"
        /\ EndAll("gone") /\ box' = FALSE
        /\ UNCHANGED <<path, age, boxes, full, said, told, quiet, carried>>
Tick ==
    /\ Any
    /\ box => age < Life \/ (Mutant = "client-counts" /\ Changed /\ age <= Life)
    /\ ~Near \/ Mutant = "no-warning"
    /\ said = "" \/ path = "none" \/ Mutant = "removal-waits" \* a word is heard at once
    /\ Silent => quiet < Idle \/ Mutant = "no-idle"
    /\ age' = IF box /\ age <= Life THEN age + 1 ELSE age
    /\ quiet' = IF Silent THEN (IF quiet < Idle THEN quiet + 1 ELSE quiet) ELSE 0
    /\ UNCHANGED <<path, box, boxes, full, up, said, told, carried>>

Next == \/ Direct \/ DirectDies \/ Carry \/ Tell \/ Over \/ Restart \/ Rebox \/ Full
        \/ NoPairing \/ Others \/ Gone \/ Tick
        \/ \E s \in Sides : Leaves(s, "close") \/ Leaves(s, "removed") \/ Hears(s) \/ Dies(s)

Spec == Init /\ [][Next]_vars
        /\ WF_vars(Tell) /\ WF_vars(Over) /\ SF_vars(Full) /\ WF_vars(NoPairing)
        /\ SF_vars(Gone) /\ WF_vars(Tick) /\ \A s \in Sides : WF_vars(Hears(s))

-----------------------------------------------------------------------------
\* The relay carries nothing without a box, nor past its life, whatever the
\* program does.
RelayWithinLife == ~carried
\* The hour ends no session that has a direct path, and no box's end does.
DirectNeverOver == [][\A s \in Sides : Up(s) /\ path = "direct" => up'[s] \notin {"over", "full", "nopairing"} /\ (up'[s] = "gone" => quiet = Idle)]_vars
\* A session that the hour ended was told of it.
ToldBefore == (\E s \in Sides : up[s] = "over") => told
\* No box opens for a removed side.
RemovedIsOver == [][said = "removed" => ~(~box /\ box')]_vars
\* A side whose other closed, removed it or died ends too.
EndsBoth == (\E s \in Sides : ~Up(s)) ~> ~Any
\* A removal is heard, not waited out, where there is a path.
RemovalHeard == \A s \in Sides : up[s] = "gone" /\ said = "removed" => path = "none" \/ \E o \in Sides : up[o] = "dead"
\* No stall with no path: another box, or an end.
NoStall == (path = "none" /\ Any) ~> (path # "none" \/ ~Any)
\* A full pool is said, not waited out.
SaidFull == [][Refused => \A s \in Sides : up'[s] # "gone"]_vars

WitnessPastTheHour == ~(path = "direct" /\ ~box /\ age = Life /\ Both)
WitnessNewBox == ~(boxes = 2 /\ path = "relay" /\ age > 0 /\ Both)
WitnessOver == ~(\E s \in Sides : up[s] = "over")
WitnessFull == ~(\E s \in Sides : up[s] = "full")
WitnessNoPairing == ~(\E s \in Sides : up[s] = "nopairing")
WitnessGone == ~(path = "direct" /\ ~box /\ \E s \in Sides : up[s] = "gone")
WitnessRemovedDirect == ~(path = "direct" /\ ~box /\ \A s \in Sides : up[s] = "removed")
=============================================================================

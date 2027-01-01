----------------------------- MODULE CarrierNet -----------------------------
(***************************************************************************)
(* A share party's carrier to the relay while its device changes networks *)
(* (core/anonshare network.go; README "CarrierNet.tla"). What was opened  *)
(* on a network the device left carries nothing, and nothing says so: the *)
(* silence bound (45 s) ends it, and a word on its way, the receiver's    *)
(* ACCEPT say, waits as long. So the party hears of each change and, once *)
(* it did, has nothing left of the network before: not the carrier, not a *)
(* dial under way (it hangs), not the spare QUIC session (the next carrier *)
(* would wait for its answer). A change that leaves the route as it was   *)
(* (a second network joined) ends nothing: a slow carrier that lives is   *)
(* never cut. A change nobody tells the party of is the silence bound's.  *)
(* Every network is a new one: a device back on the one before within the *)
(* moment a burst of changes settles is not modelled. What a cut carrier's *)
(* frames do is CarrierResume.tla's.                                      *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    MaxMoves, \* changes of the network
    Mutant    \* "none", or a bug put back (spec/README.md)

VARIABLES
    net,    \* the network the device is on: 1.., 0: none
    moves,  \* changes so far; the last network's number
    due,    \* a change was told and not yet acted on
    cur,    \* the carrier: its state and the network it was opened on
    spare,  \* the network the spare QUIC session was opened on (0: none)
    untold, \* ghost: a change the device was not told of
    waited, \* ghost: the silence bound ended a carrier
    cut     \* ghost: a change ended a carrier whose route stood

vars == <<net, moves, due, cur, spare, untold, waited, cut>>

None == [st |-> "none", on |-> 0]
Lives(on) == net # 0 /\ on = net

TypeOK ==
    /\ net \in 0..MaxMoves + 1 /\ moves \in 0..MaxMoves
    /\ due \in BOOLEAN
    /\ cur \in [st : {"none", "dialing", "up"}, on : 0..MaxMoves + 1]
    /\ spare \in 0..MaxMoves + 1
    /\ untold \in BOOLEAN /\ waited \in BOOLEAN /\ cut \in BOOLEAN

Init ==
    /\ net = 1 /\ moves = 0 /\ due = FALSE /\ cur = None /\ spare = 0
    /\ untold = FALSE /\ waited = FALSE /\ cut = FALSE

\* The device is on another network, or on none; told: its system says so.
Move(told) ==
    /\ moves < MaxMoves
    /\ moves' = moves + 1
    /\ net' \in {0, moves + 2}
    /\ due' = (due \/ told)
    /\ untold' = (untold \/ ~told)
    /\ UNCHANGED <<cur, spare, waited, cut>>

\* It has a network again: a change like any other, told as the one before.
Back ==
    /\ net = 0
    /\ net' = moves + 1
    /\ due' = (due \/ ~untold)
    /\ UNCHANGED <<moves, cur, spare, untold, waited, cut>>

\* A change that leaves the route to the relay as it was.
Join ==
    /\ moves < MaxMoves /\ net # 0
    /\ moves' = moves + 1
    /\ due' = TRUE
    /\ UNCHANGED <<net, cur, spare, untold, waited, cut>>

\* The party acts on the change (netChanged): what the route left ends.
\* Mutants: deaf (the code before: nothing ends), keeps-dial (the dial under
\* way goes on), keeps-spare, cut-always (whatever the route).
Hear ==
    /\ due
    /\ due' = FALSE
    /\ LET ends(on) == Mutant # "deaf" /\ (~Lives(on) \/ Mutant = "cut-always")
           c == cur.st # "none" /\ ends(cur.on) /\ ~(Mutant = "keeps-dial" /\ cur.st = "dialing")
       IN /\ cur' = IF c THEN None ELSE cur
          /\ cut' = (cut \/ (c /\ Lives(cur.on)))
          /\ spare' = IF spare # 0 /\ ends(spare) /\ Mutant # "keeps-spare" THEN 0 ELSE spare
    /\ UNCHANGED <<net, moves, untold, waited>>

\* The next carrier: over the spare session if one is up, else dialled on
\* the device's network. With none the dial fails at once, and is tried again.
Dial ==
    /\ cur.st = "none"
    /\ spare # 0 \/ net # 0
    /\ cur' = [st |-> "dialing", on |-> IF spare # 0 THEN spare ELSE net]
    /\ spare' = 0
    /\ UNCHANGED <<net, moves, due, untold, waited, cut>>

Up ==
    /\ cur.st = "dialing" /\ Lives(cur.on)
    /\ cur' = [cur EXCEPT !.st = "up"]
    /\ UNCHANGED <<net, moves, due, spare, untold, waited, cut>>

SpareUp ==
    /\ cur.st = "up" /\ spare = 0 /\ net # 0
    /\ spare' = net
    /\ UNCHANGED <<net, moves, due, cur, untold, waited, cut>>

\* The silence bound, or a hanging dial's own: far longer than a change
\* takes to be acted on, so not while one is due.
Silence ==
    /\ cur.st # "none" /\ ~Lives(cur.on) /\ ~due
    /\ cur' = None
    /\ waited' = TRUE
    /\ UNCHANGED <<net, moves, due, spare, untold, cut>>

Next == (\E t \in BOOLEAN : Move(t)) \/ Back \/ Join \/ Hear \/ Dial \/ Up \/ SpareUp \/ Silence

Spec == Init /\ [][Next]_vars /\ WF_vars(Back) /\ WF_vars(Hear) /\ WF_vars(Dial) /\ WF_vars(Up) /\ WF_vars(Silence)

\* The silence bound ends a carrier only where a change was not told.
Prompt == waited => untold

\* Once every change was told and acted on, nothing is left of a network
\* the device is no longer on.
NothingLeft ==
    (~due /\ ~untold) => /\ cur.st # "none" => Lives(cur.on)
                         /\ spare # 0 => Lives(spare)

\* A change never ends a carrier whose route stands.
KeepsLiving == ~cut

\* The changes over, the party has a carrier that lives, told or not.
Recovers == <>[](cur.st = "up" /\ Lives(cur.on))

\* Witnesses: what a run reaches (violated on purpose, spec.sh mutants).
WitnessHeardAndBack == ~(moves = MaxMoves /\ ~untold /\ cur.st = "up" /\ Lives(cur.on) /\ cur.on > 1)
WitnessUntoldWaited == ~(waited /\ cur.st = "up")
WitnessKeptAcrossJoin == ~(moves > 0 /\ ~due /\ cur.st = "up" /\ cur.on = 1 /\ net = 1)
=============================================================================

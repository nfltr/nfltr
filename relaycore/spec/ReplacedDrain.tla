---------------------------- MODULE ReplacedDrain ----------------------------
(* How long the sessions open on an agent's connection run on once another *)
(* process took the agent over at another replica (a rolling update's new  *)
(* pod): the agent's --drain, counted from its stop, and                   *)
(* the relay's own bound of the replaced connection (spec/README.md        *)
(* "ReplacedDrain.tla"). Time counts from the takeover.                    *)
EXTENDS Naturals

CONSTANTS
    Wait,    \* dataplane.ReplacedWait, and the agent's own bound before a stop (moveTCPBound)
    Cap,     \* replacedDrainMax: what the relay adds for a declared drain at most
    MaxAsk,  \* the longest --drain
    Mutant   \* "none" or a bug put back

None == Wait + 1 \* stop: not yet (the agent leaves its connection at Wait without one)
Min(a, b) == IF a < b THEN a ELSE b

VARIABLES
    ask,    \* the agent's drain (0: none)
    newA,   \* the agent states its drain when it connects (DrainForHeader)
    newR,   \* the relay reads it and answers with how long it keeps the connection
    now,    \* since the takeover
    stop,   \* when the agent was told to stop, None before
    sess,   \* "open", "done" (it ended itself), "relay", "agent" (who cut it)
    said    \* the agent said that the relay may end its sessions before the drain does

vars == <<ask, newA, newR, now, stop, sess, said>>

\* How long the relay keeps the connection.
Keeps ==
    IF ~(newA /\ newR) \/ Mutant = "fixed-wait" THEN Wait
    ELSE Wait + (IF Mutant = "trust-word" THEN ask ELSE Min(ask, Cap))
\* What the agent knows of it: the relay's answer, or an old relay's bound.
Heard == IF newA /\ newR THEN Wait + Min(ask, Cap) ELSE Wait

Init ==
    /\ ask \in 0..MaxAsk /\ newA \in BOOLEAN /\ newR \in BOOLEAN
    /\ now = 0 /\ stop = None /\ sess = "open" /\ said = FALSE

\* The agent is told to stop, up to Wait after it was replaced.
Stop ==
    /\ sess = "open" /\ stop = None /\ now <= Wait
    /\ stop' = now
    /\ said' = (newA /\ now + ask > Heard /\ Mutant # "short-unsaid")
    /\ UNCHANGED <<ask, newA, newR, now, sess>>

SessionEnds ==
    /\ sess = "open" /\ sess' = "done"
    /\ UNCHANGED <<ask, newA, newR, now, stop, said>>

RelayDue == now >= Keeps
AgentDue == IF stop = None THEN now >= Wait ELSE now >= stop + ask

RelayCuts ==
    /\ sess = "open" /\ RelayDue /\ sess' = "relay"
    /\ UNCHANGED <<ask, newA, newR, now, stop, said>>

AgentCuts ==
    /\ sess = "open" /\ AgentDue /\ sess' = "agent"
    /\ UNCHANGED <<ask, newA, newR, now, stop, said>>

\* Timers fire on time: no tick passes a bound that is due.
Tick ==
    /\ sess = "open" /\ ~RelayDue /\ ~AgentDue
    /\ now' = now + 1
    /\ UNCHANGED <<ask, newA, newR, stop, sess, said>>

Next == Stop \/ SessionEnds \/ RelayCuts \/ AgentCuts \/ Tick
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ ask \in 0..MaxAsk /\ newA \in BOOLEAN /\ newR \in BOOLEAN
    /\ now \in 0..(Wait + MaxAsk) /\ stop \in 0..None
    /\ sess \in {"open", "done", "relay", "agent"} /\ said \in BOOLEAN

\* The relay cuts no session before its agent's drain is over, unless the
\* agent said that it may.
KeepsWord == sess = "relay" /\ newA /\ stop # None /\ ~said => now >= stop + ask
\* A drain within the cap is kept, whenever the stop came.
WithinCapKept == sess = "relay" /\ newA /\ newR /\ stop # None /\ ask <= Cap => now >= stop + ask
\* An agent cannot hold the relay by what it states.
Bounded == sess = "open" => now <= Wait + Cap
\* A pair of which one is old: the bound it had.
OldPair == sess = "relay" /\ ~(newA /\ newR) => now = Wait

WitnessLongDrain == ~(sess = "agent" /\ stop # None /\ ask = Cap /\ now > Wait)
WitnessPastCap == ~(sess = "relay" /\ newA /\ newR /\ said)
WitnessOldRelay == ~(sess = "relay" /\ newA /\ ~newR /\ said)
==============================================================================

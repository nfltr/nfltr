----------------------------- MODULE PassRevokes -----------------------------
\* How a giver's revokes of the passes it gave reach a serving machine
\* (spec/passon/README.md; the code: client/orgid passgive.go, revokebound.go).
\*
\* A giver's machine keeps the revokes it signed in a file and publishes them
\* in its revoke mailbox, one message that replaces the one before. Several
\* nfltr processes run there at once: nfltr access revoke, and each command
\* that nfltr access pass started, which revokes its own pass when it ends.
\* Any of them may be killed between two steps. The serving machine takes what
\* it reads in the mailbox and keeps it, at most Bound of one giver, and may
\* forget a revoke once the pass has ended.
\*
\* What must not happen without a word: a revoke that a command said it
\* published is not in the mailbox, or not taken by a machine that reads it.
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    P,       \* passes, by number
    MaxTime,
    Life,    \* a pass's
    Bound,   \* revokes of one giver a serving machine keeps
    Mutant

VARIABLES
    now,
    ends,    \* ends[p]: when pass p ends; 0: not given yet
    pc,      \* pc[p]: the process that revokes p: "-", "kept", "read", "said"
    copy,    \* copy[p]: what that process read of the file
    lock,    \* who holds the file's lock; 0: nobody
    kept,    \* the revokes in the giver's file
    box,     \* the mailbox's one message
    held,    \* what the serving machine holds
    read     \* history: what was in the mailbox when the machine last read it
vars == <<now, ends, pc, copy, lock, kept, box, held, read>>

Given == {p \in P : ends[p] # 0}
\* A pass that ended needs no revoke.
Live(t) == {p \in P : ends[p] > t}

Init ==
    /\ now = 1 /\ ends = [p \in P |-> 0] /\ pc = [p \in P |-> "-"] /\ copy = [p \in P |-> {}]
    /\ lock = 0 /\ kept = {} /\ box = {} /\ held = {} /\ read = {}

TypeOK ==
    /\ now \in 1..MaxTime /\ ends \in [P -> 0..(MaxTime + Life)]
    /\ pc \in [P -> {"-", "kept", "read", "said"}] /\ copy \in [P -> SUBSET P]
    /\ lock \in P \cup {0} /\ kept \subseteq P /\ box \subseteq P /\ held \subseteq P /\ read \subseteq P

\* The giver signs a pass: only while fewer than Bound of its passes have not
\* ended, since each of them may need a revoke that a machine must keep.
Give(p) ==
    /\ ends[p] = 0 /\ lock = 0
    /\ Cardinality(Live(now)) < Bound \/ Mutant = "gives-past-bound"
    /\ ends' = [ends EXCEPT ![p] = now + Life]
    /\ UNCHANGED <<now, pc, copy, lock, kept, box, held, read>>

\* A process keeps its revoke first, under the file's lock, which it holds
\* until it published.
Keep(p) ==
    /\ p \in Given /\ pc[p] = "-"
    /\ lock = 0 \/ Mutant = "no-lock"
    /\ lock' = IF Mutant = "no-lock" THEN 0 ELSE p
    /\ kept' = IF Mutant = "own-not-kept" THEN kept ELSE kept \cup {p}
    /\ pc' = [pc EXCEPT ![p] = "kept"]
    /\ UNCHANGED <<now, ends, copy, box, held, read>>

\* It reads the file and leaves out what has ended, its own pass too.
Read(p) ==
    /\ pc[p] = "kept"
    /\ copy' = [copy EXCEPT ![p] = {q \in kept \cup {p} : q \in Live(now) \/ Mutant = "publishes-ended"}]
    /\ pc' = [pc EXCEPT ![p] = "read"]
    /\ UNCHANGED <<now, ends, lock, kept, box, held, read>>

Publish(p) ==
    /\ pc[p] = "read"
    /\ box' = copy[p]
    /\ pc' = [pc EXCEPT ![p] = "said"] /\ copy' = [copy EXCEPT ![p] = {}]
    /\ lock' = IF lock = p THEN 0 ELSE lock
    /\ UNCHANGED <<now, ends, kept, held, read>>

\* A process is killed before it published, or the relay does not answer: it
\* said nothing, the system frees its lock, and the revoke may be run again.
Kill(p) ==
    /\ pc[p] \in {"kept", "read"}
    /\ pc' = [pc EXCEPT ![p] = "-"] /\ copy' = [copy EXCEPT ![p] = {}]
    /\ lock' = IF lock = p THEN 0 ELSE lock
    /\ UNCHANGED <<now, ends, kept, box, held, read>>

\* The serving machine reads the mailbox. It forgets what has ended, then
\* takes what is new while there is room, in any order.
Take ==
    LET mine == {q \in held : q \in Live(now) \/ Mutant = "counts-ended"}
        new == {q \in box : (q \in Live(now) \/ Mutant = "counts-ended") /\ q \notin mine}
    IN /\ read # box \/ ~((box \cap Live(now)) \subseteq held)
       /\ read' = box
       /\ \E s \in SUBSET new :
            /\ Cardinality(mine) + Cardinality(s) <= Bound
            /\ s = new \/ Cardinality(mine) + Cardinality(s) = Bound
            /\ held' = mine \cup s
       /\ UNCHANGED <<now, ends, pc, copy, lock, kept, box>>

\* ... at any time, not only then; early: before the pass has ended.
Forget ==
    \E q \in held :
        /\ now >= ends[q] \/ (Mutant = "forgets-early" /\ now + 1 >= ends[q])
        /\ held' = held \ {q}
        /\ UNCHANGED <<now, ends, pc, copy, lock, kept, box, read>>

Tick == now < MaxTime /\ now' = now + 1 /\ UNCHANGED <<ends, pc, copy, lock, kept, box, held, read>>

Next ==
    \/ \E p \in P : Give(p) \/ Keep(p) \/ Read(p) \/ Publish(p) \/ Kill(p)
    \/ Take \/ Forget \/ Tick
Spec == Init /\ [][Next]_vars

\* What a command said it published stays in the mailbox until the pass ends,
\* whatever other commands publish after it.
SaidStays == \A p \in P : pc[p] = "said" /\ p \in Live(now) => p \in box

\* A machine that read the mailbox holds every revoke that was in it.
ReadIsHeld == \A p \in read : p \in Live(now) => p \in held

\* The message does not grow with the passes ever given.
BoxBounded == Cardinality(box) <= Bound

\* Each must be reached.
WitnessTwoSaid == ~(\E p, q \in P : p # q /\ pc[p] = "said" /\ pc[q] = "said" /\ {p, q} \subseteq held \cap Live(now))
WitnessKilledThenPublished == ~(\E p, q \in P : p # q /\ pc[p] = "-" /\ p \in box /\ pc[q] = "said")
WitnessBoundReached == ~(Cardinality(held \cap Live(now)) = Bound)
WitnessGivenAgain == ~(Cardinality(Given) > Bound)
=============================================================================

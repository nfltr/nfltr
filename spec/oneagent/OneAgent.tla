------------------------------ MODULE OneAgent ------------------------------
(* One nfltr agent per machine (per user): the process that holds the      *)
(* machine's identity and a pool of relay and direct connections, and the  *)
(* local applications that attach to it over a local socket and open their *)
(* sessions through it (spec/oneagent/README.md).     *)
(* spec/oneagent/README.md). The layers below are modelled only by what    *)
(* their specs guarantee: a connection is an ordered byte stream per       *)
(* session (link Link.tla); a connection that ends ends its sessions with  *)
(* an error at both ends (Link.tla, relay AgentStop.tla); credit and the   *)
(* wait for a turn on one connection (link CreditGrow.tla TurnBound); a    *)
(* move to a direct path (link DirectPath.tla) is drain-then-switch.       *)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Apps,     \* local processes that may try to attach
    Allowed,  \* those the local policy admits (peer credentials: same uid)
    Sess,     \* session slots
    Conns,    \* pool connection slots
    Cap,      \* interactive sessions one connection takes
    Quota,    \* sessions one application may hold at once
    Bytes,    \* bytes an application writes on a session (numbered 1..Bytes)
    MaxEnv,   \* crashes, upgrades, relay connection deaths, direct paths found
    Classes,  \* session classes a config explores: "int", "bulk"
    Env,      \* the environment events a config explores: "crash", "drain",
              \* "die" (a relay connection), "direct" (a path found), "revoke"
    Mutant    \* "none" or a bug the design prevents (mutants.txt)

None == "none"

VARIABLES
    ag,       \* the agent: "up" | "drain" (upgrade: GOAWAY, existing sessions run) | "down"
    att,      \* att[a]: "off" | "on" (attached) | "gone" (exited; not yet reaped)
    want,     \* want[a]: "no" | "int" | "bulk": an open asked for, not yet answered
    wq,       \* wq[k]: the apps waiting for an open of class k, in arrival order
    ss,       \* ss[s]: a session (FreeSess's fields)
    cs,       \* cs[c]: a pool connection: st "free" | "up", cls, path "relay" | "direct"
    q,        \* q[c]: the bytes <<s, n>> on connection c toward the peer, in order
    id,       \* the machine identity: "ok" | "revoked" (at the relay, the CRL)
    known,    \* the agent knows its identity is revoked (kept on disk)
    learned,  \* ghost: the agent ever knew
    seen,     \* ghost, events seen: "present" (key presented after it knew),
              \* "reorder", "cleancut" (an end told clean with bytes missing),
              \* "restart", "told" (a cut's code reached both ends),
              \* "movedclean", "drainedclean" (a clean end on a direct path, in a drain)
    env       \* environment events so far

vars == <<ag, att, want, wq, ss, cs, q, id, known, learned, seen, env>>

FreeSess == [st |-> "free", app |-> None, cls |-> "int", c |-> None,
             sent |-> 0, dlv |-> 0]
FreeConn == [st |-> "free", cls |-> "int", path |-> "relay"]

TypeOK ==
    /\ ag \in {"up", "drain", "down"}
    /\ att \in [Apps -> {"off", "on", "gone"}]
    /\ want \in [Apps -> {"no", "int", "bulk"}]
    /\ wq \in [Classes -> Seq(Apps)]
    /\ \A s \in Sess : /\ ss[s].st \in {"free", "open", "cut"}
                       /\ ss[s].sent \in 0..Bytes /\ ss[s].dlv \in 0..Bytes
    /\ \A c \in Conns : cs[c].st \in {"free", "up"} /\ cs[c].path \in {"relay", "direct"}
    /\ id \in {"ok", "revoked"} /\ known \in BOOLEAN /\ learned \in BOOLEAN
    /\ seen \subseteq {"present", "reorder", "cleancut", "restart", "told", "movedclean", "drainedclean"} /\ env \in 0..MaxEnv

Init ==
    /\ ag = "up"
    /\ att = [a \in Apps |-> "off"]
    /\ want = [a \in Apps |-> "no"]
    /\ wq = [k \in Classes |-> <<>>]
    /\ ss = [s \in Sess |-> FreeSess]
    /\ cs = [c \in Conns |-> FreeConn]
    /\ q = [c \in Conns |-> <<>>]
    /\ id = "ok" /\ known = FALSE /\ learned = FALSE
    /\ seen = {} /\ env = 0

Open_ == {s \in Sess : ss[s].st = "open"}
On(c) == {s \in Open_ : ss[s].c = c}
Held(a) == {s \in Open_ : ss[s].app = a}
InFlight(s, c) == \E i \in 1..Len(q[c]) : q[c][i][1] = s
\* Interactive sessions share a connection up to Cap; a bulk session (one
\* stripe of nfltr-send's --connections) has a connection of its own.
Room(c, k) ==
    /\ cs[c].st = "up"
    /\ IF Mutant = "bulk-shares"
       THEN Cardinality(On(c)) < Cap
       ELSE cs[c].cls = k /\ IF k = "bulk" THEN On(c) = {} ELSE Cardinality(On(c)) < Cap

\* The sessions in S end with an error code: their bytes in flight are
\* dropped; Tell carries the code to both ends.
Cut(S) == [s \in Sess |-> IF s \in S THEN [ss[s] EXCEPT !.st = "cut"] ELSE ss[s]]
Drop(S) == [c \in Conns |-> SelectSeq(q[c], LAMBDA e : e[1] \notin S)]
AllFree == [c \in Conns |-> FreeConn]
NoQ == [c \in Conns |-> <<>>]
Off == [a \in Apps |-> "off"]
NoWant == [a \in Apps |-> "no"]
\* the waiting opens without those of the apps in S
Unq(S) == [k \in Classes |-> SelectSeq(wq[k], LAMBDA x : x \notin S)]

(* ---------------- the applications ---------------- *)

\* connect to the agent's socket; the agent checks the peer's credentials
Attach(a) ==
    /\ ag = "up" /\ att[a] = "off"
    /\ a \in Allowed \/ Mutant = "no-peercred"
    /\ att' = [att EXCEPT ![a] = "on"]
    /\ UNCHANGED <<ag, want, wq, ss, cs, q, id, known, learned, seen, env>>

\* ask the agent for a session (interactive or bulk)
Want(a, k) ==
    /\ ag = "up" /\ att[a] = "on" /\ want[a] = "no" /\ ~known
    /\ want' = [want EXCEPT ![a] = k]
    /\ wq' = [wq EXCEPT ![k] = Append(@, a)]
    /\ UNCHANGED <<ag, att, ss, cs, q, id, known, learned, seen, env>>

\* the application writes its next byte; the agent puts it on the session's connection
Write(s) ==
    /\ ss[s].st = "open" /\ ss[s].sent < Bytes
    /\ ss' = [ss EXCEPT ![s].sent = @ + 1]
    /\ q' = [q EXCEPT ![ss[s].c] = Append(@, <<s, ss[s].sent + 1>>)]
    /\ UNCHANGED <<ag, att, want, wq, cs, id, known, learned, seen, env>>

\* both directions ended and the peer took every byte (pipe's clean end):
\* both ends are told clean and the slot is free again
End(s) ==
    /\ ss[s].st = "open" /\ ss[s].sent = Bytes /\ ss[s].dlv = Bytes
    /\ ss' = [ss EXCEPT ![s] = FreeSess]
    /\ seen' = seen \cup (IF cs[ss[s].c].path = "direct" THEN {"movedclean"} ELSE {})
                     \cup (IF ag = "drain" THEN {"drainedclean"} ELSE {})
    /\ UNCHANGED <<ag, att, want, wq, cs, q, id, known, learned, env>>

\* the application exits (its local connection closes)
Exit(a) ==
    /\ att[a] = "on"
    /\ att' = [att EXCEPT ![a] = "gone"]
    /\ want' = [want EXCEPT ![a] = "no"] /\ wq' = Unq({a})
    /\ UNCHANGED <<ag, ss, cs, q, id, known, learned, seen, env>>

(* ---------------- the agent ---------------- *)

\* the identity learned revoked: every session ends, no connection stays up
Revoked ==
    /\ known' = TRUE /\ learned' = TRUE
    /\ IF Mutant = "revoke-keeps" THEN UNCHANGED <<ss, cs, q, want, wq>>
       ELSE /\ ss' = Cut(Open_) /\ cs' = AllFree /\ q' = NoQ /\ want' = NoWant /\ wq' = Unq(Apps)

\* a new pool connection, presenting the machine's key: for the first
\* waiting open of a class, under its quota, that no connection has room
\* for (a refused open never makes the pool grow), or to stay online (presence: the agent keeps one
\* relay connection while it runs). A refusal is how a revocation may be learned.
Dial(c, k, p) ==
    /\ ag = "up" /\ cs[c].st = "free" /\ q[c] = <<>>
    /\ ~known \/ Mutant = "present-after-revoke"
    /\ \/ /\ wq[k] # <<>> /\ ~\E d \in Conns : Room(d, k)
          \* only for an open it will place: the first waiting, under its quota
          /\ Cardinality(Held(Head(wq[k]))) < Quota \/ Mutant = "no-quota"
       \/ k = "int" /\ ~\E d \in Conns : cs[d].st = "up"
    /\ seen' = IF learned THEN seen \cup {"present"} ELSE seen
    /\ IF id = "revoked"
       THEN Revoked /\ UNCHANGED <<ag, att, id, env>>
       ELSE /\ cs' = [cs EXCEPT ![c] = [st |-> "up", cls |-> k, path |-> p]]
            /\ UNCHANGED <<ag, att, want, wq, ss, q, id, known, learned, env>>

\* a direct path to the peer is up (punched): a connection of its own
DirectUp(c) ==
    /\ "direct" \in Env /\ ag = "up" /\ ~known /\ env < MaxEnv /\ cs[c].st = "free" /\ q[c] = <<>>
    /\ \E s \in Open_ : cs[ss[s].c].path = "relay"
                        /\ cs' = [cs EXCEPT ![c] = [st |-> "up", cls |-> ss[s].cls, path |-> "direct"]]
    /\ seen' = IF learned THEN seen \cup {"present"} ELSE seen
    /\ env' = env + 1
    /\ UNCHANGED <<ag, att, want, wq, ss, q, id, known, learned>>

\* answer an open, the first waiting of its class (opens are served in
\* arrival order): a session on a connection with room, within the app's quota
Open(a) ==
    /\ ag = "up" /\ att[a] = "on" /\ want[a] # "no" /\ ~known
    /\ wq[want[a]] # <<>> /\ Head(wq[want[a]]) = a
    /\ Cardinality(Held(a)) < Quota \/ Mutant = "no-quota"
    /\ \E s \in Sess, c \in Conns :
         /\ ss[s].st = "free" /\ Room(c, want[a])
         /\ ss' = [ss EXCEPT ![s] = [FreeSess EXCEPT !.st = "open", !.app = a,
                                                     !.cls = want[a], !.c = c]]
    /\ want' = [want EXCEPT ![a] = "no"] /\ wq' = [wq EXCEPT ![want[a]] = Tail(@)]
    /\ UNCHANGED <<ag, att, cs, q, id, known, learned, seen, env>>

\* answer an open over the app's quota with its code (exit code, no session)
Refuse(a) ==
    /\ want[a] # "no" /\ Mutant # "no-quota" /\ Cardinality(Held(a)) >= Quota
    /\ want' = [want EXCEPT ![a] = "no"] /\ wq' = Unq({a})
    /\ UNCHANGED <<ag, att, ss, cs, q, id, known, learned, seen, env>>

\* the peer receives the next byte on c (link: in order per connection)
Deliver(c) ==
    /\ q[c] # <<>>
    /\ LET s == Head(q[c])[1]
           n == Head(q[c])[2]
       IN /\ ss' = [ss EXCEPT ![s].dlv = n]
          /\ seen' = IF n # ss[s].dlv + 1 THEN seen \cup {"reorder"} ELSE seen
    /\ q' = [q EXCEPT ![c] = Tail(@)]
    /\ UNCHANGED <<ag, att, want, wq, cs, id, known, learned, env>>

\* a session moves from the relay to a direct connection: only once its
\* bytes on the relay were delivered (DirectPath.tla's drain-then-switch)
Move(s, d) ==
    /\ ss[s].st = "open" /\ cs[ss[s].c].path = "relay"
    /\ cs[d].path = "direct" /\ Room(d, ss[s].cls)
    /\ ~InFlight(s, ss[s].c) \/ Mutant = "move-no-drain"
    /\ ss' = [ss EXCEPT ![s].c = d]
    /\ UNCHANGED <<ag, att, want, wq, cs, q, id, known, learned, seen, env>>

\* an idle connection closes (pool shrink): never the last one (presence),
\* never one an open waits for (else dial and close loop forever and the
\* open is never placed: TLC's first liveness counterexample)
Retire(c) ==
    /\ cs[c].st = "up" /\ On(c) = {} /\ q[c] = <<>>
    /\ \E d \in Conns \ {c} : cs[d].st = "up"
    /\ (~\E a \in Apps : att[a] = "on" /\ want[a] = cs[c].cls) \/ Mutant = "retire-waited"
    /\ cs' = [cs EXCEPT ![c] = FreeConn]
    /\ UNCHANGED <<ag, att, want, wq, ss, q, id, known, learned, seen, env>>

\* an exited app's sessions are reset at the peer at once (the app is gone,
\* nothing to tell it) and their slots freed; its registrations go
Reap(a) ==
    /\ att[a] = "gone" /\ Mutant # "no-reap"
    /\ ss' = [s \in Sess |-> IF s \in Held(a) THEN FreeSess ELSE ss[s]]
    /\ q' = Drop(Held(a))
    /\ att' = [att EXCEPT ![a] = "off"]
    /\ UNCHANGED <<ag, want, wq, cs, id, known, learned, seen, env>>

\* a cut session's code reaches both ends: the app's local link errors the
\* session (or the kernel closed its socket), the relay resets the peer's
\* (Link.tla, AgentStop.tla); the slot is free again
Tell(s) ==
    /\ ss[s].st = "cut"
    /\ ss' = [ss EXCEPT ![s] = FreeSess]
    /\ seen' = seen \cup {"told"}
    /\ UNCHANGED <<ag, att, want, wq, cs, q, id, known, learned, env>>

\* the agent learns the revocation (relay push, CRL, a refused handshake)
Learn ==
    /\ id = "revoked" /\ ~known
    /\ Revoked
    /\ UNCHANGED <<ag, att, id, seen, env>>

(* ---------------- the environment ---------------- *)

Revoke ==
    /\ "revoke" \in Env /\ id = "ok"
    /\ id' = "revoked"
    /\ UNCHANGED <<ag, att, want, wq, ss, cs, q, known, learned, seen, env>>

\* a relay connection dies (relay loss, network change): its sessions end
\* with a code; a direct path's death falls back to the relay (DirectPath.tla)
ConnDies(c) ==
    /\ "die" \in Env /\ env < MaxEnv /\ cs[c].st = "up" /\ cs[c].path = "relay"
    /\ ss' = Cut(On(c)) /\ q' = Drop(On(c))
    /\ cs' = [cs EXCEPT ![c] = FreeConn]
    /\ env' = env + 1
    /\ UNCHANGED <<ag, att, want, wq, id, known, learned, seen>>

\* the agent crashes (kill -9, OOM): the kernel closes every socket
Crash ==
    /\ "crash" \in Env /\ env < MaxEnv /\ ag # "down"
    /\ ag' = "down"
    /\ ss' = IF Mutant = "restart-silent" THEN ss ELSE Cut(Open_)
    /\ cs' = AllFree /\ q' = NoQ /\ att' = Off /\ want' = NoWant /\ wq' = Unq(Apps)
    /\ env' = env + 1
    /\ UNCHANGED <<id, known, learned, seen>>

\* an upgrade starts: GOAWAY to apps and the relay; open sessions go on
Drain ==
    /\ "drain" \in Env /\ env < MaxEnv /\ ag = "up"
    /\ ag' = "drain" /\ want' = NoWant /\ wq' = Unq(Apps)
    /\ env' = env + 1
    /\ UNCHANGED <<att, ss, cs, q, id, known, learned, seen>>

\* the drain bound: what is still open ends with a code (a reset, never a FIN)
DrainEnd ==
    /\ ag = "drain"
    /\ ag' = "down"
    /\ ss' = IF Mutant = "upgrade-fin"
             THEN [s \in Sess |-> IF s \in Open_ THEN FreeSess ELSE ss[s]]
             ELSE Cut(Open_)
    /\ seen' = IF Mutant = "upgrade-fin" /\ \E s \in Open_ : ss[s].dlv < Bytes
              THEN seen \cup {"cleancut"} ELSE seen
    /\ cs' = AllFree /\ q' = NoQ /\ att' = Off
    /\ UNCHANGED <<want, wq, id, known, learned, env>>

\* the service manager starts the agent (the new binary after an upgrade)
Start ==
    /\ ag = "down"
    /\ ag' = "up"
    /\ known' = IF Mutant = "forget-revoke" THEN FALSE ELSE known
    /\ seen' = seen \cup {"restart"}
    /\ UNCHANGED <<att, want, wq, ss, cs, q, id, learned, env>>

Next ==
    \/ \E a \in Apps : Attach(a) \/ Exit(a) \/ Open(a) \/ Refuse(a) \/ Reap(a)
                       \/ \E k \in Classes : Want(a, k)
    \/ \E s \in Sess : Write(s) \/ End(s) \/ Tell(s)
                       \/ \E d \in Conns : Move(s, d)
    \/ \E c \in Conns : Deliver(c) \/ Retire(c) \/ DirectUp(c) \/ ConnDies(c)
                       \/ \E k \in Classes, p \in {"relay"} : Dial(c, k, p)
    \/ Learn \/ Revoke \/ Crash \/ Drain \/ DrainEnd \/ Start

\* weak fairness on every agent step and the kernel's; none on the apps',
\* the relay's or the environment's
Fair ==
    /\ \A a \in Apps : WF_vars(Open(a) \/ Refuse(a)) /\ WF_vars(Reap(a))
    /\ \A s \in Sess : WF_vars(Tell(s))
    /\ \A c \in Conns : WF_vars(Deliver(c))
    /\ WF_vars(\E c \in Conns : Retire(c))
    /\ \A k \in Classes : WF_vars(\E c \in Conns : Dial(c, k, "relay"))
    /\ WF_vars(Learn) /\ WF_vars(DrainEnd) /\ WF_vars(Start)

Spec == Init /\ [][Next]_vars /\ Fair

(* ---------------- invariants ---------------- *)

\* only an application the local policy admits is attached
OnlyAllowed == \A a \in Apps : att[a] = "on" => a \in Allowed
\* an open session always has a running agent and a live connection under it
NoLostSession == \A s \in Open_ : ag # "down" /\ cs[ss[s].c].st = "up"
\* the peer receives each session's bytes in order, also across a pool move
InOrder == "reorder" \notin seen
\* an end told clean means every byte arrived (a cut is never told as a
\* clean end; End and Tell tell both ends the same verdict at once)
NoCleanCut == "cleancut" \notin seen
\* the key is never presented once the agent knew it revoked
NoPresentAfterRevoke == "present" \notin seen
\* a known revocation leaves no session open
RevokedNothingOpen == known => Open_ = {}
\* a bulk session never shares its connection
BulkApart == \A s, t \in Open_ : s # t /\ ss[s].c = ss[t].c => ss[s].cls = "int" /\ ss[t].cls = "int"
\* memory: sessions per app and per connection are bounded
Bounded == /\ \A a \in Apps : Cardinality(Held(a)) <= Quota
           /\ \A c \in Conns : Cardinality(On(c)) <= Cap

(* ---------------- liveness ---------------- *)

\* every open an admitted app asks for is answered: a session, or its quota's code
NoStarvation == \A a \in Allowed : want[a] # "no" ~> want[a] = "no"
\* an exited app's sessions all end
AppExitReaps == \A a \in Apps : att[a] = "gone" ~> Held(a) = {}
\* a revoked identity ends every session (the push bound: eventually here)
RevokeEnds == id = "revoked" ~> (known /\ Open_ = {})

\* symmetry for the safety configs (never with liveness)
Symm == Permutations(Sess) \cup Permutations(Conns)

(* ---------------- witnesses: each must be violated ---------------- *)

WitnessMovedClean == "movedclean" \notin seen
WitnessDrainedClean == "drainedclean" \notin seen
WitnessCrashTold == ~("told" \in seen /\ "restart" \in seen)
WitnessRevokedCut == ~(known /\ \E s \in Sess : ss[s].st = "cut")
WitnessBulkBesideInt == ~\E s, t \in Open_ : ss[s].cls = "bulk" /\ ss[t].cls = "int"
WitnessReattached == ~("restart" \in seen /\ ag = "up" /\ Open_ # {})
WitnessQuotaFull == ~\E a \in Apps : want[a] # "no" /\ Cardinality(Held(a)) >= Quota
=============================================================================

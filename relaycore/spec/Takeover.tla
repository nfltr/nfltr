------------------------------ MODULE Takeover ------------------------------
(* Who holds an agent ID: processes that register it (nfltr up, nfltr cat  *)
(* serve) and the relay's rule for a second registration (core/session    *)
(* dispatcher_session_takeover.go takeOverSession, dispatcher_grpc.go's    *)
(* AgentTunnel replace, dispatcher_tcp_streams.go's replaced stream).      *)
(* spec/README.md "Takeover.tla".                                          *)
(*                                                                          *)
(* The relay's rule: another credential is refused (AlreadyExists); the    *)
(* same credential takes the agent over, newest wins, and the replaced     *)
(* stream is told (errReplacedSessionStatus, final: the client exits). The *)
(* relay cannot refuse the same credential: it cannot tell a live holder  *)
(* from one that died (a reboot, a lost network) before liveness notices,  *)
(* so a refusal there would refuse the restart. The machine can: a process *)
(* holds the machine-local lock of (relay, agent) while it serves, and the *)
(* kernel releases it when the process ends, however it ends. So a second *)
(* process on the machine is refused at start, naming the holder, unless  *)
(* it passes --replace; then it registers, the relay replaces the first    *)
(* and tells it, and the newcomer takes the lock once the first is gone.  *)
(* The client half is nfltr cmd/nfltr/internal/upcli (agent_hold.go).     *)
(*                                                                          *)
(* The notice can miss its reader: a process that lost its relay           *)
(* connection hears nothing, and dials again when it can, to go on under   *)
(* its name. That dial is no restart, and says so: it names the process    *)
(* (its random instance) as one the relay took before. The relay keeps the *)
(* last process it took as new, and answers any other one's dial of that   *)
(* kind with the notice it missed. A new process is always taken.          *)
(*                                                                          *)
(* A client's stream: a process the relay routes to takes it; it may move  *)
(* to a direct path, whose loss makes the client re-attach it through the  *)
(* relay (relay client agent direct_client.go lost, direct_server.go       *)
(* reattach). Only the process holding it can take the re-attach. Each     *)
(* process makes a random instance id at start, registers it on its relay  *)
(* connections and tells it to the client inside the session's encryption; *)
(* the re-attach's open names it, and the relay routes the open to that    *)
(* instance or answers "gone". A replaced process keeps its relay          *)
(* connection while it holds a stream (its drain); one that loses it then  *)
(* dials again, for its instance alone: the agent's name stays with the    *)
(* newest. "Gone" is the relay's word: the client asks again for a grace   *)
(* longer than that redial, then ends the stream. A relay that lies gets a *)
(* process that does not hold the stream to refuse it, or cuts it.         *)
EXTENDS Naturals, FiniteSets

CONSTANTS Procs,   \* processes registering the agent ID
          Cred,    \* process -> its credential (one machine, or a copied config)
          Mach,    \* process -> its machine
          Mutant   \* "none", or a bug put back (spec/README.md)

VARIABLES
    ps,     \* process -> idle, started, serving, refused, replaced, stopped, dead
    rep,    \* the processes started with --replace
    lock,   \* machine -> the process holding its (relay, agent) lock, or "none"
    rel,    \* the process the relay's live session of the agent names, or "none"
    told,   \* processes whose replaced notice is in flight
    why,    \* process -> its refusal: "", "holder" (a live local holder),
            \* "relay" (the relay: another credential's session), "stale"
            \* (the relay, its own credential's session of a dead process) or
            \* "missed" (it dialled again after it was replaced unheard)
    conn,   \* the processes with a relay connection up (newest or replaced)
    reg,    \* the processes whose instance id the relay can route to
    held,   \* the process whose instance the client's stream names: its
            \* holder; "exited" once that process ended; "none": no stream
    at,     \* the process at the other end of the stream's path, or "none"
    path,   \* the stream's path: "relayed", "direct" or "lost" (the client
            \* re-attaches)
    gones,  \* the relay's "gone" answers in a row
    newest, \* credential -> the process of it that the relay last took as a
            \* new one, or "none": it outlives that process's session
    att     \* the last re-attach: "none", "newest", "older" (a replaced
            \* holder's), "gone" (its holder is gone), "refused" (a lying
            \* relay's: a process without the stream answered) or "lost"
            \* (ended by an honest relay while its holder lives)

vars == <<ps, rep, lock, rel, told, why, conn, reg, held, at, path, gones, newest, att>>
streamVars == <<conn, reg, held, at, path, gones, newest, att>>

\* The "gone" answers in a row that end a stream.
Grace == 2

\* The configs' processes: p1 and p2 on m1 with one credential, p3 on m2
\* with another (Cred <- TwoAndOther, Mach <- TwoAndOtherMach).
TwoAndOther == [p \in Procs |-> IF p = "p3" THEN "o" ELSE "c"]
TwoAndOtherMach == [p \in Procs |-> IF p = "p3" THEN "m2" ELSE "m1"]

Machines == {Mach[p] : p \in Procs}
Creds == {Cred[p] : p \in Procs}
Alive(p) == ps[p] \in {"started", "serving"}

TypeOK ==
    /\ ps \in [Procs -> {"idle", "started", "serving", "refused", "replaced", "stopped", "dead"}]
    /\ rep \subseteq Procs
    /\ lock \in [Machines -> Procs \cup {"none"}]
    /\ rel \in Procs \cup {"none"}
    /\ told \subseteq Procs
    /\ why \in [Procs -> {"", "holder", "relay", "stale", "missed"}]
    /\ conn \subseteq Procs
    /\ reg \subseteq Procs
    /\ held \in Procs \cup {"none", "exited"}
    /\ at \in Procs \cup {"none"}
    /\ path \in {"relayed", "direct", "lost"}
    /\ gones \in 0..Grace + 1
    /\ newest \in [Creds -> Procs \cup {"none"}]
    /\ att \in {"none", "newest", "older", "gone", "refused", "lost"}

Init ==
    /\ ps = [p \in Procs |-> "idle"]
    /\ rep = {}
    /\ lock = [m \in Machines |-> "none"]
    /\ rel = "none"
    /\ told = {}
    /\ why = [p \in Procs |-> ""]
    /\ conn = {}
    /\ reg = {}
    /\ held = "none"
    /\ at = "none"
    /\ path = "relayed"
    /\ gones = 0
    /\ newest = [c \in Creds |-> "none"]
    /\ att = "none"

\* The process starts: it takes its machine's lock, or is refused naming
\* the holder (which is alive: the kernel released a dead one's), or, with
\* --replace, goes on without it. Mutant "no-lock": no local check.
Start(p, r) ==
    /\ ps[p] = "idle"
    /\ LET m == Mach[p] IN
       IF lock[m] = "none" \/ Mutant = "no-lock"
       THEN /\ ps' = [ps EXCEPT ![p] = "started"]
            /\ lock' = IF lock[m] = "none" THEN [lock EXCEPT ![m] = p] ELSE lock
            /\ UNCHANGED why
       ELSE IF r
       THEN /\ ps' = [ps EXCEPT ![p] = "started"]
            /\ UNCHANGED <<lock, why>>
       ELSE /\ ps' = [ps EXCEPT ![p] = "refused"]
            /\ why' = [why EXCEPT ![p] = "holder"]
            /\ UNCHANGED lock
    /\ rep' = IF r THEN rep \cup {p} ELSE rep
    /\ UNCHANGED <<rel, told>> /\ UNCHANGED streamVars

\* The notice to q, whose session p takes over: only the process whose
\* session it was reads it, not one started again under its name, nor one
\* whose connection is gone.
Tell(q, p) == IF q \notin {"none", p} /\ (q \in conn \/ ps[q] = "dead") /\ ps[q] \in {"serving", "dead"} /\ Mutant # "silent-replace"
              THEN told \cup {q} ELSE told

\* The relay registers it. Mutant "silent-replace": the replaced session
\* is not told. Mutant "relay-refuses": the relay refuses the same
\* credential while it holds a session (the alternative design).
Connect(p) ==
    /\ ps[p] = "started"
    /\ LET q == rel IN
       IF q # "none" /\ q # p /\ (Cred[q] # Cred[p] \/ Mutant = "relay-refuses")
       THEN /\ ps' = [ps EXCEPT ![p] = "refused"]
            /\ why' = [why EXCEPT ![p] = IF ps[q] = "dead" /\ Cred[q] = Cred[p] THEN "stale" ELSE "relay"]
            /\ lock' = IF lock[Mach[p]] = p THEN [lock EXCEPT ![Mach[p]] = "none"] ELSE lock
            /\ UNCHANGED <<rel, told, conn, reg, newest>>
       ELSE /\ ps' = [ps EXCEPT ![p] = "serving"]
            /\ rel' = p
            /\ newest' = [newest EXCEPT ![Cred[p]] = p]
            /\ told' = Tell(q, p)
            /\ conn' = conn \cup {p}
            /\ reg' = reg \cup {p}
            /\ UNCHANGED <<lock, why>>
    /\ UNCHANGED <<rep, held, at, path, gones, att>>

\* A replaced process counts the stream it holds, whatever its path: its
\* drain lasts and it keeps, or dials again, its relay connection. Mutant
\* "close-idle": it counts only relayed sessions.
Counts(p) == held = p /\ (path = "relayed" \/ Mutant # "close-idle")

\* The process p ends, with no word to the client: a stream it holds names
\* an instance that is no more, on a path that is lost.
Gone(p) ==
    /\ conn' = conn \ {p}
    /\ reg' = reg \ {p}
    /\ held' = IF held = p THEN "exited" ELSE held
    /\ at' = IF at = p THEN "none" ELSE at
    /\ path' = IF held = p THEN "lost" ELSE path
    /\ UNCHANGED <<gones, newest, att>>

\* The replaced process reads the notice and exits (its typed code); its
\* lock goes with it. Mutant "notice-ignored": the client redials instead.
\* It keeps its relay connection while it holds the stream (Counts).
Notice(p) ==
    /\ p \in told
    /\ told' = told \ {p}
    /\ ps' = IF Alive(p) /\ Mutant # "notice-ignored" THEN [ps EXCEPT ![p] = "replaced"] ELSE ps
    /\ lock' = IF lock[Mach[p]] = p THEN [lock EXCEPT ![Mach[p]] = "none"] ELSE lock
    /\ LET keep == Counts(p) \/ ps'[p] = "serving" IN
       /\ conn' = IF keep THEN conn ELSE conn \ {p}
       /\ reg' = IF keep THEN reg ELSE reg \ {p}
    /\ UNCHANGED <<rep, rel, why, held, at, path, gones, newest, att>>

\* A process that serves or drains loses its relay connection (a network, a
\* relay's restart): a relayed stream's path goes with it, and a notice in
\* flight. The relay keeps its session until liveness notices (Detect).
LoseConn(p) ==
    /\ ps[p] \in {"serving", "replaced"} /\ p \in conn
    /\ told' = told \ {p}
    /\ conn' = conn \ {p}
    /\ reg' = reg \ {p}
    /\ path' = IF held = p /\ path = "relayed" THEN "lost" ELSE path
    /\ at' = IF path' = "lost" THEN "none" ELSE at
    /\ UNCHANGED <<ps, rep, lock, rel, why, held, gones, newest, att>>

\* A process that serves dials the relay again, to go on under its name:
\* it names itself as taken before. The relay gives it the name while no
\* other process of its credential was taken as new since (one of another
\* credential replaces nobody: ReconnectRefused), else the notice it missed: it is
\* replaced, and drains as one told in time (Redial). Mutant
\* "newest-dial-wins": the relay does not look, and the last to dial has
\* the name (the code before).
Reconnect(p) ==
    /\ ps[p] = "serving" /\ p \notin conn
    /\ IF rel = "none" THEN TRUE ELSE Cred[rel] = Cred[p]
    /\ IF newest[Cred[p]] = p \/ Mutant = "newest-dial-wins"
       THEN /\ rel' = p
            /\ told' = Tell(rel, p)
            /\ conn' = conn \cup {p}
            /\ reg' = reg \cup {p}
            /\ UNCHANGED <<ps, why, lock>>
       ELSE /\ ps' = [ps EXCEPT ![p] = "replaced"]
            /\ why' = [why EXCEPT ![p] = "missed"]
            /\ lock' = IF lock[Mach[p]] = p THEN [lock EXCEPT ![Mach[p]] = "none"] ELSE lock
            /\ UNCHANGED <<rel, told, conn, reg>>
    /\ UNCHANGED <<rep, held, at, path, gones, newest, att>>

\* Another credential holds the name when it dials: it is refused, as at
\* its start, and stops.
ReconnectRefused(p) ==
    /\ ps[p] = "serving" /\ p \notin conn
    /\ rel \notin {"none", p} /\ Cred[rel] # Cred[p]
    /\ ps' = [ps EXCEPT ![p] = "refused"]
    /\ why' = [why EXCEPT ![p] = "relay"]
    /\ lock' = IF lock[Mach[p]] = p THEN [lock EXCEPT ![Mach[p]] = "none"] ELSE lock
    /\ Gone(p)
    /\ UNCHANGED <<rep, rel, told>>

\* A replaced one dials the relay again while it counts the stream, and registers its
\* instance and nothing else. Mutant "redial-takes-name": the connection
\* registers the agent, as a serving one does. Mutant "redial-unnamed":
\* the relay does not learn its instance.
Redialing(p) == p \in Procs /\ p \notin conn /\ (ps[p] = "serving" \/ (ps[p] = "replaced" /\ Counts(p)))
Redial(p) ==
    /\ ps[p] = "replaced" /\ Redialing(p)
    /\ conn' = conn \cup {p}
    /\ reg' = IF Mutant = "redial-unnamed" THEN reg ELSE reg \cup {p}
    /\ rel' = IF Mutant = "redial-takes-name" THEN p ELSE rel
    /\ UNCHANGED <<ps, rep, lock, told, why, held, at, path, gones, newest, att>>

\* It exits during its drain with no word to the client (a kill).
Exit(p) ==
    /\ ps[p] = "replaced" /\ held = p
    /\ ps' = [ps EXCEPT ![p] = "stopped"]
    /\ Gone(p)
    /\ UNCHANGED <<rep, lock, rel, told, why>>

\* A --replace process takes the lock once the one it replaced is gone.
Acquire(p) ==
    /\ ps[p] = "serving" /\ lock[Mach[p]] = "none"
    /\ lock' = [lock EXCEPT ![Mach[p]] = p]
    /\ UNCHANGED <<ps, rep, rel, told, why>> /\ UNCHANGED streamVars

\* Ctrl+C: the session ends at the relay, the lock with the process; the
\* process ends the stream it holds in words.
Stop(p) ==
    /\ ps[p] = "serving"
    /\ ps' = [ps EXCEPT ![p] = "stopped"]
    /\ rel' = IF rel = p THEN "none" ELSE rel
    /\ lock' = IF lock[Mach[p]] = p THEN [lock EXCEPT ![Mach[p]] = "none"] ELSE lock
    /\ conn' = conn \ {p}
    /\ reg' = reg \ {p}
    /\ held' = IF held = p THEN "none" ELSE held
    /\ at' = IF at = p THEN "none" ELSE at
    /\ UNCHANGED <<rep, told, why, path, gones, newest, att>>

\* The process dies unseen (kill -9 on a lost network, a reboot): the kernel
\* releases its lock; the relay keeps its session until liveness notices.
Crash(p) ==
    /\ Alive(p)
    /\ ps' = [ps EXCEPT ![p] = "dead"]
    /\ lock' = IF lock[Mach[p]] = p THEN [lock EXCEPT ![Mach[p]] = "none"] ELSE lock
    /\ Gone(p)
    /\ UNCHANGED <<rep, rel, told, why>>

\* The relay's liveness ends the session of a holder that died or lost its
\* connection.
Detect ==
    /\ rel # "none" /\ (ps[rel] = "dead" \/ rel \notin conn)
    /\ rel' = "none"
    /\ UNCHANGED <<ps, rep, lock, told, why>> /\ UNCHANGED streamVars

\* A dead process restarts (systemd): a new process with its identity.
Restart(p) ==
    /\ ps[p] = "dead"
    /\ ps' = [ps EXCEPT ![p] = "idle"]
    /\ rep' = rep \ {p}
    /\ told' = told \ {p}
    /\ UNCHANGED <<lock, rel, why>> /\ UNCHANGED streamVars

\* A client opens the stream: the process the relay routes to takes it and
\* tells its instance.
OpenStream ==
    /\ held = "none" /\ rel \in conn /\ ps[rel] = "serving"
    /\ held' = rel
    /\ at' = rel
    /\ path' = "relayed"
    /\ gones' = 0
    /\ att' = "none"
    /\ UNCHANGED <<ps, rep, lock, rel, told, why, conn, reg, newest>>

\* It moves to a direct path; its relayed stream ends.
GoDirect ==
    /\ held \in Procs /\ path = "relayed"
    /\ path' = "direct"
    /\ UNCHANGED <<ps, rep, lock, rel, told, why, conn, reg, held, at, gones, newest, att>>

\* The direct path dies.
DirectLost ==
    /\ held \in Procs /\ path = "direct"
    /\ path' = "lost"
    /\ at' = "none"
    /\ UNCHANGED <<ps, rep, lock, rel, told, why, conn, reg, held, gones, newest, att>>

\* The client re-attaches: ONE open, which names the instance. The relay
\* routes it to that instance's connection; the holder takes it. Mutant
\* "route-to-newest": it routes it to the agent's newest connection, whose
\* process does not hold the stream, and refuses it: the stream ends.
Reattach ==
    /\ held # "none" /\ path = "lost"
    /\ LET to == IF Mutant = "route-to-newest" /\ rel \in conn THEN rel ELSE held IN
       IF to # held
       THEN /\ att' = IF held \in conn THEN "lost" ELSE "gone"
            /\ held' = "none"
            /\ gones' = 0
            /\ UNCHANGED <<at, path>>
       ELSE /\ held \in reg
            /\ att' = IF rel = held THEN "newest" ELSE "older"
            /\ at' = held
            /\ path' = "relayed"
            /\ gones' = 0
            /\ UNCHANGED held
    /\ UNCHANGED <<ps, rep, lock, rel, told, why, conn, reg, newest>>

\* The relay has no connection of the instance: it says "gone" at once.
\* The client asks again until Grace answers in a row. Mutant
\* "gone-stalls": it goes on asking, as it does without any answer.
AnswerGone ==
    /\ held # "none" /\ path = "lost" /\ held \notin reg
    /\ gones < Grace \/ (Mutant = "gone-stalls" /\ gones = Grace)
    /\ gones' = gones + 1
    /\ UNCHANGED <<ps, rep, lock, rel, told, why, conn, reg, held, at, path, newest, att>>

\* Grace such answers end the stream at the client. Timing assumption: a
\* holder that can reach the relay dials again well within them
\* (spec/README.md), so none does while one is dialling. Mutant "gone-final": the first answer ends it.
GiveUp ==
    /\ held # "none" /\ path = "lost" /\ held \notin reg
    /\ \/ gones = Grace /\ ~Redialing(held)
       \/ Mutant = "gone-final" /\ gones = 1
    /\ att' = IF held = "exited" THEN "gone" ELSE "lost"
    /\ held' = "none"
    /\ gones' = 0
    /\ UNCHANGED <<ps, rep, lock, rel, told, why, conn, reg, at, path, newest>>

\* A lying relay routes the open to another process than the one it names:
\* that process does not hold the stream and refuses it in its own TLS,
\* which ends the stream, as cutting it would. Mutant "accept-unknown": it
\* takes the stream.
Misroute(p) ==
    /\ held # "none" /\ path = "lost" /\ p \in conn /\ p # held
    /\ IF Mutant = "accept-unknown"
       THEN /\ at' = p
            /\ path' = "relayed"
            /\ UNCHANGED <<held, att>>
       ELSE /\ att' = "refused"
            /\ held' = "none"
            /\ UNCHANGED <<at, path>>
    /\ gones' = 0
    /\ UNCHANGED <<ps, rep, lock, rel, told, why, conn, reg, newest>>

\* The stream ends in words (its own end, or its holder's drain deadline);
\* a replaced holder then lets its relay connection go.
EndStream ==
    /\ held \in Procs /\ path # "lost"
    /\ held' = "none"
    /\ at' = "none"
    /\ conn' = IF ps[held] = "replaced" THEN conn \ {held} ELSE conn
    /\ reg' = IF ps[held] = "replaced" THEN reg \ {held} ELSE reg
    /\ UNCHANGED <<ps, rep, lock, rel, told, why, path, gones, newest, att>>

Next ==
    \/ \E p \in Procs, r \in BOOLEAN : Start(p, r)
    \/ \E p \in Procs : Connect(p) \/ Reconnect(p) \/ ReconnectRefused(p) \/ Notice(p) \/ Acquire(p) \/ Stop(p) \/ Crash(p) \/ Restart(p)
    \/ \E p \in Procs : LoseConn(p) \/ Redial(p) \/ Exit(p) \/ Misroute(p)
    \/ Detect \/ OpenStream \/ GoDirect \/ DirectLost \/ Reattach \/ AnswerGone \/ GiveUp \/ EndStream

Spec == Init /\ [][Next]_vars
\* TakeoverLive.cfg opens no stream (OpenStream <- NoStream): what a replaced
\* process holds changes no step that ends it.
NoStream == FALSE
LiveSpec == Spec /\ \A p \in Procs : (WF_vars(Notice(p)) /\ WF_vars(Reconnect(p) \/ ReconnectRefused(p)))

-----------------------------------------------------------------------------
(* Invariants. *)

\* No silent replace: a process that believes it serves is the one dials
\* reach, or its replaced notice is on its way, or it has no relay
\* connection, knows it, and hears it at its next dial (Reconnect).
NoSilentReplace == \A p \in Procs : ps[p] = "serving" => rel = p \/ p \in told \/ p \notin conn

\* A second process of the machine serves only by --replace: two live
\* processes of one machine without it never both register.
DuplicateRefused ==
    \A p, q \in Procs : (p # q /\ Mach[p] = Mach[q] /\ Alive(p) /\ Alive(q)) => (p \in rep \/ q \in rep)

\* A restart after an unseen death is never refused for the session its
\* dead predecessor left (the relay could not have known it was dead).
NoFalseRefusal == \A p \in Procs : why[p] # "stale"

\* The lock names a live process.
LockLive == \A m \in Machines : lock[m] # "none" => Alive(lock[m])

\* A stream taken before a takeover stays reachable until its holder's
\* drain ends: one open of a re-attach reaches a holder whose relay
\* connection is up, and an honest relay ends no stream whose holder lives.
ReattachReachesHolder ==
    /\ att # "lost"
    /\ held \in conn => held \in reg

\* A stream whose holder is gone ends after Grace answers of the relay.
GoneEndsPromptly == gones <= Grace

\* Only the process that holds a stream is ever at its other end, whatever
\* the relay does.
OnlyTheHolder == held # "none" /\ at # "none" => at = held

\* The agent's name is a credential's newest process's or nobody's: one that was
\* replaced leaves it where it is when it dials again, told or not.
NameStaysWithNewest == rel # "none" => rel = newest[Cred[rel]] /\ ps[rel] # "replaced"

\* Liveness (LiveSpec): a replaced process stops serving, also when its
\* notice was lost with its connection.
ReplacedExits == \A p \in Procs : (p \in told) ~> (ps[p] # "serving")

\* Witnesses: each must be violated.
WitnessRefused == \A p \in Procs : why[p] # "holder"
WitnessReplaced == \A p \in Procs : ps[p] # "replaced"
WitnessOtherCred == \A p \in Procs : why[p] # "relay"
\* A restart takes over the session the relay still holds for its dead self.
WitnessStaleTakeover == ~\E p, q \in Procs : p # q /\ rel = p /\ ps[q] = "dead" /\ told = {q}
\* A process that missed its notice hears it at its next dial.
WitnessMissed == \A p \in Procs : why[p] # "missed"
\* A replaced process's stream is re-attached through the relay.
WitnessReattachOlder == att # "older"
\* The client asked while its holder had no relay connection, and the holder
\* dialled again.
WitnessRedialled == ~(gones > 0 /\ held \in conn)
\* A stream ends on "gone"; a lying relay's ends on a refusal.
WitnessGone == att # "gone"
WitnessMisrouted == att # "refused"
=============================================================================

----------------------------- MODULE Keep -----------------------------
(* One installed nfltr per machine keeps every credential
   (spec/identity/README.md
   "Keep.tla").

   A member machine holds two credentials with a wall-clock life: its
   relay certificate (renewed by the relay) and its organisation
   credential (the organisation certificate, with the CRL and the root it
   follows: orgenrol.Keeper, renewed by the issuer). After `nfltr daemon
   install` the service manager (launchd KeepAlive/RunAtLoad, systemd
   Restart=always with linger) runs `nfltr up` with the user's up file or
   an empty one; that process runs both keepers. The issuer's machine runs
   the same service, which serves the issuer when the issuer's files are
   there. The environment reboots either machine, takes the relay or the
   issuer away for any time, sleeps the member (the wall clock jumps, the
   monotonic clock that Go's timers run on stands still), upgrades the
   binary and uninstalls the service.

   Time is in ticks; a keeper reads the wall clock at least once per tick
   (machinecert.MaxSleep, orgenrol wakeEvery: one minute), and its work
   takes no time compared with a tick (Urgent). A renewal is due at half
   the life; an expired credential still renews within Grace
   (90 days); past it the user acts
   (out of this model). *)
EXTENDS Integers

CONSTANTS Life, Grace, Bound, Mutant

Creds == {"relay", "org"}
Due == Life \div 2
Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
Lives == -Grace..Life

VARIABLES
    inst,    \* the service is installed on the member (nfltr daemon install)
    run,     \* the service's nfltr up process runs on the member
    kept,    \* kept[c]: a keeper for c runs in that process
    life,    \* life[c]: wall-clock ticks until c expires (<= 0: expired; -Grace: lapsed)
    wake,    \* wake[c]: monotonic ticks until c's keeper next reads the clock
    okFor,   \* okFor[c]: ticks the process ran with c's source reachable, at most Bound
    relayUp, \* the relay answers
    issOn,   \* the issuer's machine is on
    issRun,  \* its service's process runs
    serving, \* the issuer is served (enrolments, renewals, the CRL)
    ver,     \* the installed binary's version (nfltr update --apply: 0 -> 1)
    pver,    \* the version the service's process runs
    seen     \* ghost: events for the witnesses

vars == <<inst, run, kept, life, wake, okFor, relayUp, issOn, issRun, serving, ver, pver, seen>>

Reach(c) == IF c = "relay" THEN relayUp ELSE serving
Zero == [c \in Creds |-> 0]
None == [c \in Creds |-> FALSE]
\* The keeper's next wake after it read the clock: every tick, or (mutant)
\* one monotonic timer for the whole wait (the 2026-11-18 outage: one
\* time.After across a 9.8 h sleep).
Rearm(l) == IF Mutant = "timer-not-rearmed-after-sleep" THEN Max(l - Due, 1) ELSE 1

TypeOK ==
    /\ inst \in BOOLEAN /\ run \in BOOLEAN
    /\ kept \in [Creds -> BOOLEAN]
    /\ life \in [Creds -> Lives]
    /\ wake \in [Creds -> 0..Life]
    /\ okFor \in [Creds -> 0..Bound]
    /\ relayUp \in BOOLEAN /\ issOn \in BOOLEAN /\ issRun \in BOOLEAN /\ serving \in BOOLEAN
    /\ ver \in 0..1 /\ pver \in 0..1
    /\ seen \subseteq {"slept", "failed", "issoff", "updated", "uninstalled"}

Init ==
    /\ inst = FALSE /\ run = FALSE
    /\ kept = None
    /\ life = [c \in Creds |-> Life]
    /\ wake = Zero
    /\ okFor = Zero
    /\ relayUp = TRUE
    /\ issOn = TRUE /\ issRun = TRUE /\ serving = TRUE
    /\ ver = 0 /\ pver = 0
    /\ seen = {}

\* Steps that take no time: the service manager starts what it keeps, a
\* keeper whose timer fired reads the clock.
Urgent ==
    \/ inst /\ ~run
    \/ issOn /\ ~issRun
    \/ run /\ \E c \in Creds : kept[c] /\ wake[c] = 0

\* nfltr daemon install: the unit or plist written and loaded.
Install ==
    /\ ~inst
    /\ inst' = TRUE
    /\ UNCHANGED <<run, kept, life, wake, okFor, relayUp, issOn, issRun, serving, ver, pver, seen>>

\* The service manager starts nfltr up (at install, at boot or login, after
\* an exit): it keeps both credentials (mutant org-cred-unkept: the relay
\* certificate only, as a process that does not run KeepOrgMachine).
Start ==
    /\ inst /\ ~run
    /\ run' = TRUE
    /\ kept' = [c \in Creds |-> c = "relay" \/ Mutant /= "org-cred-unkept"]
    /\ wake' = Zero
    /\ pver' = ver
    /\ UNCHANGED <<inst, life, okFor, relayUp, issOn, issRun, serving, ver, seen>>

\* nfltr daemon uninstall: the unit removed and its process stopped
\* (mutant uninstall-leaves-process: the job unloaded, the process left).
Uninstall ==
    /\ inst
    /\ inst' = FALSE
    /\ IF Mutant = "uninstall-leaves-process"
       THEN UNCHANGED <<run, kept, okFor>>
       ELSE run' = FALSE /\ kept' = None /\ okFor' = Zero
    /\ seen' = seen \cup {"uninstalled"}
    /\ UNCHANGED <<life, wake, relayUp, issOn, issRun, serving, ver, pver>>

\* A reboot, a crash, kill -9, an OOM: the process is gone.
Reboot ==
    /\ run
    /\ run' = FALSE /\ kept' = None /\ okFor' = Zero
    /\ UNCHANGED <<inst, life, wake, relayUp, issOn, issRun, serving, ver, pver, seen>>

\* c's keeper reads the wall clock: not due, it waits; due, it renews when
\* c's source answers (also expired, within the grace); otherwise it tries
\* again with backoff (RetryMax under a tick), never ending the keeper
\* (mutant renew-failure-fatal: the 2026-11-19 outage).
Keep(c) ==
    /\ run /\ kept[c] /\ wake[c] = 0
    /\ CASE life[c] > Due ->
              /\ wake' = [wake EXCEPT ![c] = Rearm(life[c])]
              /\ UNCHANGED <<life, kept, seen>>
         [] Reach(c) /\ life[c] > -Grace ->
              /\ life' = [life EXCEPT ![c] = Life]
              /\ wake' = [wake EXCEPT ![c] = Rearm(Life)]
              /\ UNCHANGED <<kept, seen>>
         [] OTHER ->
              /\ kept' = IF Mutant = "renew-failure-fatal" THEN [kept EXCEPT ![c] = FALSE] ELSE kept
              /\ wake' = [wake EXCEPT ![c] = 1]
              /\ seen' = seen \cup {"failed"}
              /\ UNCHANGED life
    /\ UNCHANGED <<inst, run, okFor, relayUp, issOn, issRun, serving, ver, pver>>

\* One tick of both clocks, the member awake.
Tick ==
    /\ ~Urgent
    /\ life' = [c \in Creds |-> Max(life[c] - 1, -Grace)]
    /\ wake' = [c \in Creds |-> IF run THEN Max(wake[c] - 1, 0) ELSE wake[c]]
    /\ okFor' = [c \in Creds |-> IF run /\ Reach(c) THEN Min(okFor[c] + 1, Bound) ELSE 0]
    /\ UNCHANGED <<inst, run, kept, relayUp, issOn, issRun, serving, ver, pver, seen>>

\* The member sleeps k ticks: the wall clock jumps, timers stand still.
Sleep(k) ==
    /\ ~Urgent
    /\ life' = [c \in Creds |-> Max(life[c] - k, -Grace)]
    /\ okFor' = Zero
    /\ seen' = IF \E c \in Creds : life[c] - k <= 0 THEN seen \cup {"slept"} ELSE seen
    /\ UNCHANGED <<inst, run, kept, wake, relayUp, issOn, issRun, serving, ver, pver>>

RelayDown ==
    /\ relayUp
    /\ relayUp' = FALSE /\ okFor' = [okFor EXCEPT !["relay"] = 0]
    /\ UNCHANGED <<inst, run, kept, life, wake, issOn, issRun, serving, ver, pver, seen>>

RelayBack ==
    /\ ~relayUp /\ relayUp' = TRUE
    /\ UNCHANGED <<inst, run, kept, life, wake, okFor, issOn, issRun, serving, ver, pver, seen>>

\* The issuer's machine goes off (rebooted, or absent for hours).
IssuerOff ==
    /\ issOn
    /\ issOn' = FALSE /\ issRun' = FALSE /\ serving' = FALSE
    /\ okFor' = [okFor EXCEPT !["org"] = 0]
    /\ seen' = seen \cup {"issoff"}
    /\ UNCHANGED <<inst, run, kept, life, wake, relayUp, ver, pver>>

IssuerOn ==
    /\ ~issOn /\ issOn' = TRUE
    /\ UNCHANGED <<inst, run, kept, life, wake, okFor, relayUp, issRun, serving, ver, pver, seen>>

\* Its service starts and serves the issuer it finds there (mutant
\* issuer-unserved: it does not; only a foreground nfltr org serve, which
\* nothing starts after a reboot, would).
IssuerStart ==
    /\ issOn /\ ~issRun
    /\ issRun' = TRUE
    /\ serving' = (Mutant /= "issuer-unserved")
    /\ UNCHANGED <<inst, run, kept, life, wake, okFor, relayUp, issOn, ver, pver, seen>>

\* nfltr update --apply: the binary replaced, then the service restarted
\* on it (mutant update-no-restart: the old binary runs on for days).
Update ==
    /\ ver = 0
    /\ ver' = 1
    /\ IF run /\ Mutant /= "update-no-restart"
       THEN pver' = 1 /\ wake' = Zero
       ELSE UNCHANGED <<pver, wake>>
    /\ seen' = seen \cup {"updated"}
    /\ UNCHANGED <<inst, run, kept, life, okFor, relayUp, issOn, issRun, serving>>

Next ==
    \/ Install \/ Start \/ Uninstall \/ Reboot \/ Tick
    \/ \E c \in Creds : Keep(c)
    \/ \E k \in 1..(Life + Grace) : Sleep(k)
    \/ RelayDown \/ RelayBack \/ IssuerOff \/ IssuerOn \/ IssuerStart
    \/ Update

Spec == Init /\ [][Next]_vars

Fairness ==
    /\ WF_vars(Tick) /\ WF_vars(Start) /\ WF_vars(IssuerStart)
    /\ \A c \in Creds : WF_vars(Keep(c))
LiveSpec == Spec /\ Fairness

----------------------------------------------------------------------------
\* Invariants.

\* A credential of a machine whose service has run with that credential's
\* source reachable for Bound ticks is valid, unless it lapsed past the
\* grace (mutants timer-not-rearmed-after-sleep, renew-failure-fatal,
\* org-cred-unkept).
KeptWithinBound ==
    \A c \in Creds : (inst /\ run /\ okFor[c] >= Bound /\ life[c] > -Grace) => life[c] > 0

\* The issuer's machine's service serves the issuer whenever it runs
\* (mutant issuer-unserved).
IssuerServedWhileRunning == issRun => serving

\* The service runs the installed binary (mutant update-no-restart).
RunsTheInstalledBinary == run => pver = ver

\* No nfltr process is left once the service is uninstalled (mutant
\* uninstall-leaves-process; the orphan-process check).
NoOrphan == run => inst

\* Liveness: a running service with a reachable source renews an expired
\* credential, once the clock was read after the outage (wake = 0: a
\* machine may sleep past the grace before that, which no design can
\* help), before it lapses (mutant renew-failure-fatal).
Renews ==
    \A c \in Creds :
        (inst /\ run /\ Reach(c) /\ wake[c] = 0 /\ life[c] <= 0 /\ life[c] > -Grace)
            ~> (life[c] > 0 \/ ~inst \/ ~run \/ ~Reach(c))

\* The service comes back after a reboot.
ServiceReturns == inst ~> (run \/ ~inst)

----------------------------------------------------------------------------
\* Witnesses: each must be violated (the state is reachable).

\* A credential expired while the machine slept, then the service renewed both.
WitnessKept == ~("slept" \in seen /\ inst /\ run /\ okFor["org"] = Bound /\ \A c \in Creds : life[c] = Life)
\* A failed renewal, then a renewed organisation credential.
WitnessRetried == ~("failed" \in seen /\ run /\ life["org"] = Life)
\* The issuer's machine was off, then served again by its service.
WitnessIssuerBack == ~("issoff" \in seen /\ issRun /\ serving)
\* An update, then the service on the new binary.
WitnessUpdated == ~("updated" \in seen /\ run /\ pver = 1)
\* Uninstalled, nothing running.
WitnessUninstalled == ~("uninstalled" \in seen /\ ~inst /\ ~run)
=============================================================================

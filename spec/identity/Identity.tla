---------------------------- MODULE Identity ----------------------------
(* The nfltr identity/config lifecycle from the user's side
   (spec/identity/README.md).

   A host's config holds a relay and a machine certificate (an identity id,
   for one relay). Long-running processes (nfltr up, http, serve, sidecars) hold
   the credential they loaded at start. Users enrol (login /
   set-relay --code-file), point the config at a relay (set-relay), move
   a machine (move.sh: new id, then revoke the old), revoke, log out
   (logout: revoke itself, then forget the pair), renew, restart,
   start a second process, and copy a config to another host. A one-shot
   command (Run) either works as the config's identity at the config's
   relay or is refused, naming the command that gets out. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Hosts, Relays, Ids, Procs, Mutant, None \* None: a model value (no relay, certificate or process)

Fixes == {"enrol", "restart", "operator", "replace", "none"}
\* on: the host the certificate was enrolled on (its key made there); a
\* Copy keeps it, so a config can tell it is not its own machine's.
CertT == [id: Ids, at: Relays, on: Hosts]
ProcT == [h: Hosts, id: Ids, at: Relays]

VARIABLES
    relay,   \* relay[h]: the relay h's config names
    cert,    \* cert[h]: the certificate in h's config, or None
    admits,  \* admits[r]: ids relay r admits (enrolled, not revoked)
    used,    \* ids ever issued
    proc,    \* proc[p]: a running process's in-memory credential, or None
    ucert,   \* ghost: cert as the user's own actions last left it
    out      \* the last outcome the user saw

vars == <<relay, cert, admits, used, proc, ucert, out>>

\* orig: on a copy's logout, the host whose own certificate the copy is of
\* (None otherwise; LogoutLeavesTheOriginal).
Out(h, k, as, at, fix) == [h |-> h, kind |-> k, as |-> as, at |-> at, fix |-> fix, rep |-> FALSE, orig |-> None]
NoOut == Out(CHOOSE h \in Hosts : TRUE, "none", None, None, "none")

TypeOK ==
    /\ relay \in [Hosts -> Relays]
    /\ cert \in [Hosts -> CertT \cup {None}]
    /\ admits \in [Relays -> SUBSET Ids]
    /\ used \subseteq Ids
    /\ proc \in [Procs -> ProcT \cup {None}]
    /\ ucert = cert \/ ucert \in [Hosts -> CertT \cup {None}]
    /\ out.kind \in {"none", "ok", "refused", "warned"}
    /\ out.fix \in Fixes
    /\ out.rep \in BOOLEAN
    /\ out.orig \in Hosts \cup {None}

\* The first host is enrolled at the first relay (an admin machine: every
\* id is the owner's); the others are fresh (default relay, nothing).
H1 == CHOOSE h \in Hosts : TRUE
R1 == CHOOSE r \in Relays : TRUE
I1 == CHOOSE i \in Ids : TRUE

Init ==
    /\ relay = [h \in Hosts |-> R1]
    /\ cert = [h \in Hosts |-> IF h = H1 THEN [id |-> I1, at |-> R1, on |-> H1] ELSE None]
    /\ admits = [r \in Relays |-> IF r = R1 THEN {I1} ELSE {}]
    /\ used = {I1}
    /\ proc = [p \in Procs |-> None]
    /\ ucert = cert
    /\ out = NoOut

\* h's config works at its relay: a certificate for that relay, admitted.
Working(h) ==
    /\ cert[h] # None
    /\ cert[h].at = relay[h]
    /\ cert[h].id \in admits[relay[h]]

Free == Ids \ used

\* h's config holds no certificate its relay still admits.
NoGoodCert(h) == IF cert[h] = None THEN TRUE ELSE cert[h].id \notin admits[cert[h].at]

\* h's certificate was enrolled on h, not copied there from another host.
Mine(h) == cert[h] # None /\ cert[h].on = h

\* What a command that works as i at r on h says: ok, or on a copy warned,
\* naming --replace (CopyIsNoticed). Mutant "silent-copy": ok on a copy too.
AsMe(h, i, r) ==
    IF Mine(h) \/ Mutant = "silent-copy" THEN Out(h, "ok", i, r, "none")
    ELSE Out(h, "warned", i, r, "replace")

-----------------------------------------------------------------------------
\* User actions on a config.

\* login / set-relay --code-file at the config's relay: a new id.
\* A config whose certificate is still good (at any relay) is not enrolled over: the CLI
\* refuses and names how to replace it on purpose (revoke it first, or
\* --replace after moving its roles). Mutant "login-replaces-working":
\* the new id silently takes its place and the old id's roles (admin,
\* running processes) are left behind (2026-11-17).
\* Every id enrolled here is the owner's machine, so it is an admin
\* machine as soon as its relay admits it (nfltr-relay's orgpeople.Admin):
\* the admin machines at r are admits[r]; there is no mark to set.
Enrol(h) ==
    /\ NoGoodCert(h) \/ Mutant = "login-replaces-working"
    /\ Free # {}
    /\ \E n \in Free :
        /\ cert' = [cert EXCEPT ![h] = [id |-> n, at |-> relay[h], on |-> h]]
        /\ admits' = [admits EXCEPT ![relay[h]] = @ \cup {n}]
        /\ used' = used \cup {n}
        /\ ucert' = [cert EXCEPT ![h] = [id |-> n, at |-> relay[h], on |-> h]]
        /\ out' = Out(h, "ok", n, relay[h], "none")
    /\ UNCHANGED <<relay, proc>>

\* login --replace: the user replaces a good certificate on purpose.
\* The old id stays enrolled (revoke it with nfltr machines revoke) and its
\* running processes keep it until restarted. A machine's own good
\* certificate is an admin machine's (every id is the owner's), so it is
\* moved, not replaced (Move): an admin id no config holds would be
\* counted by the last-admin checks of Revoke and Logout. On a copy
\* (report finding 16) it is the fix: the id stays with the host the
\* certificate was enrolled on.
Replace(h) ==
    /\ ~NoGoodCert(h) /\ ~Mine(h) /\ Free # {}
    /\ \E n \in Free :
        /\ cert' = [cert EXCEPT ![h] = [id |-> n, at |-> relay[h], on |-> h]]
        /\ admits' = [admits EXCEPT ![relay[h]] = @ \cup {n}]
        /\ used' = used \cup {n}
        /\ ucert' = [cert EXCEPT ![h] = [id |-> n, at |-> relay[h], on |-> h]]
        /\ out' = Out(h, "ok", n, relay[h], "none")
    /\ UNCHANGED <<relay, proc>>

\* set-relay r (no code): the config names r; the certificate stays,
\* still for its own relay.
SetRelay(h, r) ==
    /\ relay[h] # r
    /\ relay' = [relay EXCEPT ![h] = r]
    /\ out' = NoOut
    /\ UNCHANGED <<cert, admits, used, proc, ucert>>

\* A move: a new id for this host (an admin machine at once:
\* the owner's), then the old one revoked.
Move(h) ==
    /\ cert[h] # None /\ cert[h].at = relay[h] /\ cert[h].id \in admits[relay[h]]
    /\ Free # {}
    /\ \E n \in Free :
        /\ cert' = [cert EXCEPT ![h] = [id |-> n, at |-> relay[h], on |-> h]]
        /\ admits' = [admits EXCEPT ![relay[h]] = (@ \cup {n}) \ {cert[h].id}]
        /\ used' = used \cup {n}
        /\ ucert' = [cert EXCEPT ![h] = [id |-> n, at |-> relay[h], on |-> h]]
        /\ out' = Out(h, "ok", n, relay[h], "none")
    /\ UNCHANGED <<relay, proc>>

\* nfltr machines revoke i, from an admin machine (a Working one). The last
\* admin machine is not revoked (it would leave no host able to run
\* machines commands). Mutant "revoke-last-operator". An admin machine
\* that revokes its own id (possible once another is enrolled) is told so
\* as no identity: the config no longer works.
Revoke(h, i) ==
    /\ Working(h)
    /\ i \in admits[relay[h]]
    /\ (Mutant = "revoke-last-operator") \/ admits[relay[h]] \ {i} # {}
    /\ admits' = [admits EXCEPT ![relay[h]] = @ \ {i}]
    /\ out' = IF i = cert[h].id THEN Out(h, "ok", None, relay[h], "none") ELSE AsMe(h, cert[h].id, relay[h])
    /\ UNCHANGED <<relay, cert, used, proc, ucert>>

\* The config (certificate and key) copied to a second machine (one
\* holding no good certificate of its own).
Copy(h, g) ==
    /\ h # g /\ cert[h] # None /\ NoGoodCert(g)
    /\ relay' = [relay EXCEPT ![g] = relay[h]]
    /\ cert' = [cert EXCEPT ![g] = cert[h]]
    /\ ucert' = [cert EXCEPT ![g] = cert[h]]
    /\ out' = NoOut
    /\ UNCHANGED <<admits, used, proc>>

\* nfltr logout: the config forgets its pair. An admin
\* machine (its relay admits it) first asks that relay for the account's
\* admin machines and revokes its own id: the last admin machine does not
\* log out (no host could run machines commands again), and the refusal
\* names the fix (enrol another machine, admin at once, or Move). Any
\* other certificate is only forgotten. Running processes keep their
\* credential until the relay refuses them (Refused). Mutant
\* "logout-last-operator": the admin machines are not asked.
\* A copy only forgets: its id is the original host's, which keeps it
\* (revoking it would cut the original too). Mutant
\* "logout-copy-revokes": a copy revokes the id it shares (report W3:
\* logging out the copy cut the original).
Logout(h) ==
    /\ cert[h] # None
    /\ LET i == cert[h].id
           at == cert[h].at
           op == i \in admits[at] /\ (Mine(h) \/ Mutant = "logout-copy-revokes")
           origs == {g \in Hosts \ {h} : Mine(g) /\ cert[g].id = i /\ cert[g].at = at /\ i \in admits[at]}
       IN IF op /\ admits[at] \ {i} = {} /\ Mutant # "logout-last-operator"
          THEN /\ out' = Out(h, "refused", i, at, "operator")
               /\ UNCHANGED <<cert, admits, ucert>>
          ELSE /\ admits' = IF op THEN [admits EXCEPT ![at] = @ \ {i}] ELSE admits
               /\ cert' = [cert EXCEPT ![h] = None]
               /\ ucert' = [cert EXCEPT ![h] = None]
               /\ out' = [Out(h, "ok", None, at, "none") EXCEPT
                           !.orig = IF ~Mine(h) /\ origs # {} THEN CHOOSE g \in origs : TRUE ELSE None]
    /\ UNCHANGED <<relay, used, proc>>

-----------------------------------------------------------------------------
\* Commands and processes.

\* What a command on h is told, from the config alone: the refusal names
\* the step that gets out of the state (nfltr status, fleetcli, machinecli).
\* Mutant "no-relay-check": a certificate for another relay is presented
\* as is and the relay's raw 401 shown without a fix ("machine \"\": HTTP
\* 401"). Mutant "ok-other-relay": the command reports success as that
\* identity at a relay that never enrolled it. Mutant "raw-401": a revoked certificate's 401 shown without a fix.
\* A copied config works, and is said to be a copy, with its fix: --replace
\* on the copy (report finding 16). Mutant "silent-copy": it is not said.
Verdict(h) ==
    IF cert[h] = None THEN Out(h, "refused", None, relay[h], "enrol")
    ELSE IF cert[h].at # relay[h]
         THEN IF Mutant = "ok-other-relay" THEN Out(h, "ok", cert[h].id, relay[h], "none")
              ELSE IF Mutant = "no-relay-check"
              THEN Out(h, "refused", cert[h].id, relay[h], "none")
              ELSE Out(h, "refused", cert[h].id, relay[h], "enrol")
    ELSE IF cert[h].id \notin admits[relay[h]]
         THEN Out(h, "refused", cert[h].id, relay[h],
                  IF Mutant = "raw-401" THEN "none" ELSE "enrol")
    ELSE AsMe(h, cert[h].id, relay[h])

Run(h) ==
    /\ out' = Verdict(h)
    /\ UNCHANGED <<relay, cert, admits, used, proc, ucert>>

\* A long-running process starts with h's config. Another process holding
\* the same identity at the same relay is replaced (the relay keeps the
\* newer session) and the starter is told. Mutant "silent-replace": the
\* starter sees "ok" (finding 5: today's behaviour).
\* A process started from a copied config is warned as Run is (report
\* finding 16).
Start(p, h) ==
    /\ proc[p] = None /\ Working(h)
    /\ LET me == [h |-> h, id |-> cert[h].id, at |-> relay[h]]
           victims == {q \in Procs : proc[q] # None /\ proc[q].id = me.id /\ proc[q].at = me.at}
       IN /\ proc' = [q \in Procs |-> IF q = p THEN me ELSE IF q \in victims THEN None ELSE proc[q]]
          /\ LET copy == ~Mine(h) /\ Mutant # "silent-copy"
             IN out' = [Out(h, IF (victims = {} \/ Mutant = "silent-replace") /\ ~copy THEN "ok" ELSE "warned",
                            me.id, me.at, IF copy THEN "replace" ELSE "none") EXCEPT !.rep = victims # {}]
    /\ UNCHANGED <<relay, cert, admits, used, ucert>>

\* A process whose identity the relay no longer admits stops, naming the
\* fix (enrol, then restart it).
Refused(p) ==
    /\ proc[p] # None /\ proc[p].id \notin admits[proc[p].at]
    /\ proc' = [proc EXCEPT ![p] = None]
    /\ out' = Out(proc[p].h, "refused", proc[p].id, proc[p].at, "enrol")
    /\ UNCHANGED <<relay, cert, admits, used, ucert>>

\* Renewal by a running process. Its files are rewritten only while the
\* config still holds its identity; otherwise it says the config changed
\* and to restart it. Mutant "renew-overwrites": it writes its own pair
\* over the config (v2.1.68: renewal over another machine's pair).
Renew(p) ==
    /\ proc[p] # None /\ proc[p].id \in admits[proc[p].at]
    /\ IF cert[proc[p].h] = None THEN TRUE
       ELSE cert[proc[p].h].id # proc[p].id \/ cert[proc[p].h].at # proc[p].at
    /\ IF Mutant = "renew-overwrites"
       THEN /\ cert' = [cert EXCEPT ![proc[p].h] = [id |-> proc[p].id, at |-> proc[p].at, on |-> proc[p].h]]
            /\ out' = NoOut
       ELSE /\ UNCHANGED cert
            /\ out' = Out(proc[p].h, "warned", proc[p].id, proc[p].at, "restart")
    /\ UNCHANGED <<relay, admits, used, proc, ucert>>

\* Restart: stop it and start again with the config.
Restart(p) ==
    /\ proc[p] # None
    /\ proc' = [proc EXCEPT ![p] = None]
    /\ out' = NoOut
    /\ UNCHANGED <<relay, cert, admits, used, ucert>>

Next ==
    \/ \E h \in Hosts : Enrol(h) \/ Replace(h) \/ Move(h) \/ Logout(h) \/ Run(h)
    \/ \E h \in Hosts, r \in Relays : SetRelay(h, r)
    \/ \E h \in Hosts, i \in Ids : Revoke(h, i)
    \/ \E h, g \in Hosts : Copy(h, g)
    \/ \E p \in Procs : Refused(p) \/ Renew(p) \/ Restart(p)
    \/ \E p \in Procs, h \in Hosts : Start(p, h)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Invariants.

\* A command succeeds only as the config's identity, at the config's relay,
\* while that relay admits it: never against another identity or relay.
OkIsTheConfigsIdentity ==
    out.kind = "ok" /\ out.as # None =>
        /\ out.at = relay[out.h]
        /\ cert[out.h] # None /\ out.as = cert[out.h].id
        /\ out.as \in admits[out.at]

\* Every refusal names the step that leaves the state: "enrol" (Enrol for
\* a config with no good certificate, Replace or set-relay back for one
\* whose certificate is for another relay; the result is Working),
\* "restart" (Restart) or "operator" (a logout of
\* the last admin machine: Move, or enrol another machine first).
RefusalNamesTheFix ==
    out.kind = "refused" => out.fix # "none"

\* A config changes only by the user's own actions, never by a process.
ConfigChangesOnlyByTheUser == cert = ucert

\* Some host still holds an admin credential its relay admits (set-relay
\* back to that relay makes it work): machines commands stay possible.
OperatorRemains ==
    \E h \in Hosts : cert[h] # None /\ cert[h].id \in admits[cert[h].at]

\* A process is ended by another one only with the starter told
\* (finding 5: today the starter sees nothing).
ReplaceIsAnnounced == out.rep => out.kind = "warned"

\* A config copied from another host is never used without saying so: a
\* command or process that works as a copy is warned, naming --replace
\* (report finding 16: it worked silently, and revoking one cut both).
CopyIsNoticed == out.kind = "ok" /\ out.as # None => Mine(out.h)

\* Logging out a copy leaves the machine it was copied from enrolled: the
\* id is that machine's too (report W3: the copy's logout revoked it).
LogoutLeavesTheOriginal ==
    out.orig # None => cert[out.orig] # None /\ cert[out.orig].id \in admits[cert[out.orig].at]

-----------------------------------------------------------------------------
\* Witnesses: each must be violated (the judged case is reachable).
WitnessOkIsTheConfigsIdentity == ~(out.kind = "ok" /\ out.h # H1)
WitnessRefusalNamesTheFix == ~(out.kind = "refused" /\ cert[out.h] # None /\ cert[out.h].at # relay[out.h])
WitnessConfigChangesOnlyByTheUser == ~(out.kind = "warned" /\ out.fix = "restart")
WitnessOperatorRemains == ~(\E h \in Hosts : h # H1 /\ cert[h] # None /\ cert[h].id \in admits[cert[h].at])
WitnessReplaceIsAnnounced == ~out.rep
WitnessCopyIsNoticed == ~(out.kind = "warned" /\ out.fix = "replace")
WitnessLogoutLeavesTheOriginal == out.orig = None
WitnessLogout == ~(out.kind = "ok" /\ out.as = None /\ cert[out.h] = None)
WitnessLogoutLastOperator == ~(out.kind = "refused" /\ out.fix = "operator")
WitnessRevokedProcess == ~(out.kind = "refused" /\ out.fix = "enrol" /\ out.as # None /\ out.as \notin admits[out.at] /\ cert[out.h] # None /\ cert[out.h].id = out.as)
=============================================================================

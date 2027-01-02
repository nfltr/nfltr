---------------------------- MODULE Grant ----------------------------
\* Time-limited, approved access to one service (spec/grant/README.md).
\* The issuer is the member log's sequencer, never its authority (README
\* "Code map").
\*
\* A principal (a person's device or a machine) asks for a service for a
\* duration; an approver signs that request with its own machine key (the
\* approval names the request, who, the service and until). The serving
\* agent admits a session only on such an approval by one of the
\* service's approvers in its own copy of the member log (the root's
\* `approvers` entry) or by one who approves any service (an admin the
\* root delegated, the owner's own machine among them), not the requester, for the approval's principal and
\* service, before its until, while the request is not on the issuer's
\* revocation list and that list is fresh (younger than CrlLife: RFC 5280
\* nextUpdate). The issuer signs nothing that admits: it carries the
\* approval and lists a revoked or denied request (deny only). The agent's
\* timer ends a session at until; a newer list naming the request ends it
\* on arrival; a list grown stale ends every grant session (fail closed for
\* elevated access only).
\*
\* An approval counts only from an approval key: a key the root, or the
\* person, bound to the person as the one that approves (a passkey, the
\* device the root's invite enrolled, an admin key the root delegated). A
\* key the member log merely files under a person (Filed: a server
\* enrolled under the owner, a key an admin filed under a named approver)
\* approves nothing. And only while the agent holds the key valid: its
\* certificate chains to the root, is not on the issuer's list, has not
\* ended, and the log still admits it (Invalidate: any of these ending).
\* An open session ends with its approval's key.
\*
\* The attacker owns the relay and the issuer's host: it replays any
\* approval, any number of times, withholds or delays every revocation
\* list, offers the agent any approval for any principal, and signs
\* anything with the issuer's key. Signatures are not modelled here (who
\* can forge or widen what is spec/proverif/rootheld.pv); an approval's
\* fields are what its approver signed.
\*
\* The issuer may be restored from a backup (MaxRestores 1:
\* GrantRestore.cfg; spec/orgmove/OrgMove.tla Revive): a grant outlives a
\* machine certificate (MachineLife), so a revoked request the restore took
\* from the published list stays on every later one until its grant ends.
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS
    P,          \* principals (persons' devices, machines)
    S,          \* services
    Approvers,  \* Approvers[s]: who may approve access to s (the log's approvers entry)
    AnyApprovers, \* who may approve access to any service: the root's delegated admins (the owner's own machine is one)
    Filed,      \* keys the log files under a person that are not that person's approval key (a server, an admin-filed key)
    FiledAs,    \* FiledAs[k]: the person the log files k under
    Lapsing,    \* approval keys that may stop being valid (revoked, expired, removed): state bound
    Durs,       \* durations a request may ask for
    MaxReq,     \* requests (state bound)
    MaxGrants,  \* approvals signed, the issuer's included (state bound)
    MaxPub,     \* revocation lists published (state bound)
    MaxTime,    \* clock bound
    CrlLife,    \* a revocation list's life at the agent
    MaxFor,     \* the longest a grant may run (7 days: orgid.MaxGrantFor)
    MachineLife, \* a machine certificate's life, shorter than a grant may be
    MaxRestores, \* 0 or 1: whether the issuer is restored from a backup
    Mutant

Issuer == "issuer"

VARIABLES
    now,
    reqs,       \* reqs[i]: [p, s, d] or None
    approvals,  \* approvals signed: [id, by, p, s, from, until] (the relay replays any)
    rev,        \* rev[i]: when request i was revoked or denied at the issuer, or -1
    pubs,       \* <<[at, rev]>>: the issuer's revocation lists, in order
    acrl,       \* the index of the list the agent holds
    invalid,    \* approval keys the agent no longer holds valid (chain, CRL, NotAfter, member log)
    sess,       \* open sessions [p, s, a (the approval)]
    restored,   \* [at (the restore, -1: none), took (the requests it took from the published list)]
    opened      \* history: approvals a session was opened with

vars == <<now, reqs, approvals, rev, pubs, acrl, invalid, sess, restored, opened>>

None == [p |-> "none", s |-> "none", d |-> 0]
Approval == [id : 1..MaxReq, by : P \cup Filed \cup {Issuer}, p : P, s : S, from : 0..MaxTime, until : 0..MaxTime]

\* Who the agent takes an approval of s from: a person's own approval key
\* (a principal's name is its approval key's), never a key the log only
\* files under that person.
MayApprove(s) == Approvers[s] \cup AnyApprovers

TypeOK ==
    /\ now \in 0..MaxTime
    /\ \A i \in 1..MaxReq : reqs[i] = None \/ reqs[i] \in [p : P, s : S, d : Durs]
    /\ approvals \subseteq Approval
    /\ rev \in [1..MaxReq -> -1..MaxTime]
    /\ acrl \in 1..Len(pubs)
    /\ restored.at \in -1..MaxTime /\ restored.took \subseteq 1..MaxReq
    /\ invalid \subseteq Lapsing
    /\ \A x \in sess : x.p \in P /\ x.s \in S /\ x.a \in Approval

Init ==
    /\ now = 0
    /\ reqs = [i \in 1..MaxReq |-> None]
    /\ approvals = {}
    /\ rev = [i \in 1..MaxReq |-> -1]
    /\ pubs = << [at |-> 0, rev |-> {}] >>
    /\ acrl = 1
    /\ invalid = {}
    /\ sess = {}
    /\ restored = [at |-> -1, took |-> {}]
    /\ opened = {}

Revoked == {i \in 1..MaxReq : rev[i] # -1}

\* A principal asks for a service.
Request(p, s, d) ==
    \E i \in 1..MaxReq :
        /\ reqs[i] = None
        /\ \A j \in 1..(i - 1) : reqs[j] # None
        /\ reqs' = [reqs EXCEPT ![i] = [p |-> p, s |-> s, d |-> d]]
        /\ UNCHANGED <<now, approvals, rev, pubs, acrl, invalid, sess, opened, restored>>

\* Anyone signs any request (the attacker's own key included): the agent
\* judges the authority against its log. The approval names until, now
\* plus the request's duration (nfltr access approve: orgpki GrantAct). The
\* duration is whatever the two signed: a requester and an approver of one
\* mind may name a year, and send it past the issuer, which would refuse it.
Approve(a, i) ==
    /\ reqs[i] # None
    /\ now + reqs[i].d <= MaxTime
    /\ Cardinality(approvals) < MaxGrants
    /\ ~\E x \in approvals : x.id = i /\ x.by = a
    /\ approvals' = approvals \cup {[id |-> i, by |-> a, p |-> reqs[i].p, s |-> reqs[i].s, from |-> now, until |-> now + reqs[i].d]}
    /\ UNCHANGED <<now, reqs, rev, pubs, acrl, invalid, sess, opened, restored>>

\* The issuer's key signs a grant of its own for any request (a hosted
\* issuer taken over): the agent must take nothing of it but a denial.
IssuerSigns(i, d) ==
    /\ reqs[i] # None
    /\ now + d <= MaxTime
    /\ Cardinality(approvals) < MaxGrants
    /\ ~\E x \in approvals : x.id = i /\ x.by = Issuer
    /\ approvals' = approvals \cup {[id |-> i, by |-> Issuer, p |-> reqs[i].p, s |-> reqs[i].s, from |-> now, until |-> now + d]}
    /\ UNCHANGED <<now, reqs, rev, pubs, acrl, invalid, sess, opened, restored>>

\* An approver denies, or an approver, an admin or the owner revokes, request i at
\* the issuer: the request on its revocation list (deny only).
Revoke(i) ==
    /\ reqs[i] # None /\ rev[i] = -1
    /\ rev' = [rev EXCEPT ![i] = now]
    /\ UNCHANGED <<now, reqs, approvals, pubs, acrl, invalid, sess, opened, restored>>

\* What the issuer lists: every request its log has revoked, and those a
\* restore took (drop-revoked-after-machinelife, the code before: for one
\* MachineLife after the restore only).
Lists == IF Mutant = "drop-revoked-after-machinelife" /\ restored.at # -1 /\ now >= restored.at + MachineLife
         THEN Revoked \ restored.took ELSE Revoked

\* The issuer publishes its revocation list (the CRL it already signs).
Publish ==
    /\ Len(pubs) < MaxPub
    /\ pubs[Len(pubs)].rev # Lists \/ pubs[Len(pubs)].at < now
    /\ pubs' = Append(pubs, [at |-> now, rev |-> Lists])
    /\ UNCHANGED <<now, reqs, approvals, rev, acrl, invalid, sess, opened, restored>>

\* The issuer's machine is lost and a copy of its log from before every
\* revoke serves in its place, once it took the newest published list. A
\* revoke never published is lost with the machine (not claimed), so the
\* restore here has none.
Restore ==
    /\ MaxRestores > 0 /\ restored.at = -1
    /\ pubs[Len(pubs)].rev = Revoked
    /\ restored' = [at |-> now, took |-> Revoked]
    /\ UNCHANGED <<now, reqs, approvals, rev, pubs, acrl, invalid, sess, opened>>

\* The relay hands the agent a newer list, or never does.
Deliver(i) ==
    /\ i > acrl
    /\ acrl' = i
    /\ sess' = IF Mutant = "revoke-refuses-only" THEN sess
               ELSE {x \in sess : x.a.id \notin pubs[i].rev}
    /\ UNCHANGED <<now, reqs, approvals, rev, pubs, invalid, opened, restored>>

\* An approval key stops being valid at the agent: its certificate is on
\* the issuer's list the agent holds or has ended, or the log the agent
\* holds removed it. The agent checks its open sessions again.
Invalidate(k) ==
    /\ k \in Lapsing \ invalid
    /\ invalid' = invalid \cup {k}
    /\ sess' = IF Mutant = "invalid-key-keeps" THEN sess
               ELSE {x \in sess : x.a.by # k}
    /\ UNCHANGED <<now, reqs, approvals, rev, pubs, acrl, opened, restored>>

Fresh(t) == t < pubs[acrl].at + CrlLife \/ Mutant = "stale-list-admits"

\* A client presents approval a (any the relay carried) for p and s; the
\* agent checks it against its log (client/orgid grant.go).
Open(p, s, a) ==
    /\ a.by \in MayApprove(s) \/ Mutant = "agent-any-approver"
                             \/ (Mutant = "issuer-grants" /\ a.by = Issuer)
                             \/ (Mutant = "filed-key-approves" /\ a.by \in Filed /\ FiledAs[a.by] \in MayApprove(s))
    /\ a.by \notin invalid \/ Mutant = "invalid-key-approves"
    /\ a.by # p \/ Mutant = "self-approve"
    /\ a.p = p \/ Mutant = "agent-any-principal"
    /\ a.s = s \/ Mutant = "agent-any-service"
    /\ now < a.until \/ Mutant = "agent-no-expiry-check"
    /\ a.until - a.from <= MaxFor \/ Mutant = "agent-no-life-cap"
    /\ a.id \notin pubs[acrl].rev \/ Mutant = "agent-no-rev-check"
    /\ Fresh(now)
    /\ [p |-> p, s |-> s, a |-> a] \notin sess
    /\ sess' = sess \cup {[p |-> p, s |-> s, a |-> a]}
    /\ opened' = opened \cup {a}
    /\ UNCHANGED <<now, reqs, approvals, rev, pubs, acrl, invalid, restored>>

Close(x) ==
    /\ sess' = sess \ {x}
    /\ UNCHANGED <<now, reqs, approvals, rev, pubs, acrl, invalid, opened, restored>>

\* Time passes; the agent's timers end what expired by its clock.
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ sess' = {x \in sess :
                  /\ (now' < x.a.until \/ Mutant = "expiry-refuses-only")
                  /\ (Fresh(now') \/ Mutant = "stale-list-keeps")}
    /\ UNCHANGED <<reqs, approvals, rev, pubs, acrl, invalid, opened, restored>>

Next ==
    \/ \E p \in P, s \in S, d \in Durs : Request(p, s, d)
    \/ \E a \in P \cup Filed, i \in 1..MaxReq : Approve(a, i)
    \/ \E k \in Lapsing : Invalidate(k)
    \/ \E i \in 1..MaxReq, d \in Durs : IssuerSigns(i, d)
    \/ \E i \in 1..MaxReq : Revoke(i)
    \/ Publish
    \/ Restore
    \/ \E i \in 1..Len(pubs) : Deliver(i)
    \/ \E p \in P, s \in S, a \in approvals : Open(p, s, a)
    \/ \E x \in sess : Close(x)
    \/ Tick

Spec == Init /\ [][Next]_vars

\* Fair: time passes (an honest relay; the safety properties assume none
\* of this).
LiveSpec == Spec /\ WF_vars(Tick)

---------------------------------------------------------------------------
\* Every open session is its approval's principal and service.
GrantedOnly == \A x \in sess : x.a.p = x.p /\ x.a.s = x.s

\* Every session stands on an approval one of the service's approvers in
\* the log signed, not the requester: the issuer admits no one.
ApprovedOnly == \A x \in sess : x.a.by \in MayApprove(x.s) /\ x.a.by # x.p

\* Every session stands on an approval whose key the agent holds valid
\* now: a revoked, expired or removed key's approvals admit no one and
\* keep no session.
ValidKeyOnly == \A x \in sess : x.a.by \notin invalid

\* No session outlives its approval's until.
ExpiryBound == \A x \in sess : now < x.a.until

\* No session stands on a grant longer than the longest there is, whoever
\* signed it: the serving machine checks that itself.
LifeBound == \A x \in sess : x.a.until - x.a.from <= MaxFor

\* A revoked or denied request's sessions end within CrlLife of the
\* revoke, whatever the relay withholds.
RevokeBound == \A x \in sess : rev[x.a.id] # -1 => now < rev[x.a.id] + CrlLife

\* Every grant session ends (the agent's timer, not the client).
SessionsEnd == <>[](sess = {})

\* Witnesses: each must be violated (the state is reachable).
WitnessOpened == opened = {}
WitnessExpiredClosed == ~\E a \in opened : now >= a.until /\ rev[a.id] = -1
WitnessRevokedClosed == ~\E a \in opened : rev[a.id] # -1 /\ a.id \in pubs[acrl].rev
\* GrantRestore.cfg: a grant revoked before the restore, one MachineLife
\* after it, not ended, refused by the list the restored issuer signed.
WitnessRevokedOutlivesMachineLife == ~\E a \in opened :
    /\ a.id \in restored.took /\ now >= restored.at + MachineLife /\ now < a.until
    /\ a.id \in pubs[acrl].rev /\ pubs[acrl].at >= restored.at + MachineLife
WitnessStaleClosed == ~\E a \in opened : rev[a.id] = -1 /\ now < a.until /\ ~Fresh(now)
WitnessTooLongSigned == ~\E a \in approvals : a.by \in MayApprove(a.s) /\ a.by # a.p /\ a.until - a.from > MaxFor
WitnessIssuerSigned == ~\E a \in approvals : a.by = Issuer
WitnessAnyApproverOpened == ~\E a \in opened : a.by \notin Approvers[a.s]
WitnessFiledSigned == ~\E a \in approvals : a.by \in Filed /\ FiledAs[a.by] \in MayApprove(a.s)
WitnessInvalidClosed == ~\E a \in opened : a.by \in invalid

\* The model's approvers: alice approves s1; s2 names alice and bob, so a
\* requester there is an approver too (self-approve has a target); carol
\* (an admin) approves any.
MCApprovers == [s \in S |-> IF s = "s1" THEN {"alice"} ELSE {"alice", "bob"}]
\* web7: a server the log files under alice (enrolled with her code, or
\* filed there by an admin).
MCFiledAs == [k \in Filed |-> "alice"]
=============================================================================

------------------------- MODULE PhoneApprove -------------------------
\* Approving, denying and revoking grants from a phone (spec/phoneapprove/
\* README.md). It extends the grant model of
\* github.com/nfltr/nfltr/relay spec/grant/Grant.tla (member path, checkApproval)
\* and spec/crossgrant/CrossGrant.tla (vendor path, CheckCrossGrant) with
\* the approver's KEY: a phone's passkey (WebAuthn, ES256) the root enrols
\* in the member log for a person, next to that person's machine keys.
\*
\* The attacker owns the relay and may own the issuer (it re-carries an
\* approval under a new serial, omits serials from its revocation list,
\* sets a carrier's end). The phone's page composes every approval body and
\* the phone's key signs it on a tap the user cannot check against the body
\* (a stolen unlocked phone is the same). Only two things the serving agent
\* cannot check rest on WHERE the page is served (design: the customer's own
\* origin): which key the root enrols, and which open
\* request a tap signs. Mutant page-at-nfltr serves it from the relay
\* operator's origin. The serving agent admits a session only on a carrier
\* whose approval's key is in its copy of the member log (root-signed,
\* fresh: relay client/orglog checkpoint.go) and binds to a person the
\* root's approvers entry names for the service, not the requester; whose
\* Who, principal and service are the requester-signed request's (the
\* approval carries it: a group only when the request names it); that ends
\* no later than the request's own bound (asked at + Open + its duration)
\* whatever the carrier says; while the carrier's serial is not on a fresh
\* revocation list.
\*
\* Connect by QR (option A, same organisation): the phone shows a QR, an
\* introduction only: public material and a nonce (MaxQr of them). A
\* request may carry a nonce it saw (anyone who saw the QR may); the phone
\* takes it (Intro) only from the first request that carries it and
\* within QrLife of showing it, and signs a QR request only once taken.
\* The QR proves no one's identity: a request is still a member machine's.
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS
    Persons,    \* the customer's people (approvers, members)
    VPersons,   \* the vendor's people (VOrg: CheckCrossGrant)
    VGroup,     \* the vendor's group G, as the vendor's member log says
    G,          \* that group's name as a Who
    Requesters, \* who asks (a member and a vendor's engineer)
    Other,      \* a principal no one asked for (the page's pick)
    S,          \* services
    Keys,       \* signing keys: phones/machines and the attacker's
    Enrollable, \* the keys people made (Keys \ {the attacker's})
    Phone,      \* the phone's key: the page composes its bodies (the other keys
               \* sign their request's own fields: choosing others gains them no more)
    KeyOf,      \* KeyOf[k]: the person key k claims (the log binds enrolled ones)
    Approvers,  \* Approvers[s]: the root's approvers entry for s
    Scope,      \* Scope[k]: the services the root's delegation lets key k approve
               \* (nfltr org approver add PHONE --scope: the phone's key, root-signed
               \* with it; a machine key's is every service)
    Durs,       \* durations a request may ask for
    Open,       \* how long a request stays open for an answer
    MaxReq,     \* requests (state bound)
    MaxAppr,    \* approvals signed (state bound)
    MaxCarr,    \* carriers the issuer signs (state bound)
    MaxLog,     \* log checkpoints published (state bound)
    MaxPub,     \* revocation lists published (state bound)
    MaxTime,
    Hostile,    \* whether the issuer may turn hostile (a config's choice)
    PhoneAtStart, \* the phone's key enrolled at the start (a config's choice:
               \* the configs about enrolment start without it)
    LogLife,    \* a log checkpoint's life at the agent
    CrlLife,    \* a revocation list's life at the agent
    MaxQr,      \* QRs the phone shows (each one nonce; 0: no QR)
    QrLife,     \* how long the phone takes a shown QR's nonce (15 min)
    Mutant

VARIABLES
    now,
    reqs,      \* reqs[i]: [p, w, s, d, at, x, q (the QR nonce it carries, or 0)] the
               \* requester signed, and qt: when the phone took its nonce (-1), or NoReq
    live,      \* the keys the root's log binds now (machine keys at the start;
               \* the phone's once the root enrols what the page handed it)
    gone,      \* gone[k]: when the root removed k, or -1
    logs,      \* <<[at, live]>>: the root's checkpoints, in order
    alive,     \* the keys of the agent's log copy
    alogAt,    \* that copy's checkpoint time
    appr,      \* approvals signed: [id, key, w, s, until, t (the request its
               \* signer tapped Approve on)]
    carr,      \* carriers the issuer signed: [sn, a (the approval), na (NotAfter)]
    hostile,   \* the issuer turned hostile (sticky)
    rev,       \* rev[i]: when request i was denied or revoked, or -1
    listed,    \* the serials the issuer lists
    pubs,      \* <<[at, rev]>>: the issuer's revocation lists (serials)
    acrl,      \* the list the agent holds
    sess,      \* open sessions: [c (carrier), cl (the client's principal)]
    qr         \* qr[n]: when the phone showed QR n (its nonce), or -1

vars == <<now, reqs, live, gone, logs, alive, alogAt, appr, carr, hostile, rev, listed, pubs, acrl, sess, qr>>

NoReq == [p |-> "none", w |-> "none", s |-> "none", d |-> 0, at |-> 0, x |-> FALSE, q |-> 0, qt |-> -1]
\* The organisation's members: the customer's people and (CheckCrossGrant)
\* the vendor's. A QR is no membership.
Members == Persons \cup VPersons
Whos == Persons \cup VPersons \cup Requesters \cup {G, Other}
Clients == Requesters \cup VGroup \cup {Other}
Approval == [id : 1..MaxReq, key : Keys, w : Whos, s : S, until : 0..MaxTime, t : 1..MaxReq]
Carrier == [sn : 1..MaxCarr, a : Approval, na : 0..MaxTime]

\* The latest a session on request i may run: asked at, open for Open, then
\* its duration. An approval signed twice, late, or carried again never
\* stretches it.
Bound(i) == reqs[i].at + Open + reqs[i].d
Unanswered(i) == ~\E c \in carr : c.a.id = i
Capped(a) == IF a.until < Bound(a.id) THEN a.until ELSE Bound(a.id)

\* The Whos a requester may ask for: itself, or (a vendor's engineer) its
\* vendor's group (nfltr access request --group).
WhoFor(p) == {p} \cup (IF p \in VPersons /\ p \in VGroup THEN {G} ELSE {})

TypeOK ==
    /\ now \in 0..MaxTime
    /\ \A i \in 1..MaxReq : reqs[i] = NoReq \/ reqs[i] \in [p : Requesters, w : Whos, s : S, d : Durs, at : 0..MaxTime, x : BOOLEAN, q : 0..MaxQr, qt : -1..MaxTime]
    /\ live \subseteq Keys
    /\ gone \in [Keys -> -1..MaxTime]
    /\ alive \subseteq Keys
    /\ appr \subseteq Approval
    /\ carr \subseteq Carrier
    /\ hostile \in BOOLEAN
    /\ rev \in [1..MaxReq -> -1..MaxTime]
    /\ listed \subseteq 1..MaxCarr
    /\ acrl \in 1..MaxPub
    /\ sess \subseteq [c : carr, cl : Clients]
    /\ qr \in [1..MaxQr -> -1..MaxTime]

Start == IF PhoneAtStart THEN Enrollable ELSE Enrollable \ {Phone}

Init ==
    /\ now = 0
    /\ reqs = [i \in 1..MaxReq |-> NoReq]
    /\ live = Start
    /\ gone = [k \in Keys |-> -1]
    /\ logs = << [at |-> 0, live |-> Start] >>
    /\ alive = Start
    /\ alogAt = 0
    /\ appr = {}
    /\ carr = {}
    /\ hostile = FALSE
    /\ rev = [i \in 1..MaxReq |-> -1]
    /\ listed = {}
    /\ pubs = << [at |-> 0, rev |-> {}] >>
    /\ acrl = 1
    /\ sess = {}
    /\ qr = [n \in 1..MaxQr |-> -1]

\* The root enrols the key the enrol page handed it (nfltr access approvers
\* --enrol). The page served from the customer's own origin hands the key
\* the phone made, MACed with the link's one-time secret, so the relay
\* cannot swap it in transit (mutant enrol-unauthenticated); served by the
\* relay's operator (mutant page-at-nfltr) the page reads the secret and
\* hands the attacker's key (a fingerprint the page shows is the page's).
Enrol(k) ==
    /\ live \cap ({Phone} \cup (Keys \ Enrollable)) = {} /\ gone[Phone] = -1
    /\ k \in IF Mutant \in {"page-at-nfltr", "enrol-unauthenticated"}
             THEN {Phone} \cup (Keys \ Enrollable) ELSE {Phone}
    /\ live' = live \cup {k}
    /\ UNCHANGED <<now, reqs, gone, logs, alive, alogAt, appr, carr, hostile, rev, listed, pubs, acrl, sess, qr>>

\* The phone shows a QR: a fresh nonce, with its key's fingerprint, the
\* organisation and the relay (android Intro.kt mint).
ShowQr ==
    /\ \E n \in 1..MaxQr : qr[n] = -1 /\ qr' = [qr EXCEPT ![n] = now]
    /\ UNCHANGED <<now, reqs, live, gone, logs, alive, alogAt, appr, carr, hostile, rev, listed, pubs, acrl, sess>>

\* The phone takes request i's nonce: one it showed, within QrLife, that no
\* other request carries already (single use, bound to the request its
\* requester's key signed: android Intro.kt take). Mutants qr-expired and
\* qr-reused drop a check.
Intro(i) ==
    /\ reqs[i] # NoReq /\ reqs[i].q # 0 /\ reqs[i].qt = -1
    /\ now < qr[reqs[i].q] + QrLife \/ Mutant = "qr-expired"
    /\ (\A j \in 1..MaxReq : j = i \/ reqs[j].q # reqs[i].q \/ reqs[j].qt = -1) \/ Mutant = "qr-reused"
    /\ reqs' = [reqs EXCEPT ![i].qt = now]
    /\ UNCHANGED <<now, live, gone, logs, alive, alogAt, appr, carr, hostile, rev, listed, pubs, acrl, sess, qr>>

\* The root removes key k (a lost phone, a person who left).
Remove(k) ==
    /\ k \in live
    /\ live' = live \ {k}
    /\ gone' = [gone EXCEPT ![k] = now]
    /\ UNCHANGED <<now, reqs, logs, alive, alogAt, appr, carr, hostile, rev, listed, pubs, acrl, sess, qr>>

\* The root (or a delegated admin) signs a checkpoint of the log's head.
Checkpoint ==
    /\ Len(logs) < MaxLog
    /\ logs[Len(logs)].live # live \/ logs[Len(logs)].at < now
    /\ logs' = Append(logs, [at |-> now, live |-> live])
    /\ UNCHANGED <<now, reqs, live, gone, alive, alogAt, appr, carr, hostile, rev, listed, pubs, acrl, sess, qr>>

\* The relay hands the agent a newer checkpoint (or never does). The agent
\* ends every session whose approval's key the new copy does not bind.
DeliverLog(j) ==
    /\ j \in 1..Len(logs)
    /\ logs[j].at > alogAt \/ (logs[j].at = alogAt /\ logs[j].live # alive)
    /\ alive' = IF Mutant = "unsigned-log" \* an agent taking a copy without the
                                         \* root's signature: the relay adds its key
                THEN logs[j].live \cup (Keys \ Enrollable) ELSE logs[j].live
    /\ alogAt' = logs[j].at
    /\ sess' = IF Mutant = "removal-refuses-only" THEN sess
               ELSE {e \in sess : e.c.a.key \in logs[j].live}
    /\ UNCHANGED <<now, reqs, live, gone, logs, appr, carr, hostile, rev, listed, pubs, acrl, qr>>

\* A member machine, or a vendor's engineer (VOrg set: CheckCrossGrant),
\* asks for a service for itself or its vendor group (nfltr access request),
\* carrying a QR's nonce q it saw or none (--qr). The issuer takes a
\* request only from a member's key (relay org/orgpki grantAsk); mutant
\* qr-as-identity takes a stranger's that carries a nonce.
Request(p, w, s, d, q) ==
    \E i \in 1..MaxReq :
        /\ reqs[i] = NoReq
        /\ \A j \in 1..(i - 1) : reqs[j] # NoReq
        /\ p \in Members \/ (Mutant = "qr-as-identity" /\ q # 0)
        /\ reqs' = [reqs EXCEPT ![i] = [p |-> p, w |-> w, s |-> s, d |-> d, at |-> now, x |-> p \in VPersons, q |-> q, qt |-> -1]]
        /\ UNCHANGED <<now, live, gone, logs, alive, alogAt, appr, carr, hostile, rev, listed, pubs, acrl, sess, qr>>

\* Key k signs an approval of request i on a tap on open request t: the
\* phone's key whatever Who and end the page composed, and (a page at
\* nfltr) another open request than the tapped one: the tap-swap; a
\* removed key still signs (a stolen phone); kx is the attacker's. The
\* relay hands it to the issuer (Carry).
Approve(k, i, t, w, u) ==
    /\ reqs[i] # NoReq /\ reqs[t] # NoReq
    /\ k \in live \/ gone[k] # -1 \/ k \notin Enrollable
    /\ t = i \/ (k = Phone /\ Mutant = "page-at-nfltr")
    /\ k = Phone /\ reqs[i].q # 0 => reqs[i].qt # -1
    /\ u > now /\ u <= MaxTime
    /\ Cardinality(appr) < MaxAppr
    /\ LET a == [id |-> i, key |-> k, w |-> w, s |-> reqs[i].s, until |-> u, t |-> t] IN
       /\ appr' = appr \cup {a}
    /\ UNCHANGED <<now, reqs, live, gone, logs, alive, alogAt, carr, hostile, rev, listed, pubs, acrl, sess, qr>>

\* The relay hands the issuer approval a, once or again (a replay). The
\* honest issuer carries it in a grant certificate (a new serial, NotAfter
\* capped at the request's end: orgpki/grant.go) only while the request is
\* open: it answers a request once (single-use: relay org/orgpki
\* grantAnswer) and never after a deny or revoke (the approve/revoke race).
\* Mutant replayed-approval: a replay looks new to it and is carried again.
Carry(a) ==
    /\ ~hostile /\ Cardinality(carr) < MaxCarr
    /\ (rev[a.id] = -1 \/ Mutant \in {"carry-after-revoke", "replayed-approval"})
    /\ (Unanswered(a.id) \/ Mutant = "replayed-approval")
    /\ carr' = carr \cup {[sn |-> Cardinality(carr) + 1, a |-> a, na |-> Capped(a)]}
    /\ UNCHANGED <<now, reqs, live, gone, logs, alive, alogAt, appr, hostile, rev, listed, pubs, acrl, sess, qr>>

\* A hostile issuer signs another carrier of approval a (a new serial no
\* revocation list names, any NotAfter), also after a revoke.
Recarry(a) ==
    /\ hostile /\ Cardinality(carr) < MaxCarr
    /\ carr' = carr \cup {[sn |-> Cardinality(carr) + 1, a |-> a, na |-> a.until]}
    /\ UNCHANGED <<now, reqs, live, gone, logs, alive, alogAt, appr, hostile, rev, listed, pubs, acrl, sess, qr>>

\* The issuer's host falls to the attacker.
Corrupt ==
    /\ Hostile /\ ~hostile
    /\ hostile' = TRUE
    /\ UNCHANGED <<now, reqs, live, gone, logs, alive, alogAt, appr, carr, rev, listed, pubs, acrl, sess, qr>>

\* An approver denies, or an approver or the holder revokes, request i at
\* the issuer (from the phone or the CLI): only ever less access. The
\* honest issuer lists every serial carrying it; a hostile one omits them.
Revoke(i) ==
    /\ reqs[i] # NoReq /\ rev[i] = -1
    /\ rev' = [rev EXCEPT ![i] = now]
    /\ listed' = IF hostile \/ (Mutant = "revoke-loses-race" /\ \E c \in carr : c.a.id = i)
                 THEN listed ELSE listed \cup {c.sn : c \in {c \in carr : c.a.id = i}}
    /\ UNCHANGED <<now, reqs, live, gone, logs, alive, alogAt, appr, carr, hostile, pubs, acrl, sess, qr>>

\* The issuer signs its revocation list (a hostile one may drop it all).
Publish(l) ==
    /\ Len(pubs) < MaxPub
    /\ l \in IF hostile THEN {listed, {}} ELSE {listed}
    /\ pubs[Len(pubs)].rev # l \/ pubs[Len(pubs)].at < now
    /\ pubs' = Append(pubs, [at |-> now, rev |-> l])
    /\ UNCHANGED <<now, reqs, live, gone, logs, alive, alogAt, appr, carr, hostile, rev, listed, acrl, sess, qr>>

\* The relay hands the agent a newer list (or never does).
DeliverCrl(j) ==
    /\ j \in 1..Len(pubs) /\ j > acrl
    /\ acrl' = j
    /\ sess' = IF Mutant = "revoke-refuses-only" THEN sess
               ELSE {e \in sess : e.c.sn \notin pubs[j].rev}
    /\ UNCHANGED <<now, reqs, live, gone, logs, alive, alogAt, appr, carr, hostile, rev, listed, pubs, qr>>

LogFresh(t) == t < alogAt + LogLife \/ Mutant = "stale-log-admits"
CrlFresh(t) == t < pubs[acrl].at + CrlLife

\* The approval's Who as the requester signed it (mutant group-widens:
\* today's approve --group, the approver's pick of the vendor's group).
WhoBound(a) ==
    \/ a.w = reqs[a.id].w
    \/ Mutant = "page-sets-who"
    \/ Mutant = "group-widens" /\ a.w = G /\ reqs[a.id].x /\ reqs[a.id].p \in VGroup

\* The agent's check of a carrier client cl presents (relay client/orgid
\* checkApproval and CheckCrossGrant, with the request it carries).
Admits(c, cl) ==
    LET a == c.a IN
    /\ a.key \in alive \/ Mutant = "unchained-key"
    /\ KeyOf[a.key] \in Approvers[a.s] \/ Mutant = "any-approver"
    /\ a.s \in Scope[a.key] \/ Mutant = "out-of-scope"
    /\ KeyOf[a.key] # reqs[a.id].p \/ Mutant = "self-approve"
    /\ WhoBound(a)
    /\ cl = a.w \/ (a.w = G /\ cl \in VGroup)
    /\ now < a.until /\ now < c.na
    /\ a.until <= Bound(a.id) \/ Mutant = "page-sets-until"
    /\ c.sn \notin pubs[acrl].rev \/ Mutant = "no-rev-check"
    /\ LogFresh(now)
    /\ CrlFresh(now)

\* A client opens a session on a carrier (replays included).
OpenSess(c, cl) ==
    /\ [c |-> c, cl |-> cl] \notin sess
    /\ Admits(c, cl)
    /\ sess' = sess \cup {[c |-> c, cl |-> cl]}
    /\ UNCHANGED <<now, reqs, live, gone, logs, alive, alogAt, appr, carr, hostile, rev, listed, pubs, acrl, qr>>

\* Time passes; the agent's timers end what expired or went stale.
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ sess' = {e \in sess : now' < e.c.a.until /\ now' < e.c.na /\ LogFresh(now') /\ CrlFresh(now')}
    /\ UNCHANGED <<reqs, live, gone, logs, alive, alogAt, appr, carr, hostile, rev, listed, pubs, acrl, qr>>

Next ==
    \/ \E k \in Keys : Enrol(k)
    \/ Remove(Phone)
    \/ Checkpoint
    \/ \E j \in 1..MaxLog : DeliverLog(j)
    \/ \E p \in Requesters, s \in S, d \in Durs, q \in {0} \cup {n \in 1..MaxQr : qr[n] # -1} :
           \E w \in WhoFor(p) : Request(p, w, s, d, q)
    \/ ShowQr
    \/ \E i \in 1..MaxReq : Intro(i)
    \/ \E k \in Keys, i, t \in 1..MaxReq :
           \E w \in IF k = Phone THEN {reqs[i].w, Other} \cup (IF reqs[i].x THEN {G} ELSE {}) ELSE {reqs[i].w},
             u \in IF k = Phone THEN {now + 1, MaxTime} ELSE {now + 1} : Approve(k, i, t, w, u)
    \/ \E a \in appr : Recarry(a)
    \/ \E a \in appr : Carry(a)
    \/ Corrupt
    \/ \E i \in 1..MaxReq : Revoke(i)
    \/ \E l \in {listed, {}} : Publish(l)
    \/ \E j \in 1..MaxPub : DeliverCrl(j)
    \/ \E c \in carr : \E cl \in ({c.a.w} \cup (IF c.a.w = G THEN VGroup ELSE {})) \ {G} : OpenSess(c, cl)
    \/ Tick

Spec == Init /\ [][Next]_vars

---------------------------------------------------------------------------
\* The root's log binds only keys people made: the enrol page handed the
\* phone's own key (the page on the customer's origin).
EnrolOwnKey == live \subseteq Enrollable

\* Every session stands on a key the root enrolled: nothing the relay or
\* the page made up chains to the root.
RootChained == \A e \in sess : e.c.a.key \in Enrollable /\ (e.c.a.key \in live \/ gone[e.c.a.key] # -1)

\* ... of a person the root named approver of the service, not the requester.
ApproverOnly == \A e \in sess : KeyOf[e.c.a.key] \in Approvers[e.c.a.s] /\ KeyOf[e.c.a.key] # reqs[e.c.a.id].p

\* ... within the scope the root delegated to the signing key.
ScopedOnly == \A e \in sess : e.c.a.s \in Scope[e.c.a.key]

\* An honest issuer carries a request once, however often the relay
\* replays its approvals (single-use request).
SingleUse == ~hostile => \A c, d \in carr : c.a.id = d.a.id => c = d

\* ... for the service the requester signed, used by the requester or, when
\* the requester asked for its vendor group, by a member of that group.
RequestedOnly == \A e \in sess :
    /\ e.c.a.s = reqs[e.c.a.id].s
    /\ e.cl = reqs[e.c.a.id].p \/ (reqs[e.c.a.id].w = G /\ e.cl \in VGroup)

\* The phone's key signs only requests its person tapped (the tap-swap).
TapIntended == \A a \in appr : a.t = a.id

\* No upgrade: a session ends by its request's own bound, however many
\* approvals, carriers or replays it has, whatever the issuer does.
RequestBound == \A e \in sess : now < Bound(e.c.a.id)

\* A removed approver's approvals admit nothing within LogLife of the
\* removal, whatever the relay withholds.
RemovedBound == \A e \in sess : gone[e.c.a.key] # -1 => now < gone[e.c.a.key] + LogLife

\* With an honest issuer, a denied or revoked request's sessions end within
\* CrlLife, whichever of approve and revoke came first. A hostile issuer
\* keeps them to RequestBound (WitnessHostileOutlives).
RevokeBound == ~hostile => \A e \in sess : rev[e.c.a.id] # -1 => now < rev[e.c.a.id] + CrlLife

\* Sharper: an honest issuer lists every serial carrying a revoked request,
\* whatever approvals or carriers of it exist (the race), and carries it
\* no more; the agent keeps no session its list names.
RevokeTakes ==
    /\ ~hostile => \A c \in carr : rev[c.a.id] # -1 => c.sn \in listed
    /\ \A e \in sess : e.c.sn \notin pubs[acrl].rev

\* Connect by QR: the phone signs a QR request only for the first request
\* that carried the nonce, ...
IntroOnce == \A a, b \in appr :
    (a.key = Phone /\ b.key = Phone /\ reqs[a.id].q # 0 /\ reqs[a.id].q = reqs[b.id].q) => a.id = b.id

\* ... that took it within QrLife of the QR's showing (15 min), ...
IntroFresh == \A a \in appr :
    (a.key = Phone /\ reqs[a.id].q # 0) => reqs[a.id].qt # -1 /\ reqs[a.id].qt < qr[reqs[a.id].q] + QrLife

\* ... and the QR is no identity: every session is a member's request.
IntroNotIdentity == \A e \in sess : reqs[e.c.a.id].p \in Members

\* Witnesses: each must be violated (the state is reachable).
WitnessOpened == sess = {}
WitnessApprovedTwice == ~\E a, b \in appr : a.id = b.id /\ a # b
WitnessRemovedOpened == ~\E e \in sess : gone[e.c.a.key] # -1
WitnessRevokedOpened == ~\E e \in sess : rev[e.c.a.id] # -1
WitnessUpgradeSigned == ~\E a \in appr : a.until > Bound(a.id) /\ a.key \in live
WitnessAttackerSigned == ~\E a \in appr : a.key \notin Enrollable
WitnessVendorOpened == ~\E e \in sess : reqs[e.c.a.id].x
WitnessGroupOpened == ~\E e \in sess : e.cl # reqs[e.c.a.id].p
WitnessTwoOpen == ~\A i \in 1..MaxReq : reqs[i] # NoReq /\ now < reqs[i].at + Open
WitnessHostileOutlives == ~\E e \in sess : rev[e.c.a.id] # -1 /\ now >= rev[e.c.a.id] + CrlLife
WitnessOutOfScopeSigned == ~\E a \in appr : a.s \notin Scope[a.key] /\ a.key \in live
WitnessRecarried == ~\E c, d \in carr : c.a = d.a /\ c # d
WitnessIntroOpened == ~\E e \in sess : reqs[e.c.a.id].q # 0
WitnessIntroReused == ~\E i, j \in 1..MaxReq : i # j /\ reqs[i].q # 0 /\ reqs[i].q = reqs[j].q
WitnessIntroLate == ~\E i \in 1..MaxReq : reqs[i].q # 0 /\ reqs[i].at >= qr[reqs[i].q] + QrLife

\* The model's people: alice approves s1 (her phone ka) and asks too (the
\* self-approval); bob's machine key kb approves nothing; the attacker's
\* kx claims alice; vic is a vendor's engineer in group g with val; carol
\* is a principal no one asked for.
MCKeyOf == [k \in Keys |-> IF k = "kb" THEN "bob" ELSE "alice"]
MCApprovers == [s \in S |-> {"alice"}]
\* alice's phone ka is delegated s1 only (Vendor.cfg has a second service).
MCScope == [k \in Keys |-> IF k = "ka" THEN {"s1"} ELSE S]
=============================================================================

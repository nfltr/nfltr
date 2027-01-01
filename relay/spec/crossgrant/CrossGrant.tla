---------------------------- MODULE CrossGrant ----------------------------
\* A vendor's engineer reaches a customer's service on a cross-organisation
\* grant (spec/crossgrant/README.md). A design:
\* no code yet (phase 2).
\*
\* The customer's root, or a person its member log names as an approver of
\* the service, signs a grant: the vendor's organisation id (the genesis id
\* of the vendor's member log, which pins the vendor's root), the vendor's
\* person or group, the customer's service, a start (nb) and an end
\* (until), when it was signed (at), and that every session is recorded.
\* The customer's serving machine (the agent) admits an engineer's key k
\* for service s when: the grant is the customer root's or an approver's of
\* s; it names s, k's organisation and k's person or one of k's groups
\* (taken from the vendor's member log, never from a certificate); the
\* vendor's log admits k (a leaf the vendor's issuer minted for a key the
\* log never added admits nothing); nb <= now < until and until - at <=
\* MaxLife; the customer's CRL it holds is fresh and does not list the
\* grant; the vendor's CRL it holds is fresh and does not list k; the
\* vendor's checkpoint it holds is fresh, and no removal of k it holds (the
\* checkpoint's entries) ends k. A session carries no byte before its open
\* record is durable on the agent; a record that cannot be written refuses
\* the session.
\*
\* The attacker owns both relays and both issuers: it signs grants with the
\* customer's issuer key and the vendor's root key is not the customer's
\* (a vendor root signing its own grant is refused), the vendor's issuer
\* mints leaves for keys of its choosing (mv), a second organisation x has
\* a member x1 with the same person name as the vendor's e1, and it
\* delivers, withholds or delays every CRL and checkpoint: it may deliver
\* only one an honest signer produced at some time t <= now (signatures are
\* spec/proverif/crossgrant.pv's). An issuer marked hostile publishes CRLs
\* that omit any revocation or removal.
\*
\* Direct grants (no issuer in the path, as inside one organisation:
\* spec/proverif/approvedirect.pv): the approval also names the
\* engineer's key (key); the engineer's own key carries it, so no issuer
\* signs anything the agent admits by. The agent admits it only for that
\* key, only when its window is within the root's cap for the service
\* (Cap), and refuses it once it holds a revoke of it signed by the root or
\* its approver (drev, carried machine to machine) or the customer's CRL
\* lists it (the hosted list, the fallback). An approval with no key
\* (key = "none") is carried by the customer's issuer as before.
\*
\* A direct grant's revoke is published where the agent always reads it:
\* nfltr access revoke names the grant's request (never the serial of a
\* carrier the issuer also signed, which the engineer's own carrier of
\* the direct grant does not present), so the customer's CRL lists every
\* grant of that request (DeliverC), and the revoke the approver signs is
\* also carried machine to machine (DeliverD). The agent checks the
\* grant's end at every open and ends a live session at that end (Tick)
\* or at the revoke it takes (DeliverC, DeliverD).
\*
\* With the issuer off (or hostile: its CRL omits the revoke), the revoke
\* the approver signs is also put in its revoke mailbox on the relay (one
\* per approver key, a broadcast that key's machine holds), which every
\* serving machine holding a grant of that approver, direct or carried by the
\* issuer, reads
\* (DeliverM). The relay stores and forwards and decides nothing: when it
\* carries the mailbox (mbup) the agent takes the revoke within the tick
\* (the read's bound B: the push, or the backstop read every 10 minutes),
\* verifies its signature to the approver and the root before it takes
\* it, cuts the grant's live sessions, refuses new ones, and keeps the
\* revoke across a restart (revokes.jsonl) until the grant's end.
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Keys,       \* client keys
    Org,        \* Org[k]: the organisation whose member log binds k
    Person,     \* Person[k]: k's person in that log
    Grp,        \* Grp[k]: k's groups in that log
    LogKeys,    \* the keys their organisation's member log admits
    VKeys,      \* the vendor's keys the vendor can remove (its log's)
    VOrgs,      \* organisation ids a grant may name
    Who,        \* persons and groups a grant may name
    Signers,    \* keys that may sign a grant (the attacker's among them)
    Choices,    \* the grants a signer may sign: [by, vorg, who, s, dnb (start - at), d (until - start)]
    Approvers,  \* Approvers[s]: who the customer's log names for s
    S,          \* the customer's services
    MaxGrants,  \* grants signed (state bound)
    MaxTime,    \* clock bound
    CrlLife,    \* a CRL's life at the agent (24 h)
    CpLife,     \* a checkpoint's life at the agent (7 days)
    MaxLife,    \* a grant's longest until - at (7 days)
    Rotates,    \* the customer's root is rotated once (CrossGrantRotate.cfg)
    LateLog,    \* the agent's log names the approver only later (CrossGrantLate.cfg)
    Cap,        \* Cap[s]: the root's cap on a direct grant's until - nb for s
    Mutant

Root == "root"          \* the customer's root

VARIABLES
    now,
    grants,     \* grants signed: [id, by, vorg, who, s, at, nb, until]
    crev,       \* crev[i]: when the customer revoked grant i, or -1
    vrem,       \* vrem[k]: when the vendor removed k from its log, or -1
    chonest,    \* the customer's issuer lists every revocation
    vhonest,    \* the vendor's issuer lists every removal
    ccrl,       \* the customer's CRL the agent holds: [at, rev]
    vcrl,       \* the vendor's CRL the agent holds: [at, rev]
    vcp,        \* when the vendor's checkpoint the agent holds was signed
    vlogd,      \* the vendor's removals the agent holds as log entries
    drev,       \* the direct revokes (root's or approver's) the agent holds: grant ids
    dtaken,     \* history: every direct revoke the agent ever took (kept across a restart)
    dfile,      \* the direct revokes on disk (revokes.jsonl, written and fsynced): what a restart reads
    dpend,      \* revokes applied in memory, their write not yet done (mutant apply-before-write only)
    mtaken,     \* history: the direct revokes it took from a revoke mailbox
    mbup,       \* the relay carries the approvers' revoke mailboxes (stores and forwards)
    sess,       \* open sessions [k, s, g, st]: st "new" (admitted), "flow" (record durable, bytes carried)
    recs,       \* durable open records [k, s, g]
    flowed,     \* history: sessions that carried a byte [k, s, g]
    cuts,       \* sessions ended in transit, their end record not yet written [k, s, g, r]: r, revoked by then
    named,      \* the log chain the agent admits from names the approvers
    rot,
    ends        \* end records written [k, s, g, r, why, t]: why "revoked" or "cut", t the tick
                \* rot below: [done: the customer rotated its root, old: the grants whose revoke
                \* the agent holds under the signature of the root before it]

vars == <<now, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, sess, recs, flowed, cuts, ends, rot, named>>

Grant == [id : 1..MaxGrants, by : Signers, vorg : VOrgs, who : Who, s : S,
          at : 0..MaxTime, nb : 0..MaxTime, until : 0..MaxTime, key : Keys \cup {"none"}]

TypeOK ==
    /\ now \in 0..MaxTime
    /\ grants \subseteq Grant
    /\ crev \in [1..MaxGrants -> -1..MaxTime]
    /\ vrem \in [VKeys -> -1..MaxTime]
    /\ chonest \in BOOLEAN /\ vhonest \in BOOLEAN
    /\ ccrl \in [at : 0..MaxTime, rev : SUBSET (1..MaxGrants)]
    /\ vcrl \in [at : 0..MaxTime, rev : SUBSET VKeys]
    /\ vcp \in 0..MaxTime
    /\ vlogd \subseteq VKeys
    /\ drev \subseteq 1..MaxGrants
    /\ dtaken \subseteq 1..MaxGrants
    /\ dfile \subseteq 1..MaxGrants
    /\ dpend \subseteq 1..MaxGrants
    /\ mtaken \subseteq 1..MaxGrants
    /\ mbup \in BOOLEAN
    /\ named \in BOOLEAN
    /\ rot.done \in BOOLEAN /\ rot.old \subseteq 1..MaxGrants
    /\ \A x \in sess : x.k \in Keys /\ x.s \in S /\ x.g \in Grant /\ x.st \in {"new", "flow"}

Init ==
    /\ now = 0
    /\ grants = {}
    /\ crev = [i \in 1..MaxGrants |-> -1]
    /\ vrem = [k \in VKeys |-> -1]
    /\ chonest \in BOOLEAN
    /\ vhonest \in BOOLEAN
    /\ ccrl = [at |-> 0, rev |-> {}]
    /\ vcrl = [at |-> 0, rev |-> {}]
    /\ vcp = 0
    /\ vlogd = {}
    /\ drev = {}
    /\ dtaken = {}
    /\ dfile = {}
    /\ dpend = {}
    /\ mtaken = {}
    /\ mbup \in BOOLEAN
    /\ sess = {}
    /\ recs = {}
    /\ flowed = {}
    /\ cuts = {}
    /\ ends = {}
    /\ rot = [done |-> FALSE, old |-> {}]
    /\ named = ~LateLog

\* What an honest signer's statement at time t names.
CRevoked(t) == {i \in 1..MaxGrants : crev[i] # -1 /\ crev[i] <= t}
VRemoved(t) == {k \in VKeys : vrem[k] # -1 /\ vrem[k] <= t}

\* The grant names k: its organisation, and its person or a group of it.
Names(g, k) ==
    /\ g.vorg = Org[k] \/ Mutant = "vorg-unpinned"
    /\ g.who = Person[k] \/ g.who \in Grp[k] \/ Mutant = "who-unchecked"

\* The customer's root, or an approver its log names for s.
CustomerSigned(g, s) ==
    \/ g.by = Root
    \/ g.by \in Approvers[s] /\ named
    \/ Mutant = "approver-any-service" /\ \E t \in S : g.by \in Approvers[t]
    \/ Mutant = "issuer-grants" /\ g.by = "ciss"
    \/ Mutant = "vendor-grants" /\ g.by = "vroot"

\* The agent's freshness: every statement it holds, by its own clock.
Fresh(t) ==
    /\ t < ccrl.at + CrlLife
    /\ t < vcrl.at + CrlLife \/ Mutant = "vcrl-no-lapse"
    /\ t < vcp + CpLife \/ Mutant = "vcp-no-lapse"

\* Mutant carried-revoke-ignored (the code before): a revoke taken directly
\* was held against a direct grant only; one the customer's issuer carried
\* (key = "none") went on until the CRL listed it.
Passed(g) == Mutant = "carried-revoke-ignored" /\ g.key = "none"

\* k and its grant still stand on what the agent holds at time t.
StandsAt(k, g, t, open) ==
    /\ t < g.until \/ Mutant = "no-end-check" \/ (open /\ Mutant = "open-no-expiry")
    /\ g.nb <= t \/ Mutant = "no-start-check"
    /\ g.id \notin ccrl.rev \/ (g.key # "none" /\ Mutant = "direct-crl-ignored")
    /\ g.id \notin drev \/ Mutant = "direct-revoke-ignored" \/ Passed(g)
    /\ (k \notin vcrl.rev /\ k \notin vlogd) \/ Mutant = "vremove-ignored"
    /\ Fresh(t)

Stands(k, g, t) == StandsAt(k, g, t, FALSE)

\* Any signer signs any grant (the attacker's keys included); an honest one
\* signs its own clock as at and a start no earlier.
Sign(c) ==
    /\ Cardinality(grants) < MaxGrants
    /\ now + c.dnb + c.d <= MaxTime
    /\ grants' = grants \cup {[id |-> Cardinality(grants) + 1, by |-> c.by, vorg |-> c.vorg, who |-> c.who, s |-> c.s,
                               at |-> now, nb |-> now + c.dnb, until |-> now + c.dnb + c.d, key |-> c.key]}
    /\ UNCHANGED <<named, rot, now, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, sess, recs, flowed, cuts, ends>>

\* The customer revokes a grant (nfltr access revoke): its issuer lists it;
\* a direct grant's revoke is also signed by the root or its approver.
CRevoke(i) ==
    /\ \E g \in grants : g.id = i
    /\ crev[i] = -1
    /\ crev' = [crev EXCEPT ![i] = now]
    /\ UNCHANGED <<named, rot, now, grants, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, sess, recs, flowed, cuts, ends>>

\* The vendor removes its engineer's key (a machine-remove or
\* person-remove in the vendor's log; its issuer lists the key).
VRemove(k) ==
    /\ vrem[k] = -1
    /\ vrem' = [vrem EXCEPT ![k] = now]
    /\ UNCHANGED <<named, rot, now, grants, crev, chonest, vhonest, ccrl, vcrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, sess, recs, flowed, cuts, ends>>

\* The agent writes the end records of the cut sessions cs, why.
EndCuts(cs, why) ==
    /\ ends' = ends \cup {[k |-> c.k, s |-> c.s, g |-> c.g, r |-> c.r, why |-> why, t |-> now] : c \in cs}
    /\ cuts' = cuts \ cs

\* The cut sessions cs that a list taken now refuses: "revoked" of one
\* revoked by its end, as the time of the list's entry says; one revoked
\* later was not ended by that, and waits on. Mutant cut-by-later-revoke
\* (the code before): any refusal within the settle bound was the reason,
\* so a command its user interrupted, its machine removed a moment later,
\* read "revoked".
EndRefused(cs) == EndCuts({c \in cs : c.r \/ Mutant = "cut-by-later-revoke"}, "revoked")

\* A relay hands the agent the customer's CRL of time t, newer than the one
\* it holds; a hostile issuer's omits any revocation. Sessions it ends end.
\* Mutant revoke-undelivered (the code before): a direct grant's revoke
\* named its issuer-signed carrier's serial, so an honest issuer's CRL
\* listed a serial the direct grant does not present, and only DeliverD
\* (a session from the revoking machine) could carry it. Mutant
\* direct-live-kept: the CRL or the revoke (DeliverD) refuses a direct
\* grant's new sessions only.
Listed(t) == IF Mutant = "revoke-undelivered" THEN {i \in CRevoked(t) : \A g \in grants : g.id = i => g.key = "none"}
             ELSE CRevoked(t)
\* Newer(h, t, r): a list of tick t that lists r is newer than the held h:
\* the issuer signs one at every revoke, so a later one of the same tick
\* lists more.
Newer(h, t, r) == h.at < t \/ (h.at = t /\ h.rev \subseteq r /\ h.rev # r)
DeliverC(t, r) ==
    /\ t <= now /\ Newer(ccrl, t, r)
    /\ IF chonest THEN r = Listed(t) ELSE r \subseteq Listed(t)
    /\ ccrl' = [at |-> t, rev |-> r]
    /\ sess' = IF Mutant = "revoke-refuses-only" THEN sess
               ELSE {x \in sess : x.g.id \notin r \/ (x.g.key # "none" /\ Mutant = "direct-live-kept")}
    /\ EndRefused({c \in cuts : c.g.id \in r})
    /\ UNCHANGED <<named, rot, now, grants, crev, vrem, chonest, vhonest, vcrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, recs, flowed>>

\* ... the vendor's CRL of time t. Mutant vendor-news-ignored (the code
\* before): a newer list, log or checkpoint of the vendor's refused new
\* sessions, and the open ones went on until something else had them
\* checked again.
DeliverV(t, r) ==
    /\ t <= now /\ Newer(vcrl, t, r)
    /\ IF vhonest THEN r = VRemoved(t) ELSE r \subseteq VRemoved(t)
    /\ vcrl' = [at |-> t, rev |-> r]
    /\ sess' = IF Mutant \in {"revoke-refuses-only", "vendor-news-ignored"} THEN sess ELSE {x \in sess : x.k \notin r}
    /\ EndRefused({c \in cuts : c.k \in r})
    /\ UNCHANGED <<named, rot, now, grants, crev, vrem, chonest, vhonest, ccrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, recs, flowed>>

\* A machine of the customer carries the root's or the approver's revoke of
\* direct grant i to the agent (the head exchange; relays may withhold it).
\* KeepRevokes (client/orgid/direct.go) writes and fsyncs the revoke to
\* revokes.jsonl first and applies it after: a crash between the two
\* leaves it on disk, and a failed write applies nothing and is returned
\* to the caller (a stutter here; the revoke comes again on the next
\* exchange or mailbox read). Mutant apply-before-write (the code before):
\* the revoke applies in memory first and its write follows (Persist), so
\* a restart in between loses it. Mutant write-error-ignored (the code
\* before): a failed write is ignored and the revoke applies anyway.
\* An approver the agent knows only from a peer's log lines (~named)
\* approves nothing yet, but its revoke is kept as any other (client/orgid
\* revokebound.go): it can only refuse, and the log may name the approver
\* before the revoke is handed again. Mutant unnamed-dropped: the agent
\* drops it until its log names the signer.
Dropped(i) == Mutant = "unnamed-dropped" /\ ~named /\ \E g \in grants : g.id = i /\ g.by # Root
TakeD(i) ==
  IF Dropped(i) THEN /\ dtaken' = dtaken \cup {i}
                     /\ UNCHANGED <<drev, dfile, dpend, sess, cuts, ends>>
  ELSE
    /\ i \notin drev
    /\ \/ /\ Mutant # "apply-before-write"
          /\ dfile' = dfile \cup {i}
          /\ dpend' = dpend
       \/ /\ Mutant = "apply-before-write"
          /\ dfile' = dfile
          /\ dpend' = dpend \cup {i}
       \/ /\ Mutant = "write-error-ignored"
          /\ dfile' = dfile
          /\ dpend' = dpend
    /\ drev' = drev \cup {i}
    /\ dtaken' = dtaken \cup {i}
    /\ sess' = IF Mutant \in {"revoke-refuses-only", "direct-live-kept"} THEN sess ELSE {x \in sess : x.g.id # i \/ Passed(x.g)}
    /\ UNCHANGED <<cuts, ends>> \* a revoke sent directly says no time: a cut session waits for the list
\* (The signer matters only across a rotation: by the root, byRoot, or by
\* the approver.)
DeliverD(i, byRoot) ==
    /\ crev[i] # -1
    /\ byRoot => Rotates
    /\ TakeD(i)
    /\ rot' = IF byRoot /\ ~rot.done THEN [rot EXCEPT !.old = @ \cup {i}] ELSE rot
    /\ UNCHANGED <<named, now, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, mtaken, mbup, recs, flowed>>

\* The grants whose revoke the agent reads in a mailbox: every direct one,
\* and one the customer's issuer carried that an approver signed (the root
\* has no mailbox). Mutant carried-mailbox-unread (the code before): it
\* followed the approvers of direct grants only.
Followed(g) == g.key # "none" \/ (g.by \in UNION {Approvers[s] : s \in S} /\ Mutant # "carried-mailbox-unread")

\* The revokes published to the approvers' revoke mailboxes: nfltr access
\* revoke puts the approver's signed revoke in its mailbox, however the
\* grant is carried (the command fails, and says so, when the relay takes
\* none: then nothing was published).
Published == {g.id : g \in {h \in grants : Followed(h) /\ crev[h.id] # -1}}

\* The agent reads the revoke of grant i from its approver's revoke
\* mailbox, which the relay carries (mbup). It takes only a revoke signed
\* by the grant's approver (or the root) under the root (client/orgid
\* TakeGrantRevoke); mutant revoke-sig-unchecked: it takes a revoke the
\* relay or another member put in the mailbox for any grant. Mutant
\* mailbox-unread: the agent reads no revoke mailbox (the code before).
DeliverM(i) ==
    /\ mbup
    /\ Mutant # "mailbox-unread"
    /\ i \in Published \/ (Mutant = "revoke-sig-unchecked" /\ \E g \in grants : g.id = i)
    /\ TakeD(i)
    /\ mtaken' = mtaken \cup {i}
    /\ UNCHANGED <<named, rot, now, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, mbup, recs, flowed>>

\* The customer rotates its root (the recovery key's): the agent pins the
\* new one. An approver's grant stands on (the log still names it), so a
\* revoke of it the root before signed must. (A root's own grant before is
\* refused in the code; here it may still open, which only adds states.)
Rotate ==
    /\ Rotates /\ ~rot.done
    /\ rot' = [rot EXCEPT !.done = TRUE]
    /\ UNCHANGED <<named, now, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, sess, recs, flowed, cuts, ends>>

\* The sequencer's channel (or a checkpoint) brings the entries that name
\* the approvers: the agent's chain has them from now (MemberLog.tla).
\* No parameter and once: CrossGrantLate.cfg only.
NameApprover ==
    /\ ~named
    /\ named' = TRUE
    /\ UNCHANGED <<rot, now, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, sess, recs, flowed, cuts, ends>>

\* The agent's process restarts: its sessions end; it keeps the revokes it
\* took (revokes.jsonl, read at start: each was checked when it was taken,
\* against the root of then). Mutant revoke-lost-on-restart: it keeps them
\* in memory only; revoke-rechecked-on-restart (the code before): it
\* checks each again, against the root it pins now, and skips the root's
\* own from before a rotation.
Restart ==
    /\ sess' = {}
    /\ drev' = CASE Mutant = "revoke-lost-on-restart" -> {}
                 [] Mutant = "revoke-rechecked-on-restart" /\ rot.done -> dfile \ rot.old
                 [] OTHER -> dfile
    /\ dpend' = {}
    /\ UNCHANGED <<named, rot, now, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, dtaken, dfile, mtaken, mbup, recs, flowed, cuts, ends>>

\* Mutant apply-before-write: the write of a revoke applied in memory
\* (no parameter: -coverage names it, scripts/spec-crossgrant.sh covskip).
Persist ==
    /\ \E i \in dpend : dfile' = dfile \cup {i} /\ dpend' = dpend \ {i}
    /\ UNCHANGED <<named, rot, now, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, drev, dtaken, mtaken, mbup, sess, recs, flowed, cuts, ends>>

\* ... the vendor's checkpoint the vendor's root or admin signed at t, with
\* the log entries up to the head it names (the agent takes a checkpoint
\* only when it holds that head: MemberLog.tla CpTakes): every removal of
\* the vendor's log at t.
DeliverVCp(t) ==
    /\ vcp < t /\ t <= now
    /\ vcp' = t
    /\ vlogd' = vlogd \cup VRemoved(t)
    /\ sess' = IF Mutant \in {"revoke-refuses-only", "vendor-news-ignored"} THEN sess ELSE {x \in sess : x.k \notin vlogd'}
    /\ UNCHANGED <<named, rot, now, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, drev, dtaken, dfile, dpend, mtaken, mbup, recs, flowed, cuts, ends>> \* nor does the log: as TakeD

\* A client proves key k inside the session's TLS and presents grant g (any
\* the relays carried) for service s (client/orgid: phase 2).
Open(k, s, g) ==
    /\ k \in LogKeys \/ Mutant = "issuer-leaf-admits"
    /\ CustomerSigned(g, s)
    /\ g.s = s \/ Mutant = "any-service"
    /\ Names(g, k)
    /\ g.until - g.at <= MaxLife \/ Mutant = "no-life-cap"
    /\ g.key \in {"none", k} \/ Mutant = "direct-any-key"
    /\ g.key = "none" \/ g.until - g.nb <= Cap[s] \/ Mutant = "direct-no-cap"
    /\ StandsAt(k, g, now, TRUE)
    /\ ~\E x \in sess : x.k = k /\ x.s = s /\ x.g = g
    /\ sess' = sess \cup {[k |-> k, s |-> s, g |-> g, st |-> "new"]}
    /\ UNCHANGED <<named, rot, now, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, recs, flowed, cuts, ends>>

Key(x) == [k |-> x.k, s |-> x.s, g |-> x.g]

\* The first byte, once the agent's open record is written and synced
\* (orgaudit; phase 2 makes the write a condition of the session).
Flow(x) ==
    /\ x.st = "new"
    /\ recs' = IF Mutant = "flow-before-record" THEN recs ELSE recs \cup {Key(x)}
    /\ sess' = (sess \ {x}) \cup {[x EXCEPT !.st = "flow"]}
    /\ flowed' = flowed \cup {Key(x)}
    /\ UNCHANGED <<named, rot, now, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, cuts, ends>>

\* The write fails (a full disk, a read-only log): the session is refused,
\* not carried unrecorded.
RecordFails(x) ==
    /\ x.st = "new"
    /\ sess' = IF Mutant = "record-fail-open" THEN (sess \ {x}) \cup {[x EXCEPT !.st = "flow"]}
               ELSE sess \ {x}
    /\ flowed' = IF Mutant = "record-fail-open" THEN flowed \cup {Key(x)} ELSE flowed
    /\ UNCHANGED <<named, rot, now, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, recs, cuts, ends>>

\* A carried session ends in transit (no close_notify reaches the agent),
\* at any time: a relay cuts it on a status it took before the agent (a
\* session from another relay account, whose relay ends it on the
\* customer's new status, as the relay server does), or its client's
\* program was interrupted, or its connection was lost. The agent cannot
\* tell these apart, and writes its end record once a list it takes says
\* that the client was revoked by then (DeliverC, DeliverV: "revoked"), or
\* the bound (client/agent cutSettle, 30 s, the machines' push bound; well
\* inside a tick) passes ("cut": not known why, Tick). Mutant close-at-cut
\* (the code before that): the record written at the cut, so a revoke the
\* relay acted on first was not told.
CutOf(x) == [k |-> x.k, s |-> x.s, g |-> x.g, r |-> crev[x.g.id] # -1 \/ (x.k \in VKeys /\ vrem[x.k] # -1)]
RelayCut(x) ==
    /\ x.st = "flow"
    /\ sess' = sess \ {x}
    /\ IF Mutant = "close-at-cut"
       THEN /\ ends' = ends \cup {CutOf(x) @@ [why |-> "cut", t |-> now]}
            /\ UNCHANGED cuts
       ELSE /\ cuts' = cuts \cup {CutOf(x)}
            /\ UNCHANGED ends
    /\ UNCHANGED <<named, rot, now, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, recs, flowed>>

\* (A client's own close only removes a session: every property holds of
\* each open session alone, so it is left out.)

\* Time passes; the agent's timer ends every session that no longer stands
\* (the grant's end, a CRL or checkpoint lapsing).
\* While the relay carries the revoke mailboxes, the agent's read takes
\* every published revoke within the tick it was published (B).
Tick ==
    /\ now < MaxTime
    /\ mbup /\ Mutant # "mailbox-unread" => Published \subseteq drev
    /\ now' = now + 1
    /\ sess' = IF Mutant = "expiry-refuses-only" THEN sess
               ELSE {x \in sess : Stands(x.k, x.g, now')}
    /\ EndCuts(cuts, "cut") \* the settle bound passed: no list said why
    /\ UNCHANGED <<named, rot, grants, crev, vrem, chonest, vhonest, ccrl, vcrl, vcp, vlogd, drev, dtaken, dfile, dpend, mtaken, mbup, recs, flowed>>

Next ==
    \/ \E c \in Choices : Sign(c)
    \/ \E i \in 1..MaxGrants : CRevoke(i)
    \/ \E k \in VKeys : VRemove(k)
    \/ \E t \in 1..now, r \in SUBSET (1..MaxGrants) : DeliverC(t, r)
    \/ \E t \in 1..now, r \in SUBSET VKeys : DeliverV(t, r)
    \/ \E t \in 1..now : DeliverVCp(t)
    \/ \E i \in 1..MaxGrants : (\E byRoot \in BOOLEAN : DeliverD(i, byRoot)) \/ DeliverM(i)
    \/ Restart \/ Rotate \/ NameApprover
    \/ Persist
    \/ \E k \in Keys, s \in S, g \in grants : Open(k, s, g)
    \/ \E x \in sess : Flow(x) \/ RecordFails(x) \/ RelayCut(x)
    \/ Tick

Spec == Init /\ [][Next]_vars

\* Fair: time passes, and the agent reads the revoke mailboxes the relay
\* carries (the safety properties assume none of this).
LiveSpec == Spec /\ WF_vars(Tick) /\ \A i \in 1..MaxGrants : WF_vars(DeliverM(i))

---------------------------------------------------------------------------
\* No session outside its grant's window.
InWindow == \A x \in sess : x.g.nb <= now /\ now < x.g.until

\* No session without the customer's signature: its root or an approver
\* its log names for that service.
CustomerOnly == \A x \in sess : x.g.by = Root \/ x.g.by \in Approvers[x.s]

\* Every session is a key the grant names: its service, the vendor's
\* organisation, the person or a group, as the key's own log says.
NamedOnly == \A x \in sess : x.g.s = x.s /\ x.g.vorg = Org[x.k] /\ (x.g.who = Person[x.k] \/ x.g.who \in Grp[x.k])

\* The vendor's issuer admits no one: every session's key is in its log.
LogOnly == \A x \in sess : x.k \in LogKeys

\* A key the vendor removed has no session 7 days (CpLife) on, whatever
\* the relays and the vendor's issuer withhold; 24 h (CrlLife) on when the
\* vendor's issuer lists it, whatever the relays withhold.
VRemoveBound == \A x \in sess : x.k \in VKeys /\ vrem[x.k] # -1 => now < vrem[x.k] + CpLife
VRemoveCrlBound == \A x \in sess : x.k \in VKeys /\ vrem[x.k] # -1 /\ vhonest => now < vrem[x.k] + CrlLife

\* A grant the customer revoked has no session 24 h on when its issuer
\* lists it, whatever the relays withhold; MaxLife on whatever both do.
CRevokeCrlBound == \A x \in sess : crev[x.g.id] # -1 /\ chonest => now < crev[x.g.id] + CrlLife
\* A direct grant's revoke, once published (the issuer honest), leaves no
\* session of it CrlLife on: no new one is admitted and every live one ends.
DirectRevokeBound == \A x \in sess : x.g.key # "none" /\ crev[x.g.id] # -1 /\ chonest => now < crev[x.g.id] + CrlLife
\* No session of a direct grant is admitted at or after its end.
DirectExpiredNone == \A x \in sess : x.g.key # "none" => now < x.g.until
\* With the issuer off or hostile (its CRL omits the revoke), a grant's
\* revoke, once published to its approver's mailbox, leaves no session of
\* it past the tick it was published in while the relay carries the mailbox
\* (bound B): a direct grant's, and an approver's that the issuer carried.
MailRevokeBound == \A x \in sess : (x.g.key # "none" \/ x.g.by \in UNION {Approvers[s] : s \in S}) /\ crev[x.g.id] # -1 /\ mbup => now <= crev[x.g.id]
\* A direct revoke handed to the agent refuses its grant for good: no
\* session of it after the agent restarts, nor once its log names an
\* approver whose revoke came first.
RevokeKept == \A x \in sess : x.g.id \notin dtaken
\* The agent takes a direct revoke only when the customer revoked the
\* grant (its approver's or the root's signature).
RevokeSigned == \A i \in dtaken : crev[i] # -1
CRevokeBound == \A x \in sess : crev[x.g.id] # -1 => now < crev[x.g.id] + MaxLife

\* Seconds when delivered: no open session is one that a revocation,
\* removal or checkpoint the agent holds refuses.
HeldCuts == \A x \in sess : x.g.id \notin ccrl.rev /\ x.k \notin vcrl.rev /\ x.k \notin vlogd /\ x.g.id \notin drev

\* A direct grant admits only the key it names (another machine of the same
\* person included), and only within the root's cap for its service.
DirectKeyOnly == \A x \in sess : x.g.key \in {"none", x.k}
CapOnly == \A x \in sess : x.g.key # "none" => x.g.until - x.g.nb <= Cap[x.s]

\* No byte before the session's record is durable on the agent.
Recorded == flowed \subseteq recs

\* An end record says how the session ended: none written within the settle
\* bound (this tick) says "cut" of a session revoked by its end that a list
\* the agent holds refuses, whoever cut the transport first.
RevokeTold == \A e \in ends : e.why = "cut" /\ e.t = now /\ e.r =>
    e.g.id \notin ccrl.rev /\ e.k \notin vcrl.rev
\* None says "revoked" of a session that ended before the revocation: why
\* it ended is not known, and is recorded so.
CutKnown == \A e \in ends : e.why = "revoked" => e.r

\* Every session ends (the agent's timer, not the client).
SessionsEnd == <>[](sess = {})

\* Witnesses: each must be violated (the state is reachable).
WitnessFlowed == flowed = {}
WitnessGroup == ~\E x \in sess : x.st = "flow" /\ x.g.who \in Grp[x.k] /\ x.g.who # Person[x.k]
WitnessScheduled == ~\E x \in sess : x.g.nb > x.g.at
WitnessRemovedCut == ~\E k \in VKeys : vrem[k] # -1 /\ k \in vlogd /\ \E f \in flowed : f.k = k
WitnessRevokedCut == ~\E f \in flowed : crev[f.g.id] # -1 /\ f.g.id \in ccrl.rev
WitnessHostileVendor == ~(~vhonest /\ \E k \in VKeys : vrem[k] # -1 /\ k \notin vcrl.rev /\ \E f \in flowed : f.k = k /\ now >= vrem[k] + CrlLife)
WitnessCutRevoked == ~\E e \in ends : e.why = "revoked"
WitnessCutUnknown == ~\E e \in ends : e.why = "cut" /\ ~e.r /\ e.g.id \in ccrl.rev
WitnessRefusedRecord == ~\E x \in sess : x.st = "new" /\ now > 0
WitnessDirect == ~\E f \in flowed : f.g.key # "none"
WitnessDirectCut == ~\E f \in flowed : f.g.id \in drev /\ f.g.id \notin ccrl.rev
WitnessMailboxCut == ~(mbup /\ ~chonest /\ \E f \in flowed : f.g.id \in mtaken /\ f.g.id \notin ccrl.rev /\ now > crev[f.g.id])
\* CrossGrantRotate.cfg: a restart after the rotation kept a revoke the
\* root before it signed, of a grant that has not ended.
WitnessRotatedKept == ~(rot.done /\ sess = {} /\ \E f \in flowed : f.g.id \in rot.old \cap drev /\ now < f.g.until)
\* CrossGrantLate.cfg: the revoke came before the log named its signer, and
\* the grant has not ended now that it does.
WitnessNamedAfterRevoke == ~(named /\ \E g \in grants : g.by # Root /\ g.id \in drev /\ now < g.until /\ now = crev[g.id])
\* A session on a grant the issuer carried, ended by a revoke taken directly
\* that no CRL it holds lists.
WitnessCarriedCut == ~\E f \in flowed : f.g.key = "none" /\ f.g.id \in drev /\ f.g.id \notin ccrl.rev
WitnessRestartKept == ~\E f \in flowed : f.g.id \in dtaken /\ sess = {} /\ now > crev[f.g.id]

\* The model's organisations: v (the vendor) and x (another); e1 is p1 of
\* v, e2 is p2 of v in group g1, x1 is p1 of x in g1, mv a key the vendor's
\* issuer minted that v's log never added.
MCOrg == [k \in Keys |-> IF k = "x1" THEN "x" ELSE "v"]
MCPerson == [k \in Keys |-> IF k = "e2" THEN "p2" ELSE "p1"]
MCGrp == [k \in Keys |-> IF k = "e1" THEN {} ELSE {"g1"}]
MCApprovers == [s \in S |-> IF s = "s1" THEN {"appr"} ELSE {}]
MCCap == [s \in S |-> IF s = "s1" THEN 1 ELSE 2]

\* One grant of each kind a mutant needs: the approver's for p1 and for g1
\* (s1), the root's scheduled one (s2, starting a tick later), one too long
\* (3 > MaxLife), the approver's for a service it does not approve, the
\* customer's issuer's and the vendor's root's. Any key may present any of
\* them for any service (vorg-unpinned: x1, who-unchecked: e2 on p1's).
\* GD: direct grants: the approver's for e1's key, one past s1's cap, the
\* root's for s2 (cap 2), which outlives a CRL's life, and p1's naming e2's
\* key (direct-any-key: e1 presents it).
G(by, w, s, dnb, d) == [by |-> by, vorg |-> "v", who |-> w, s |-> s, dnb |-> dnb, d |-> d, key |-> "none"]
GD(by, s, d, k) == [by |-> by, vorg |-> "v", who |-> "p1", s |-> s, dnb |-> 0, d |-> d, key |-> k]
MCRotateChoices == {GD("appr", "s1", 1, "e1"), GD("root", "s2", 2, "e1")}
MCLateChoices == {GD("appr", "s1", 1, "e1")}
MCLiveChoices == {G("appr", "p1", "s1", 0, 1), G("appr", "g1", "s1", 0, 2), GD("appr", "s1", 1, "e1")}
MCChoices == {G("appr", "p1", "s1", 0, 1), G("appr", "g1", "s1", 0, 2), G("root", "p1", "s2", 1, 1),
              G("appr", "p1", "s1", 0, 3), G("appr", "p1", "s2", 0, 1), G("ciss", "p1", "s1", 0, 1),
              G("vroot", "p1", "s1", 0, 1), GD("appr", "s1", 1, "e1"), GD("appr", "s1", 2, "e1"), GD("root", "s2", 2, "e1"),
              GD("appr", "s1", 1, "e2")}
=============================================================================

--------------------------- MODULE RelayRestored ---------------------------
(* The issuer's publishing against a relay restored from an older copy
   (spec/README.md "RelayRestored.tla").
   Prior art: the monotonic-writes session guarantee (Terry et al., PDIS
   1994), and a log's end offset compared with the last offset acknowledged
   to its writer (Kafka KIP-101: a restored leader's log end is behind).

   The issuer publishes the member log, then the list of what is revoked
   (the CRL), each the one message of its mailbox, and answers requests in
   a third; the relay numbers every append of a mailbox (seq). The issuer
   puts again only what it believes the relay does not hold (held). The
   relay's store is copied (Copy) and later put back (Restore): every
   mailbox is as it was then, its numbers too. The issuer may see a read
   fail meanwhile (lost) or not (it slept, or the switch was quick).

   A round is: Check (does the relay hold less than it acknowledged? then
   nothing is believed held, and the requests are read from the start), the
   puts, End; then the requests are read (Answer).

   What this module checks: after a round begun since the restore
   - every mailbox holds the newest the issuer ever put there (NewestHeld):
     a machine that asks is given no older list;
   - no waiting request is behind the issuer's cursor (RequestsRead): a
     revoke posted to the restored relay is read.

   The hosted signer (Orgs: the organisations it dates lists for, whose own
   issuers may be off for good). It keeps the list it dated last (stamp),
   copied and put back with the rest, and dates the newest it holds as
   today's when asked: that one, or the relay's copy, which any machine of
   the account puts, an older one too. Nothing it holds says that a newer
   list was dated. So a restore leaves a mark, the time of the restore, and
   while it stands a list is dated only when it was signed after it, or the
   organisation's root signed its members after it (Marked). The mark is
   never taken away: what frees an organisation is what it signed, so one
   frees no other, and a restart changes nothing.
   - a list older than the newest at the restore is dated as today's only
     under what the root signed since (OldNotRedated);
   - only a restore leaves the mark (MarkOnlyByRestore).
   A member refuses a list dated a day ago (HostedRemove.tla), so it is
   refused a day after the copy's own date, not at the restore.

   Abstracted: the content (a version), signatures, the relay's copies in
   memory (lost at any restart: put again by the same step), a relay that
   lies (members hold its lists to their floors, Enrol.tla).

   Code: relay org/orgenrol/issuer.go (relayOlder, forget, append,
   maintain, Run); the relay server's org_hosted.go (stamp, restoredAt).
   Mutants status-only and unmarked are the code before. *)
EXTENDS Naturals, FiniteSets

CONSTANTS MaxVer, MaxReq, Orgs, MaxList, Mutant

VARIABLES
    ver,      \* box -> the issuer's newest version (its own files)
    box,      \* box -> [v, seq]: what the relay holds, the number it gave
    held,     \* box -> [v, seq]: what the issuer believes that is
    newest,   \* box -> the newest version it ever put
    reqs,     \* the requests waiting: their numbers
    reqSeq,   \* the drop box's last number
    cursor,   \* the issuer's place in it
    posted,   \* how many were posted
    copy,     \* the copy of the store
    copied, restored, lost,
    pc,       \* "check", "put", "read"
    since,    \* this round began after the restore
    fresh,    \* such a round ended
    \* The hosted signer, by organisation.
    list,     \* the newest list its issuer signed
    rc,       \* the relay's copy of one, in memory (0: none)
    stamp,    \* [v, new]: the list dated last; new: dated since the restore
    stampCopy, \* stamp as copied
    before,   \* the newest list signed before the restore
    root,     \* its root signed its members since the restore
    mark      \* the restore's mark

issuer == <<ver, box, held, newest, reqs, reqSeq, cursor, posted, copy, lost, pc, since, fresh>>
hosted == <<list, rc, stamp, stampCopy, before, root, mark>>
vars == <<issuer, copied, restored, hosted>>

Published == {"log", "crl"}
Boxes == Published \cup {"answers"}
None == [v |-> 0, seq |-> 0]
Max(a, b) == IF a > b THEN a ELSE b

TypeOK ==
    /\ ver \in [Published -> 1..MaxVer]
    /\ newest \in [Published -> 0..MaxVer]
    /\ cursor \in 0..MaxReq /\ reqSeq \in 0..MaxReq
    /\ reqs \subseteq 1..MaxReq /\ posted \in 0..MaxReq
    /\ copied \in BOOLEAN /\ restored \in BOOLEAN /\ lost \in BOOLEAN
    /\ since \in BOOLEAN /\ fresh \in BOOLEAN
    /\ pc \in {"check", "put", "read"}
    /\ list \in [Orgs -> 1..MaxList] /\ rc \in [Orgs -> 0..MaxList]
    /\ stamp \in [Orgs -> [v : 0..MaxList, new : BOOLEAN]]
    /\ stampCopy \in [Orgs -> [v : 0..MaxList, new : BOOLEAN]]
    /\ before \in [Orgs -> 0..MaxList] /\ root \in [Orgs -> BOOLEAN] /\ mark \in BOOLEAN

Init ==
    /\ ver = [b \in Published |-> 1]
    /\ box = [b \in Boxes |-> None]
    /\ held = [b \in Boxes |-> None]
    /\ newest = [b \in Published |-> 0]
    /\ reqs = {} /\ reqSeq = 0 /\ cursor = 0 /\ posted = 0
    /\ copy = [box |-> [b \in Boxes |-> None], reqs |-> {}, reqSeq |-> 0]
    /\ copied = FALSE /\ restored = FALSE /\ lost = FALSE
    /\ pc = "check" /\ since = TRUE /\ fresh = FALSE
    /\ list = [o \in Orgs |-> 1] /\ rc = [o \in Orgs |-> 0]
    /\ stamp = [o \in Orgs |-> [v |-> 0, new |-> FALSE]] /\ stampCopy = stamp
    /\ before = [o \in Orgs |-> 0] /\ root = [o \in Orgs |-> FALSE] /\ mark = FALSE

\* The issuer's log or CRL changes (a revoke, an hourly re-sign).
Change(b) ==
    /\ ver[b] < MaxVer
    /\ ver' = [ver EXCEPT ![b] = @ + 1]
    /\ UNCHANGED <<box, held, newest, reqs, reqSeq, cursor, posted, copy, copied, restored, lost, pc, since, fresh, hosted>>

\* A member posts a request (nfltr access revoke).
Post ==
    /\ posted < MaxReq
    /\ posted' = posted + 1 /\ reqSeq' = reqSeq + 1 /\ reqs' = reqs \cup {reqSeq + 1}
    /\ UNCHANGED <<ver, box, held, newest, cursor, copy, copied, restored, lost, pc, since, fresh, hosted>>

Copy ==
    /\ ~copied
    /\ copied' = TRUE
    /\ copy' = [box |-> box, reqs |-> reqs, reqSeq |-> reqSeq]
    /\ stampCopy' = stamp
    /\ UNCHANGED <<ver, box, held, newest, reqs, reqSeq, cursor, posted, restored, lost, pc, since, fresh, list, rc, stamp, before, root, mark>>

\* The copy put back; seen: a read of the issuer's failed meanwhile.
Restore(seen) ==
    /\ copied /\ ~restored
    /\ restored' = TRUE
    /\ box' = copy.box /\ reqs' = copy.reqs /\ reqSeq' = copy.reqSeq
    /\ lost' = seen
    /\ stamp' = [o \in Orgs |-> [stampCopy[o] EXCEPT !.new = FALSE]]
    /\ rc' = [o \in Orgs |-> 0]
    /\ before' = list /\ root' = [o \in Orgs |-> FALSE]
    /\ mark' = (Mutant # "unmarked")
    /\ since' = FALSE /\ fresh' = FALSE
    /\ UNCHANGED <<ver, held, newest, cursor, posted, copy, copied, pc, list, stampCopy>>

\* relayOlder: a mailbox's last number is below one the relay gave the
\* issuer. one-box: the CRL's alone (a log published after the copy, the CRL
\* unchanged since). published-only: the answers' is not compared (a request
\* that changed nothing published).
Watched ==
    CASE Mutant = "one-box" -> {"crl"}
      [] Mutant = "published-only" -> Published
      [] OTHER -> Boxes
Older == \E b \in Watched : box[b].seq < held[b].seq
Forgets ==
    CASE Mutant = "status-only" -> FALSE
      [] Mutant = "loss-only" -> lost
      [] OTHER -> lost \/ Older
Check ==
    /\ pc = "check"
    /\ pc' = "put" /\ since' = TRUE /\ lost' = FALSE
    /\ IF Forgets
       THEN /\ held' = [b \in Boxes |-> None]
            /\ cursor' = IF Mutant = "keep-cursor" THEN cursor ELSE 0
       ELSE UNCHANGED <<held, cursor>>
    /\ UNCHANGED <<ver, box, newest, reqs, reqSeq, posted, copy, copied, restored, fresh, hosted>>

Put(b) ==
    /\ pc = "put" /\ held[b].v # ver[b]
    /\ b = "crl" => held["log"].v = ver["log"]
    /\ box' = [box EXCEPT ![b] = [v |-> ver[b], seq |-> @.seq + 1]]
    /\ held' = [held EXCEPT ![b] = [v |-> ver[b], seq |-> box[b].seq + 1]]
    /\ newest' = [newest EXCEPT ![b] = ver[b]]
    /\ UNCHANGED <<ver, reqs, reqSeq, cursor, posted, copy, copied, restored, lost, pc, since, fresh, hosted>>

End ==
    /\ pc = "put" /\ \A b \in Published : held[b].v = ver[b]
    /\ pc' = "read" /\ fresh' = since
    /\ UNCHANGED <<ver, box, held, newest, reqs, reqSeq, cursor, posted, copy, copied, restored, lost, since, hosted>>

\* The oldest request past the cursor, answered and acknowledged.
Answer ==
    /\ pc = "read"
    /\ LET past == {r \in reqs : r > cursor} IN
       /\ past # {}
       /\ LET r == CHOOSE x \in past : \A y \in past : x <= y IN
          /\ cursor' = r
          /\ reqs' = {x \in reqs : x > r}
          /\ box' = [box EXCEPT !["answers"].seq = @ + 1]
          /\ held' = [held EXCEPT !["answers"].seq = Max(@, box["answers"].seq + 1)]
    /\ UNCHANGED <<ver, newest, reqSeq, posted, copy, copied, restored, lost, pc, since, fresh, hosted>>

Again ==
    /\ pc = "read" /\ pc' = "check"
    /\ UNCHANGED <<ver, box, held, newest, reqs, reqSeq, cursor, posted, copy, copied, restored, lost, since, fresh, hosted>>

\* An organisation's issuer, on, signs its next list (a removal, an hourly
\* one). Its put is PutList's: the relay cannot tell it from a machine's.
SignList(o) ==
    /\ list[o] < MaxList
    /\ list' = [list EXCEPT ![o] = @ + 1]
    /\ UNCHANGED <<issuer, copied, restored, rc, stamp, stampCopy, before, root, mark>>

PutList(o, v) ==
    /\ v <= list[o] /\ rc[o] # v
    /\ rc' = [rc EXCEPT ![o] = v]
    /\ mark' = (mark /\ Mutant # "put-clears")
    /\ UNCHANGED <<issuer, copied, restored, list, stamp, stampCopy, before, root>>

\* The root signs the members of now: whoever the issuer removed is not
\* among them. One it signed before the restore says nothing (its date).
RootSign(o) ==
    /\ restored /\ ~root[o]
    /\ root' = [root EXCEPT ![o] = TRUE]
    /\ UNCHANGED <<issuer, copied, restored, list, rc, stamp, stampCopy, before, mark>>

Newest(o) == Max(rc[o], stamp[o].v)
Free(o) == Newest(o) > before[o] \/ root[o]
Marked(o) ==
    /\ mark
    /\ IF Mutant = "other-clears" THEN \A p \in Orgs : ~Free(p) ELSE ~Free(o)
\* The newest list held, dated today; Marked: it keeps the date it has.
Stamp(o) ==
    /\ Newest(o) > 0 /\ ~Marked(o)
    /\ stamp' = [stamp EXCEPT ![o] = [v |-> Newest(o), new |-> restored]]
    /\ UNCHANGED <<issuer, copied, restored, list, rc, stampCopy, before, root, mark>>

\* The server starts again: an update, a canary's rollback, a crash.
Restart ==
    /\ Orgs # {}
    /\ rc' = [o \in Orgs |-> 0]
    /\ mark' = CASE Mutant = "restart-clears" -> FALSE
                 [] Mutant = "restart-marks" -> TRUE
                 [] OTHER -> mark
    /\ UNCHANGED <<issuer, copied, restored, list, stamp, stampCopy, before, root>>

Next ==
    \/ Orgs = {} /\ \E b \in Published : Change(b) \/ Put(b)
    \/ Orgs = {} /\ (Post \/ Check \/ End \/ Answer \/ Again)
    \/ Copy \/ \E seen \in BOOLEAN : Restore(seen)
    \/ \E o \in Orgs : SignList(o) \/ RootSign(o) \/ Stamp(o) \/ \E v \in 1..MaxList : PutList(o, v)
    \/ Restart

Spec == Init /\ [][Next]_vars

NewestHeld == fresh => \A b \in Published : box[b].v >= newest[b]
RequestsRead == fresh => \A r \in reqs : r > cursor
OldNotRedated == \A o \in Orgs : stamp[o].new => (stamp[o].v >= before[o] \/ root[o])
MarkOnlyByRestore == mark => restored

\* Witnesses (each must be violated: the state is reachable).
W_OlderUnseen == ~(restored /\ ~lost /\ pc = "check" /\ \E b \in Published : box[b].v < newest[b])
W_FreshAfterRestore == ~(restored /\ fresh /\ copy.box["crl"].v < newest["crl"])
W_NumbersAgain == ~(restored /\ fresh /\ copy.reqSeq < reqSeq /\ cursor = 0 /\ reqs # {})
W_FreedAlone == ~(\E o, p \in Orgs : stamp[o].new /\ ~root[o] /\ Marked(p) /\ stamp[p].v > 0 /\ stamp[p].v < before[p])
W_FreedByRoot == ~(\E o \in Orgs : stamp[o].new /\ stamp[o].v < before[o])
=============================================================================

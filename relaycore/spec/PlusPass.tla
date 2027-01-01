------------------------------ MODULE PlusPass ------------------------------
(***************************************************************************)
(* The anonymous Plus pass (core/pluspass)                                *)
(* with                           the issuer's one spent set and its      *)
(* holder lease (relays live hours to months and               *)
(* may vanish without draining). A buyer's purchase lets the issuer       *)
(* blind-sign (RFC 9474) single-use passes, at most Budget[tier] for each *)
(* purchase and key epoch (for Plus a calendar month: a month's key signs *)
(* new passes in that month only; PlusLedger.tla counts by the month).    *)
(* A pass names its tier's key (tier, epoch) and                          *)
(* no relay: any listed relay takes it. The relay refuses a pass of a     *)
(* tier its config does not take ("not here", nothing spent; the client   *)
(* opens on the next listed relay); else it asks the issuer to spend the  *)
(* pass for the share (a share id the client picked, the same on every    *)
(* retry of that share). The issuer checks the signature and the key's    *)
(* epoch, then its record of the pass: none is a spend (the calling relay *)
(* becomes the share's holder, under a lease); a record of another share  *)
(* or of a share that finished is spent; the one peer the holder named    *)
(* calling while the lease is live is ok again and any other relay is     *)
(* "held" (notice 20, the pass kept); a record the holder released, whose *)
(* lease expired, or that the caller itself holds with no peer (a lost    *)
(* answer, a lost end) is taken over by the calling relay, so a retry     *)
(* never burns a second pass:                                             *)
(* it replaces the chain, never joins it (Gray and Cheriton, "Leases",    *)
(* SOSP 1989). Every record change is appended to the issuer's file and   *)
(* fsynced, then applied and answered. A relay carries the share while    *)
(* its own lease is live: it renews with the issuer (the holder may name *)
(* its one peer then), stops when a renewal is refused or its lease       *)
(* lapses (its lease, timed from the renewal's send, is shorter than the  *)
(* issuer's by more than the clock skew: the issuer's lease expires only  *)
(* once no relay's is live), and at the share's end tells the issuer      *)
(* whether the transfer finished: that is spent for good, else it is      *)
(* released. The issuer may crash (its memory comes back from its file;   *)
(* every held record's lease restarts) and a relay may vanish at any step *)
(* (its calls may still reach the issuer; their answers reach no one). An *)
(* expired key's records are dropped (bounded memory). The adversary      *)
(* presents any pass, issued or not, for any share at any relay, any      *)
(* number of times. A one-off pack's passes are issued only within its    *)
(* window (7 days). Bytes are units; one unit is one relayed write.       *)
(* A transfer that fails costs no pass: the share's end releases the      *)
(* record unless the client said it finished, which ends the pass. What   *)
(* bounds a client that never says so is the units carried: the issuer    *)
(* keeps, for each pass, the units of its ended tenures (b) and those     *)
(* booked by the tenure that holds it (v), and grants no tenure once they *)
(* are Bound (twice the tier's cap). A relay books units with a renewal   *)
(* before it carries them, and its end says how many it carried: a relay  *)
(* that dies, or whose end is lost, leaves its whole booking counted.     *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Relays,     \* relay ids of the signed list
    Passes,     \* pass ids (each a nonce the client chose)
    Shares,     \* share ids (the client's, one per share, kept across retries)
    Purchases,  \* purchase tokens
    CapFree,    \* the free share cap (no pass)
    CapPlus,    \* a Plus pass's share cap
    CapOne,     \* a one-off pass's share cap (its own tier key)
    BudPlus,    \* Plus passes per purchase and epoch (1 TB a month / 50 GB)
    BudOne,     \* one-off passes per purchase (one)
    Window,     \* epochs after its purchase a one-off pack's passes are issued
    MaxEpoch,   \* key epochs in a behaviour
    AcceptSets, \* the tier sets a relay's config may name (nf1.anon.plus_tiers)
    MaxGen,     \* tenures (a spend, each takeover) of one record in a behaviour
    Mutant      \* "none", or a bug put back (spec/README.md)

Cap == [free |-> CapFree, plus |-> CapPlus, oneoff |-> CapOne]
CapMax == CHOOSE c \in {Cap[t] : t \in DOMAIN Cap} : \A t \in DOMAIN Cap : Cap[t] <= c
\* The most units relays carry under one pass, all its tries together.
Bound(t) == 2 * Cap[t]
Budget == [plus |-> BudPlus, oneoff |-> BudOne]
Tiers == DOMAIN Budget
None == [by |-> "none", tier |-> "none", ep |-> 0]  \* not issued
\* A key of epoch e is valid while the current epoch is e or e + 1
\* (one epoch of overlap, so a pass fetched late in e still spends).
Valid(e, now) == e <= now /\ now <= e + 1
Eps == 0..MaxEpoch
Keys == Passes \X Eps   \* a spent record's key: the pass and its key's epoch
NoRelay == "norelay"
NoRec == [st |-> "none"]
\* A record: the share, the holder, the peer it named (or NoRelay), and
\* "held", "released" (unserved, the holder's end) or "ended" (served).
\* Its tenure g (a fencing token, Burrows, "The Chubby lock service",
\* OSDI 2006: sequencers) goes up at every takeover; a renewal or end of
\* an older tenure changes nothing.
Gens == 1..MaxGen
Recs == [s : Shares, h : Relays \cup {NoRelay}, pe : Relays \cup {NoRelay}, st : {"held", "released", "ended"}, g : Gens, b : 0..2 * CapMax, v : 0..2 * CapMax]
\* b, v: the units carried in its earlier tenures, and booked in this one.
\* (holder NoRelay: the relay process that held it restarted, under another id.)
Chain(x) == ({x.h} \ {NoRelay}) \cup (IF x.pe = NoRelay THEN {} ELSE {x.pe})

VARIABLES
    now,      \* the current key epoch
    iss,      \* p -> [by |-> purchase, tier, ep] or None: issued passes
    disk,     \* the issuer's file: key -> its last record (or NoRec), fsynced
    mem,      \* the issuer's records in memory, which it answers from
    unsynced, \* keys applied and answered before their fsync (mutant only)
    ilive,    \* key -> the issuer's lease on a held record is live
    calls,    \* relays' spend calls not yet served: {<<relay, pass, epoch, share, signed>>}
    answers,  \* the issuer's answers on their way: {<<relay, pass, epoch, share, signed, ok, tenure, holder>>}
    ends,     \* relays' end calls not yet served: {<<relay, pass, epoch, finished, tenure, units>>}
    lease,    \* {<<relay, pass, epoch, tenure>>}: the relay's own lease is live
    carry,    \* {<<relay, pass, epoch, tenure>>}: the relay carries the share
    asked,    \* ghost: {<<pass, epoch, share>>} some relay asked the issuer to spend
    opens,    \* ghost: {<<pass, share, relay>>} shares opened with a pass
    named,    \* ghost: {<<pass, epoch, holder, peer>>} peers named by their holder
    over,     \* ghost: keys whose holder ended the share served (issuer applied)
    cap,      \* p -> the cap of the shares opened with p (0 before)
    sent,     \* ghost: p -> units the relays carried for those shares
    ten,      \* p -> units the holder carried since it opened the share
    may,      \* p -> units the holder knows booked for that
    fin,      \* ghost: keys whose client said the transfer finished
    fsent,    \* units the relay carried for a share with no pass
    bad,      \* ghost: a share opened with a pass unissued or of an expired key
    late,     \* ghost: a one-off pass opened a share past the window's next epoch
    other,    \* ghost: a relay opened a share with a pass of a tier it does not take
    burned,   \* ghost: a retry of (pass, share) by its chain was answered spent
    accept,   \* r -> the tiers the relay's config takes passes of
    gone,     \* relays that vanished
    act       \* the last step, for the witnesses

vars == <<now, iss, disk, mem, unsynced, ilive, calls, answers, ends, lease, carry, asked, opens, named, over, cap, sent, ten, may, fin, fsent, bad, late, other, burned, accept, gone, act>>

TypeOK ==
    /\ now \in Eps
    /\ \A p \in Passes : iss[p] = None \/ (iss[p].by \in Purchases /\ iss[p].tier \in Tiers /\ iss[p].ep \in Eps)
    /\ disk \in [Keys -> Recs \cup {NoRec}] /\ mem \in [Keys -> Recs \cup {NoRec}]
    /\ unsynced \subseteq Keys /\ ilive \in [Keys -> BOOLEAN]
    /\ asked \subseteq Passes \X Eps \X Shares
    /\ calls \subseteq Relays \X Passes \X Eps \X Shares \X BOOLEAN
    /\ answers \subseteq Relays \X Passes \X Eps \X Shares \X BOOLEAN \X BOOLEAN \X (Gens \cup {0}) \X BOOLEAN
    /\ ends \subseteq Relays \X Passes \X Eps \X BOOLEAN \X Gens \X (0..CapMax + 1)
    /\ lease \subseteq Relays \X Passes \X Eps \X (Gens \cup {0}) /\ carry \subseteq Relays \X Passes \X Eps \X (Gens \cup {0})
    /\ opens \subseteq Passes \X Shares \X Relays
    /\ named \subseteq Passes \X Eps \X Relays \X Relays /\ over \subseteq Keys
    /\ cap \in [Passes -> 0..CapMax]
    /\ sent \in [Passes -> 0..2 * CapMax + 1]
    /\ ten \in [Passes -> 0..CapMax + 1] /\ may \in [Passes -> 0..2 * CapMax] /\ fin \subseteq Keys
    /\ fsent \in 0..CapMax + 1
    /\ bad \in BOOLEAN /\ late \in BOOLEAN /\ other \in BOOLEAN /\ burned \in BOOLEAN
    /\ accept \in [Relays -> SUBSET Tiers]
    /\ gone \subseteq Relays

Init ==
    /\ now = 0
    /\ iss = [p \in Passes |-> None]
    /\ disk = [k \in Keys |-> NoRec] /\ mem = [k \in Keys |-> NoRec] /\ unsynced = {}
    /\ ilive = [k \in Keys |-> FALSE]
    /\ calls = {} /\ answers = {} /\ ends = {} /\ lease = {} /\ carry = {}
    /\ asked = {} /\ opens = {} /\ named = {} /\ over = {}
    /\ cap = [p \in Passes |-> 0]
    /\ sent = [p \in Passes |-> 0]
    /\ ten = [p \in Passes |-> 0] /\ may = [p \in Passes |-> 0] /\ fin = {}
    /\ fsent = 0
    /\ bad = FALSE /\ late = FALSE /\ other = FALSE /\ burned = FALSE
    /\ accept = [r \in Relays |-> Tiers]   \* the default: every published tier
    /\ gone = {}
    /\ act = "init"

\* A pass presented before it was issued is a forgery for good: the
\* signature is part of the token the relay forwards (g, below).
Signed(p, ep) == iss[p] # None /\ iss[p].ep = ep
TierOf(p, g) == IF g THEN iss[p].tier ELSE CHOOSE t \in Tiers : TRUE

\* Passes issued for a purchase.
Issued(b, t, e) == Cardinality({p \in Passes : iss[p] # None /\ iss[p].by = b /\ iss[p].tier = t /\ iss[p].ep = e})

\* The relays carrying key k's share.
Carriers(k) == {c[1] : c \in {c \in carry : <<c[2], c[3]>> = k}}

\* Issuer.Issue: the purchase verified with the store; at most Budget[t]
\* passes for the purchase in the current epoch. Every purchase is made in
\* epoch 0; the store's purchase time is past the one-off window once
\* now > Window.
Issue(p, b, t) ==
    /\ iss[p] = None
    /\ Issued(b, t, now) < Budget[t] \/ Mutant = "over-budget"
    /\ t = "oneoff" => now <= Window \/ Mutant = "oneoff-late"
    /\ iss' = [iss EXCEPT ![p] = [by |-> b, tier |-> t, ep |-> now]]
    /\ act' = "issue"
    /\ UNCHANGED <<now, disk, mem, unsynced, ilive, calls, answers, ends, lease, carry, asked, opens, named, over, cap, sent, ten, may, fin, fsent, bad, late, other, burned, accept, gone>>

\* Rendezvous.OpenWire at relay r: an open with pass p (its key id names
\* epoch ep; g: its signature verifies) for share s. An issued pass names
\* its own epoch (expired or not); a forgery names the current one.
\* A tier the relay does not take is "not here" (ErrNotHere) before the
\* issuer is asked; else the relay calls the issuer (pluspass.Verifier.Spend).
Ask(r, p, ep, s) ==
    LET g == Signed(p, ep) IN
    /\ r \notin gone
    \* one open with p in flight at r at a time (the state bound; the issuer
    \* serializes the spends of every relay anyway)
    /\ ~\E c \in calls : c[1] = r /\ c[2] = p
    /\ ~\E x \in answers : x[1] = r /\ x[2] = p
    \* one share of p at r at a time: a second open ends the first
    /\ ~\E c \in carry : c[1] = r /\ c[2] = p
    /\ IF TierOf(p, g) \in accept[r] \/ Mutant = "any-tier"
       THEN /\ calls' = calls \cup {<<r, p, ep, s, g>>}
            /\ asked' = asked \cup {<<p, ep, s>>}
            /\ act' = "ask"
            /\ UNCHANGED <<disk, mem>>
       ELSE /\ act' = "nothere"
            /\ UNCHANGED <<calls, asked>>
            /\ IF Mutant = "not-here-spends"
               THEN /\ disk' = [disk EXCEPT ![<<p, ep>>] = [s |-> s, h |-> r, pe |-> NoRelay, st |-> "ended", g |-> 1, b |-> 0, v |-> 0]]
                    /\ mem' = [mem EXCEPT ![<<p, ep>>] = [s |-> s, h |-> r, pe |-> NoRelay, st |-> "ended", g |-> 1, b |-> 0, v |-> 0]]
               ELSE UNCHANGED <<disk, mem>>
    /\ UNCHANGED <<now, iss, unsynced, ilive, answers, ends, lease, carry, opens, named, over, cap, sent, ten, may, fin, fsent, bad, late, other, burned, accept, gone>>

\* The issuer writes key k's record: appended and fsynced, then applied
\* (mutant spend-before-fsync: applied and answered, fsynced later).
Write(k, x) ==
    /\ mem' = [mem EXCEPT ![k] = x]
    /\ IF Mutant = "spend-before-fsync"
       THEN disk' = disk /\ unsynced' = unsynced \cup {k}
       ELSE disk' = [disk EXCEPT ![k] = x] /\ unsynced' = unsynced \ {k}

Least(a, b) == IF a < b THEN a ELSE b
\* Issuer.Spend: the signature and the key's epoch, then the record.
\* None: a spend, r holds. Another share's, or ended: spent. Held under a
\* live lease: ok again for its peer, "held" for a relay not of its chain.
\* Bound carried in its tenures so far: spent. Released, its lease expired,
\* or r itself holds it (the answer was lost, or r ended the share and that
\* did not arrive: r counts from 0 again; once it named a peer, which may
\* still carry, it is "held"): r takes it over in a new tenure,
\* replacing the chain, its first unit booked.
\* A relay that vanished still has its call served; the answer is lost.
Serve(c) ==
    LET r == c[1] p == c[2] ep == c[3] s == c[4] g == c[5] k == <<p, ep>> x == mem[k]
        full == g /\ x # NoRec /\ x.b + x.v >= Bound(iss[p].tier) /\ Mutant # "no-bound"
        pre == /\ g \/ Mutant = "no-verify"
               /\ Valid(ep, now) \/ Mutant = "expired-ok"
        Ok(a, n) == /\ answers' = answers \cup {<<r, p, ep, s, g, TRUE, n, x = NoRec \/ x.h = r \/ a = "replace">>}
                 /\ bad' = (bad \/ ~g \/ ~Valid(ep, now))
                 /\ late' = (late \/ (g /\ iss[p].tier = "oneoff" /\ now > Window + 1))
                 /\ act' = a
        No(a) == /\ answers' = answers \cup {<<r, p, ep, s, g, FALSE, 0, FALSE>>}
                 /\ act' = a
                 /\ UNCHANGED <<bad, late>>
    IN
    /\ c \in calls
    /\ calls' = calls \ {c}
    /\ CASE ~pre ->
              No("refused") /\ UNCHANGED <<disk, mem, unsynced, ilive, burned>>
         [] x = NoRec ->
              /\ Write(k, [s |-> s, h |-> r, pe |-> NoRelay, st |-> "held", g |-> 1, b |-> 0, v |-> 1])
              /\ ilive' = [ilive EXCEPT ![k] = TRUE]
              /\ Ok("spend", 1) /\ UNCHANGED burned
         [] (x.s # s /\ Mutant # "no-nullifier") \/ x.st = "ended" ->
              No("refused") /\ UNCHANGED <<disk, mem, unsynced, ilive, burned>>
         [] x.st = "held" /\ ilive[k] /\ r \in Chain(x) /\ (r # x.h \/ Mutant \in {"non-idempotent", "same-tenure"}) ->
              /\ IF Mutant = "non-idempotent"
                 THEN No("again") /\ burned' = TRUE
                 ELSE Ok("again", x.g) /\ UNCHANGED burned
              /\ UNCHANGED <<disk, mem, unsynced, ilive>>
         [] x.st = "held" /\ ilive[k] /\ (r # x.h \/ x.pe # NoRelay) /\ Mutant # "accept-other" ->
              No("held") /\ UNCHANGED <<disk, mem, unsynced, ilive, burned>>
         [] full -> \* Bound carried: the pass is used up
              No("used-up") /\ UNCHANGED <<disk, mem, unsynced, ilive, burned>>
         [] x.g < MaxGen -> \* what the tenure before booked and never gave back counts as carried
              /\ Write(k, [s |-> s, h |-> r, st |-> "held", g |-> x.g + 1, v |-> 1, \* the holder too
                           b |-> IF Mutant = "lost-tenure-free" THEN x.b ELSE Least(x.b + x.v, 2 * CapMax),
                           pe |-> IF Mutant = "takeover-adds" /\ x.h # r THEN x.h ELSE NoRelay])
              /\ ilive' = [ilive EXCEPT ![k] = TRUE]
              /\ Ok("replace", x.g + 1) /\ UNCHANGED burned
         [] OTHER -> \* the state bound: refused, as held
              No("held") /\ UNCHANGED <<disk, mem, unsynced, ilive, burned>>
    /\ UNCHANGED <<now, iss, ends, lease, carry, asked, opens, named, over, cap, sent, ten, may, fin, fsent, other, accept, gone>>

\* (mutant spend-before-fsync) the late fsync of an answered record.
Sync(k) ==
    /\ k \in unsynced
    /\ disk' = [disk EXCEPT ![k] = mem[k]]
    /\ unsynced' = unsynced \ {k}
    /\ act' = "sync"
    /\ UNCHANGED <<now, iss, mem, ilive, calls, answers, ends, lease, carry, asked, opens, named, over, cap, sent, ten, may, fin, fsent, bad, late, other, burned, accept, gone>>

\* The relay opens the share: it carries it under its own lease.
\* Its holder (h) counts from 0, the first unit booked with the spend.
OpenShare(r, p, ep, s, g, n, h) ==
    LET tier == TierOf(p, g) IN
    /\ opens' = opens \cup {<<p, s, r>>}
    /\ carry' = carry \cup {<<r, p, ep, n>>}
    /\ lease' = lease \cup {<<r, p, ep, n>>}
    /\ cap' = [cap EXCEPT ![p] = IF Mutant = "cap-max" THEN CapMax ELSE Cap[tier]]
    /\ ten' = IF h THEN [ten EXCEPT ![p] = 0] ELSE ten
    /\ may' = IF h THEN [may EXCEPT ![p] = 1] ELSE may
    /\ bad' = (bad \/ ~g)
    /\ other' = (other \/ tier \notin accept[r])

\* The relay reads the issuer's answer: ok opens the share with the tier's
\* cap; refused opens nothing. A vanished relay reads nothing. A peer's
\* leg is the holder's (it dials the peer): it opens only while that tenure's
\* share is carried.
Deliver(a) ==
    LET r == a[1] ok == a[6] IN
    /\ a \in answers
    /\ answers' = answers \ {a}
    /\ IF ok /\ r \notin gone /\ (a[8] \/ \E c \in carry : <<c[2], c[3], c[4]>> = <<a[2], a[3], a[7]>>)
       THEN OpenShare(r, a[2], a[3], a[4], a[5], a[7], a[8]) /\ act' = "open"
       ELSE /\ act' = IF ok THEN "lost" ELSE "refused"
            /\ UNCHANGED <<opens, carry, lease, cap, ten, may, bad, other>>
    /\ UNCHANGED <<now, iss, disk, mem, unsynced, ilive, calls, ends, asked, named, over, sent, fin, fsent, burned, late, accept, gone>>

\* The issuer did not answer in time (down, crashed, the answer lost):
\* the relay refuses the open, fail closed (ErrIssuerDown), and the call
\* may still be served later. Mutant fail-open: it opens the share.
Timeout(c) ==
    /\ c \in calls
    /\ c[1] \notin gone
    /\ IF Mutant = "fail-open"
       THEN OpenShare(c[1], c[2], c[3], c[4], c[5], 0, TRUE) /\ act' = "open"
       ELSE act' = "down" /\ UNCHANGED <<opens, carry, lease, cap, ten, may, bad, other>>
    /\ UNCHANGED <<now, iss, disk, mem, unsynced, ilive, calls, answers, ends, asked, named, over, sent, fin, fsent, burned, late, accept, gone>>

\* The relay renews its lease on key k's share (Verifier.Renew); the
\* holder may name its one peer (q; NoRelay: none) once. Refused (not of
\* the chain, released, ended, the key expired): it stops carrying.
Renew(r, p, ep, n, q) ==
    LET k == <<p, ep>> x == mem[k]
        ok == x # NoRec /\ x.st = "held" /\ ilive[k] /\ r \in Chain(x) /\ x.g = n /\ Valid(ep, now)
    IN
    /\ <<r, p, ep, n>> \in lease
    /\ IF ok
       THEN IF q # NoRelay /\ q # r /\ r = x.h /\ x.pe = NoRelay
            THEN /\ Write(k, [x EXCEPT !.pe = q])
                 /\ named' = named \cup {<<p, ep, r, q>>}
                 /\ act' = "name"
                 /\ UNCHANGED <<lease, carry>>
            ELSE act' = "renew" /\ UNCHANGED <<disk, mem, unsynced, named, lease, carry>>
       ELSE /\ lease' = lease \ {<<r, p, ep, n>>}
            /\ carry' = carry \ {<<r, p, ep, n>>}
            /\ act' = "renew-refused"
            /\ UNCHANGED <<disk, mem, unsynced, named>>
    /\ UNCHANGED <<now, iss, ilive, calls, answers, ends, asked, opens, over, cap, sent, ten, may, fin, fsent, bad, late, other, burned, accept, gone>>

\* The holder's renewal books one more unit than it knows booked, before it
\* carries it (Verifier.Renew's carry; Rendezvous.renew); got: its answer
\* arrived. The units of all tenures stay within Bound.
Book(r, p, ep, n, got) ==
    LET k == <<p, ep>> x == mem[k] IN
    /\ <<r, p, ep, n>> \in lease
    /\ x # NoRec /\ x.st = "held" /\ ilive[k] /\ r = x.h /\ x.g = n /\ Valid(ep, now)
    /\ may[p] < Cap[iss[p].tier]
    /\ x.b + may[p] + 1 <= Bound(iss[p].tier) \/ Mutant = "no-bound"
    /\ Write(k, [x EXCEPT !.v = IF may[p] + 1 > @ THEN may[p] + 1 ELSE @])
    /\ may' = IF got THEN [may EXCEPT ![p] = @ + 1] ELSE may
    /\ act' = "book"
    /\ UNCHANGED <<now, iss, ilive, calls, answers, ends, lease, carry, asked, opens, named, over, cap, sent, ten, fin, fsent, bad, late, other, burned, accept, gone>>

\* The relay's lease lapses (its renewals unanswered for RelayLease): it
\* stops carrying. Mutant keep-serving: it carries on.
Lapse(l) ==
    /\ l \in lease
    /\ lease' = lease \ {l}
    /\ IF Mutant = "keep-serving" THEN UNCHANGED carry ELSE carry' = carry \ {l}
    /\ act' = "lapse"
    /\ UNCHANGED <<now, iss, disk, mem, unsynced, ilive, calls, answers, ends, asked, opens, named, over, cap, sent, ten, may, fin, fsent, bad, late, other, burned, accept, gone>>

\* The issuer's lease on key k expires: only once no relay's own lease is
\* live and no ok is on its way (a relay's lease is shorter, timed from
\* its call's send, by more than the clock skew).
Expire(k) ==
    /\ ilive[k]
    /\ ~\E l \in lease : <<l[2], l[3]>> = k
    /\ ~\E a \in answers : <<a[2], a[3]>> = k /\ a[6]
    /\ ilive' = [ilive EXCEPT ![k] = FALSE]
    /\ act' = "expire"
    /\ UNCHANGED <<now, iss, disk, mem, unsynced, calls, answers, ends, lease, carry, asked, opens, named, over, cap, sent, ten, may, fin, fsent, bad, late, other, burned, accept, gone>>

\* The share ends at r (closed, expired, claimed and done): every relay
\* of the share stops carrying it (the END goes end to end) and r tells
\* the issuer the units it carried, and whether the client that holds the
\* pass said the transfer finished (f).
EndShare(r, p, ep, n, f) ==
    /\ <<r, p, ep, n>> \in carry
    /\ r \notin gone
    /\ carry' = {c \in carry : <<c[2], c[3]>> # <<p, ep>>}
    /\ lease' = {l \in lease : <<l[2], l[3]>> # <<p, ep>>}
    /\ ends' = IF n = 0 THEN ends ELSE ends \cup {<<r, p, ep, f \/ (Mutant = "failure-ends" /\ ten[p] > 0), n, ten[p]>>}
    /\ fin' = IF f THEN fin \cup {<<p, ep>>} ELSE fin
    /\ act' = "end"
    /\ UNCHANGED <<now, iss, disk, mem, unsynced, ilive, calls, answers, asked, opens, named, over, cap, sent, ten, may, fsent, bad, late, other, burned, accept, gone>>

\* Issuer.End: a chain relay's end of a held record: finished is spent for
\* good, else it is released (another relay may take it over). The units the
\* holder carried replace its booking; a peer's end leaves the booking. Any
\* other end (a stale one, after a takeover or the end) changes nothing.
ServeEnd(e) ==
    LET r == e[1] k == <<e[2], e[3]>> served == e[4] x == mem[k] IN
    /\ e \in ends
    /\ ends' = ends \ {e}
    /\ UNCHANGED fin
    /\ IF x # NoRec /\ x.st = "held" /\ r \in Chain(x) /\ x.g = e[5]
       THEN /\ Write(k, [x EXCEPT !.st = IF served /\ Mutant # "release-after-served" THEN "ended" ELSE "released",
                                  !.b = CASE Mutant = "end-uncounted" -> x.b
                                          [] r = x.h -> Least(x.b + Least(e[6], x.v), 2 * CapMax)
                                          [] OTHER -> Least(x.b + x.v, 2 * CapMax),
                                  !.v = 0])
            /\ ilive' = [ilive EXCEPT ![k] = FALSE]
            /\ over' = IF served THEN over \cup {k} ELSE over
            /\ act' = IF served THEN "ended" ELSE "released"
       ELSE act' = "stale" /\ UNCHANGED <<disk, mem, unsynced, ilive, over>>
    /\ UNCHANGED <<now, iss, calls, answers, lease, carry, asked, opens, named, cap, sent, ten, may, fsent, bad, late, other, burned, accept, gone>>

\* The issuer crashes and restarts: its memory is its file read back, and
\* every held record's lease restarts; the calls it had not served are lost.
Crash ==
    /\ mem' = IF Mutant = "lose-on-restart" THEN [k \in Keys |-> NoRec] ELSE disk
    /\ ilive' = [k \in Keys |-> Mutant # "lose-on-restart" /\ disk[k] # NoRec /\ disk[k].st = "held"]
    /\ unsynced' = {}
    /\ calls' = {} /\ ends' = {}
    /\ act' = "crash"
    /\ UNCHANGED <<now, iss, disk, answers, lease, carry, asked, opens, named, over, cap, sent, ten, may, fin, fsent, bad, late, other, burned, accept, gone>>

\* A relay vanishes without draining (the list keeps at least one); it
\* carries nothing more.
Vanish(r) ==
    /\ r \notin gone /\ gone \cup {r} # Relays
    /\ gone' = gone \cup {r}
    /\ lease' = {l \in lease : l[1] # r}
    /\ carry' = {c \in carry : c[1] # r}
    /\ act' = "vanish"
    /\ UNCHANGED <<now, iss, disk, mem, unsynced, ilive, calls, answers, ends, asked, opens, named, over, cap, sent, ten, may, fin, fsent, bad, late, other, burned, accept>>

\* A relay restarts; its config may now take other tiers. It keeps no pass
\* state; its calls in flight and its shares are gone with the old process
\* (a call the issuer serves anyway is Vanish's case), and so is its id at
\* the issuer (Verifier's secret): no record is the new process's.
Restart(r, a) ==
    /\ r \notin gone
    /\ accept' = [accept EXCEPT ![r] = a]
    /\ LET x(m) == [k \in Keys |-> IF m[k] = NoRec THEN NoRec ELSE
                       [m[k] EXCEPT !.h = IF @ = r THEN NoRelay ELSE @, !.pe = IF @ = r THEN NoRelay ELSE @]]
       IN mem' = x(mem) /\ disk' = x(disk)
    /\ ends' = {e \in ends : e[1] # r}
    /\ calls' = {c \in calls : c[1] # r}
    /\ answers' = {x \in answers : x[1] # r}
    /\ lease' = {l \in lease : l[1] # r}
    /\ carry' = {c \in carry : c[1] # r}
    /\ act' = "restart"
    /\ UNCHANGED <<now, iss, unsynced, ilive, asked, opens, named, over, cap, sent, ten, may, fin, fsent, bad, late, other, burned, gone>>

\* A relay carries a unit of a share opened with p: booked, and under the
\* share's cap.
Send(p) ==
    /\ \E c \in carry : c[2] = p
    /\ ten[p] < cap[p] \/ (Mutant = "no-cap" /\ ten[p] <= cap[p])
    /\ ten[p] < may[p] \/ Mutant \in {"carry-unbooked", "no-cap", "cap-max"}
    /\ sent[p] <= 2 * CapMax \* the state bound, past what CarriedBound allows
    /\ ten' = [ten EXCEPT ![p] = @ + 1]
    /\ sent' = [sent EXCEPT ![p] = @ + 1]
    /\ act' = "send"
    /\ UNCHANGED <<now, iss, disk, mem, unsynced, ilive, calls, answers, ends, lease, carry, asked, opens, named, over, cap, may, fin, fsent, bad, late, other, burned, accept, gone>>

SendFree ==
    /\ fsent < Cap["free"] \/ (Mutant = "free-plus" /\ fsent < CapMax)
    /\ fsent' = fsent + 1
    /\ act' = "free"
    /\ UNCHANGED <<now, iss, disk, mem, unsynced, ilive, calls, answers, ends, lease, carry, asked, opens, named, over, cap, sent, ten, may, fin, bad, late, other, burned, accept, gone>>

\* The next key epoch; the issuer drops the records of expired keys.
Tick ==
    /\ now < MaxEpoch
    /\ now' = now + 1
    /\ LET keep(k) == CASE Mutant = "drop-early" -> k[2] >= now + 1
                        [] Mutant = "never-drop" -> TRUE
                        [] OTHER -> Valid(k[2], now + 1)
       IN /\ mem' = [k \in Keys |-> IF keep(k) THEN mem[k] ELSE NoRec]
          /\ disk' = [k \in Keys |-> IF keep(k) THEN disk[k] ELSE NoRec]
          /\ unsynced' = {k \in unsynced : keep(k)}
          /\ ilive' = [k \in Keys |-> keep(k) /\ ilive[k]]
    /\ act' = "tick"
    /\ UNCHANGED <<iss, calls, answers, ends, lease, carry, asked, opens, named, over, cap, sent, ten, may, fin, fsent, bad, late, other, burned, accept, gone>>

Next ==
    \/ \E p \in Passes, b \in Purchases, t \in Tiers : Issue(p, b, t)
    \/ \E r \in Relays, p \in Passes, s \in Shares : Ask(r, p, IF iss[p] = None THEN now ELSE iss[p].ep, s)
    \/ \E c \in calls : Serve(c) \/ Timeout(c)
    \/ \E a \in answers : Deliver(a)
    \/ \E k \in unsynced : Sync(k)
    \/ \E l \in lease, q \in Relays \cup {NoRelay} : Renew(l[1], l[2], l[3], l[4], q)
    \/ \E l \in lease, got \in BOOLEAN : Book(l[1], l[2], l[3], l[4], got)
    \/ \E l \in lease : Lapse(l)
    \/ \E k \in Keys : Expire(k)
    \/ \E c \in carry, f \in BOOLEAN : EndShare(c[1], c[2], c[3], c[4], f)
    \/ \E e \in ends : ServeEnd(e)
    \/ Crash
    \/ \E r \in Relays : Vanish(r)
    \/ \E r \in Relays, a \in AcceptSets : Restart(r, a)
    \/ \E p \in Passes : Send(p)
    \/ SendFree
    \/ Tick

Spec == Init /\ [][Next]_vars

\* Relays, passes and share ids are interchangeable (model values).
Sym == Permutations(Relays) \cup Permutations(Passes) \cup Permutations(Shares)

\* Records as <<pass, epoch, share>>.
Spent(m) == {<<k[1], k[2], m[k].s>> : k \in {k \in Keys : m[k] # NoRec}}

\* A pass opens one share: every share opened with it is one share id
\* (its retries, at any relay), across issuer crashes and vanished relays.
NoDoubleSpend == \A p \in Passes : \A o1, o2 \in opens : o1[1] = p /\ o2[1] = p => o1[2] = o2[2]
\* One chain per spend: the relays carrying a pass's share are of its
\* record's chain, the holder and at most the one peer the holder named;
\* none carries a share the issuer holds no lease for (released, ended);
\* a share served and ended is spent for good.
OneChainPerSpend ==
    \A k \in Keys :
        /\ mem[k] # NoRec =>
              /\ Carriers(k) \subseteq Chain(mem[k])
              /\ NoRelay \in {mem[k].pe, mem[k].h} \/ <<k[1], k[2], mem[k].h, mem[k].pe>> \in named
              /\ mem[k].st # "held" => Carriers(k) = {}
        /\ k \in over => Carriers(k) = {} /\ (mem[k] = NoRec \/ mem[k].st = "ended")
\* A retry of a share by its chain never burns its pass.
RetryKeepsPass == ~burned
\* Only an issued pass of a valid key epoch is spent (at the issuer: an
\* ok may reach the relay just after the key expired) or opens a share.
OnlyValid == ~bad
\* A relay opens shares with passes of the tiers it takes only.
AcceptedTierOnly == ~other
\* One try of a share carries at most its tier's cap; a share with no pass
\* the free cap.
CapByTier ==
    /\ \A p \in Passes : iss[p] # None /\ (\E o \in opens : o[1] = p) => ten[p] <= Cap[iss[p].tier]
    /\ fsent <= Cap["free"]
\* All tries of a pass together, over any relays, crashes and lost ends,
\* carry at most Bound.
CarriedBound == \A p \in Passes : iss[p] # None => sent[p] <= Bound(iss[p].tier)
\* The issuer's count is never under what was carried.
NeverUnder == \A k \in Keys : mem[k] # NoRec /\ iss[k[1]] # None /\ iss[k[1]].ep = k[2] => sent[k[1]] <= mem[k].b + mem[k].v
\* A transfer that failed, was refused, cancelled or lost keeps its pass:
\* only the client's word that it finished ends it.
FailureKeepsPass == \A k \in Keys : mem[k] # NoRec /\ mem[k].st = "ended" => k \in fin
\* The issuer's budget: per purchase, tier and epoch.
WithinBudget == \A b \in Purchases, t \in Tiers, e \in Eps : Issued(b, t, e) <= Budget[t]
\* A one-off pass outlives its pack's window by at most one key epoch
\* (spent at the issuer, which checks its key's epoch).
OneOffInWindow == ~late
\* Bounded memory: the issuer keeps only the records of valid keys.
SpentBounded == \A k \in Keys : mem[k] # NoRec \/ disk[k] # NoRec => Valid(k[2], now)
\* "Not here" spends nothing: the issuer records only passes a relay asked it to spend.
SpentOnlyAsked == Spent(mem) \cup Spent(disk) \subseteq asked

\* Witnesses (non-vacuity): each must be violated (spec.sh).
WitnessPaidPastFree == \A p \in Passes : sent[p] <= Cap["free"]
WitnessRefused == act # "refused"
WitnessNotHere == act # "nothere"
WitnessDown == act # "down"
WitnessAgain == act # "again"
WitnessSpentAfterTick == ~(act = "spend" /\ now > 0)
WitnessDropped == ~(act = "tick" /\ opens # {} /\ \A k \in Keys : mem[k] = NoRec)
WitnessCrashKept == ~(act = "crash" /\ \E k \in Keys : mem[k] # NoRec)
\* A share opens at a second relay after its first relay vanished mid-spend.
WitnessVanishRetry == ~(\E o1, o2 \in opens : o1[1] = o2[1] /\ o1[3] # o2[3]) \/ gone = {}
\* Another relay is refused while the lease is live (notice 20).
WitnessHeld == act # "held"
\* A pass used up by the units carried alone.
WitnessUsedUp == act # "used-up"
\* A transfer that failed after relays carried units of it goes on with the same pass.
WitnessTriedAgain == ~(act = "send" /\ \E p \in Passes : sent[p] > ten[p])
\* A relay takes a share over after its lease expired or its release.
WitnessReplace == act # "replace"
WitnessReleased == act # "released"
WitnessEnded == act # "ended"
WitnessLapse == act # "lapse"
\* The holder and its named peer carry the share together.
WitnessPeer == \A k \in Keys : Cardinality(Carriers(k)) <= 1
=============================================================================

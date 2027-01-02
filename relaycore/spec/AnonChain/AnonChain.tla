------------------------------ MODULE AnonChain ------------------------------
(* Relay chaining of an anonymous share (spec/AnonChain/README.md; owner   *)
(* requirement 2026-12-10). The sender opens the share at the relay that   *)
(* suits it (the holding relay, "home"); the code names home's relay id.   *)
(* A receiver dials any listed relay with the code; that relay forwards    *)
(* the claim relay to relay (link chaining, at most MaxHops relay-to-relay *)
(* legs) to home, which pairs the first claim that reaches it and refuses  *)
(* every other. The claim travels on stripe 1. Pairing happens ONCE per    *)
(* session; the other stripes then join the paired session (send          *)
(* spec/XferAnon.tla's stripe slots j inside one CPace session): each      *)
(* stripe has its own connection on the end legs (receiver-entry,         *)
(* home-sender) and its own STREAM on every relay-relay leg: link's       *)
(* chaining (FeatureChain, MaxHops) over quiclink, on a small pool of     *)
(* long-lived, relay-authenticated QUIC connections per relay pair        *)
(* (quiclink Config.Conns), shared by every session. A pool connection's  *)
(* death kills every stream on it, of every session; a stream carries one *)
(* session only. Every node holding a stripe closes its connections of     *)
(* that stripe, in one step, when it sees one of them die (link            *)
(* JoinClose.tla's per-hop close); a stripe's death ends only that         *)
(* stripe. The receiver puts the dead stripe's unread part back in the     *)
(* pool and another stripe fetches it (XferAnon's refetch rule). The       *)
(* session ends on the commit (XferAnon Finish, then the typed, acked END  *)
(* end to end), when the last stripe dies, on cancel, expiry or the loss   *)
(* of home. Relays forward ciphertext only: the PAKE, records and E2EE are *)
(* AnonShare.tla's, spec/proverif/anon_share.pv's and anon_xfer.pv's.      *)
(* One share, Claimants claims (a second receiver, or the same receiver    *)
(* retrying through another relay).                                        *)
(* Switching (AnonChainSwitch.cfg; README "The chain to single switch"):  *)
(* home's answer carries a "relay" alt naming home; when the receiver's    *)
(* carrier through the entry breaks it re-dials its carrier directly at    *)
(* home with the same end token; home takes it over (closes the old        *)
(* carrier leg first) and the records resume from the ack (CarrierResume,  *)
(* AnonAck). The pass is presented at the open only, spent at the issuer   *)
(* keyed by (pass, share).                                                 *)
(* Parking (AnonChainPark.cfg; README "A sender that is away"): home keeps *)
(* the share while the sender's phone has the app suspended; a claim over  *)
(* a chain pairs meanwhile, the receiver may switch to home, and the       *)
(* sender's connection comes back.                                         *)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS Listed,     \* relays in the relay list (mutually authenticated)
          Unlisted,   \* relays outside the list
          Claimants,  \* claims of the one code
          Stripes,    \* stripe slots j of the session (1 carries the claim)
          Parts,      \* parts of the file (XferAnon's chunks)
          MaxHops,    \* relay-to-relay legs a claim may cross
          Cap,        \* sessions a relay admits (ErrBusy past it)
          Conns,      \* pool connections per relay pair (quiclink Config.Conns)
          Faults,     \* deaths, ends, expiries and restarts one behaviour takes
          AttemptCap, \* claims an entry relay takes from one source
          HolderCap,  \* forwarded claims home takes via one forwarding relay
          Recs,       \* records of the receiver's carrier (0: no record layer)
          Switching,  \* the receiver re-dials its carrier at home; the sender retries an open
          EndAck,     \* the receiver's half close runs up its carrier, acked hop by hop
          Parking,    \* the sender may leave and come back (spec/SharePark.tla)
          Mutant      \* "none", or a bug put back (README "Mutants")

\* The relay's hop limit is 2 (link's ForwardConfig.MaxHops defaults to 8).
ASSUME MaxHops = 2
ASSUME 1 \in Stripes

None == "none"
Relays == Listed \cup Unlisted
Live == {"open", "paired"}

VARIABLES
    home,    \* the holding relay, None before the open
    ss,      \* the session at home: "none", "open", "paired", "ended", "lost" (home restarted), "committed"
    snd,     \* the sender: "none", "live", "ended", "done"
    sl,      \* live home-sender connections, by stripe
    winner,  \* the claim home paired, None
    pairs,   \* ghost: pairings home made
    bg,      \* other sessions each relay counts
    q,       \* units (parts) moved
    chg,     \* ghost: units each relay charged to the share's quota
    pth,     \* claim c's relays, entry first (<<>> before it starts)
    hold,    \* <<i, j>>: position i of c's chain (0: the receiver) holds stripe j
    lv,      \* live connections of c's chain: <<leg, stripe>>; leg l joins positions l-1 and l
    cs,      \* claim c: "idle", "fwd", "paired", "refused", "limited", "lost"
    partial, \* ghost: a unit moved on a stripe with a connection gone
    rs,      \* ghost: relays that restarted
    nf,      \* faults taken (Faults bounds the model)
    tries,   \* claims each relay took as the entry, from the one source
    hc,      \* forwarded claims home took, per forwarding relay
    hr,      \* ghost: home restarted while the share was live
    pool,    \* parts no stripe fetches (XferAnon pool)
    want,    \* want[j]: the part stripe j fetches ({} or one)
    done,    \* parts the receiver has
    writes,  \* ghost: writes[p], times part p was received
    att,     \* ghost: <<c, j>> home ever attached to the session
    died,    \* ghost: a stripe connection of the paired session died
    rq,      \* ghost: a part was put back in the pool (refetched)
    pc,      \* live pool connections <<{r, s}, k>> (relay pair, slot k)
    on,      \* on[c]: <<l, j, k>>: relay-relay leg l of stripe j is a stream on pool connection k of its pair
    ride,    \* ghost: <<d, c>>: claim c's data rode a stream claim d opened
    scoped,  \* ghost: every pool death killed only streams on that connection
    pd,      \* ghost: a pool death killed a stream of the paired session
    dc,      \* the direct carrier receiver-home: [r: the receiver holds it, h: home holds it, l: live]
    rl,      \* records: [sn: the sender's next is sn+1, inf: in flight, dlv: delivered, ack: the sender's acked,
             \* rsm: the receiver's RESUMEs in flight (each its offset)]
    ro,      \* the receiver's outcome: "none", "committed", "send-again", "cancelled"
    gx,      \* ghost: [sw: re-dials, tk: a takeover closed a held leg, dd: a duplicate dropped, ed: the entry died mid-chain,
             \* st: a resend fired on a stall, gp: a gap was resent from the receiver's offset,
             \* aw: home paired the claim while the sender was away]
    iss,     \* the pass issuer: [spent: keys spent, calls: spend calls, tried: relays the sender presented the pass to]
    ek       \* ek[c]: the upward end of c's stripe 1, by leg l: [w: units written onto l, r: units read off l,
             \* fin: l's FIN sent, eof: l's far end read every unit and the FIN, ack: l's far end acknowledged it]

vars == <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf,
          tries, hc, hr, pool, want, done, writes, att, died, rq, pc, on, ride, scoped, pd,
          dc, rl, ro, gx, iss, ek>>
lim == <<tries, hc, hr>>
xf == <<pool, want, done, writes, att, died, rq>>
px == <<pc, on, ride, scoped, pd>>
sx == <<dc, rl, ro, gx, iss>>
sxd == <<rl, ro, gx, iss>>

Range(s) == {s[i] : i \in DOMAIN s}
\* Pool connections exist between listed relays only: relays authenticate
\* each other against the signed relay list (Mutant "pool-unlisted": any).
PoolPairs == {e \in SUBSET (IF Mutant = "pool-unlisted" THEN Relays ELSE Listed) : Cardinality(e) = 2}
\* A stream goes on a live connection of the pair, or on slot k dialed for
\* it when that one is down (quiclink pick: dialed at the first open,
\* again once one closed); only between listed relays.
Dialable(e) == e \in PoolPairs
L(c) == Len(pth[c])
Legs(c) == 1..L(c)
Pos(c) == 0..L(c)
\* Position i of c's chain is home's end of the paired session.
HomePos(c, i) == c = winner /\ cs[c] = "paired" /\ i = L(c) /\ i >= 1
\* Stripe j of c: every leg up, every position holding it, and at home the sender's connection.
SWhole(c, j) ==
    /\ (Legs(c) \X {j}) \subseteq lv[c] /\ (Pos(c) \X {j}) \subseteq hold[c]
    /\ (c = winner /\ cs[c] = "paired") => j \in sl
\* (After a switch the sender's connection is the direct carrier's, not the chain's.)
SGone(c, j) == (Pos(c) \X {j}) \cap hold[c] = {} /\ (Legs(c) \X {j}) \cap lv[c] = {}
            /\ ((c = winner /\ cs[c] = "paired" /\ gx.sw = 0) => j \notin sl)
\* Leg l >= 2 joins relays pth[c][l-1] and pth[c][l].
Pair(c, l) == {pth[c][l - 1], pth[c][l]}
RLegs(c) == 2..L(c)
\* Claims, by forwarding relay and pool slot, home took (ForwardLimited sums the slots).
RECURSIVE SumOver(_, _)
SumOver(f, S) == IF S = {} THEN 0 ELSE LET k == CHOOSE x \in S : TRUE IN f[k] + SumOver(f, S \ {k})
HC(r) == SumOver([k \in Conns |-> hc[<<r, k>>]], Conns)
LegDead(c, l, j) == l \in Legs(c) /\ <<l, j>> \notin lv[c]
\* Stripe j without position i: its hold, its inward leg i and outward leg i+1.
DropH(c, i, j) == hold[c] \ {<<i, j>>}
DropL(c, i, j) == lv[c] \ {<<i, j>>, <<i + 1, j>>}
\* Stripes home holds for the session.
HomeHolds == (IF winner = None \/ cs[winner] # "paired" THEN {}
              ELSE {j \in Stripes : <<L(winner), j>> \in hold[winner]})
             \cup (IF dc.h THEN {1} ELSE {})
\* The direct carrier, whole (with the sender's connection of stripe 1).
DWhole == dc.r /\ dc.h /\ dc.l /\ 1 \in sl
\* The receiver's carrier: the chain's stripe 1 whole, or the direct carrier.
CarrierUp(c) == c = winner /\ cs[c] = "paired" /\ ss = "paired" /\ snd = "live" /\ (SWhole(c, 1) \/ DWhole)
\* The issuer's spend key: (pass, share) (Mutant "spend-per-relay": (pass, relay)).
Key(r) == IF Mutant = "spend-per-relay" THEN <<"pass", r>> ELSE <<"pass", "share">>
\* Legs a path can have (the end-ack's index).
LegIdx == 1..(MaxHops + 1)
Spend(r) == [spent |-> iss.spent \cup {Key(r)}, calls |-> iss.calls + 1, tried |-> iss.tried \cup {r}]

\* Sessions relay r counts: other sessions, and the share once, at home.
Count(r) == bg[r] + (IF r = home /\ ss \in Live
                     THEN IF Mutant = "cap-per-stripe" /\ ss = "paired"
                          THEN Cardinality(HomeHolds) ELSE 1
                     ELSE 0)
            + (IF Mutant = "count-conn" THEN Cardinality({x \in pc : r \in x[1]}) ELSE 0)
            + (IF Mutant = "count-forward"
               THEN Cardinality({c \in Claimants :
                      \E i \in 1..L(c) : pth[c][i] = r /\ r # home /\ ({i} \X Stripes) \cap hold[c] # {}})
               ELSE 0)

\* Home ends the session: the sender legs close, home's end of every stripe too.
EndShare(newss) ==
    /\ ss' = newss
    /\ sl' = {}
    /\ IF winner # None /\ cs[winner] = "paired"
       THEN /\ hold' = [hold EXCEPT ![winner] = {x \in @ : x[1] # L(winner)}]
            /\ lv' = [lv EXCEPT ![winner] = {x \in @ : x[1] # L(winner)}]
       ELSE UNCHANGED <<hold, lv>>
    /\ dc' = [dc EXCEPT !.h = FALSE, !.l = FALSE]

Init ==
    /\ home = None /\ ss = "none" /\ snd = "none" /\ sl = {}
    /\ winner = None /\ pairs = 0
    /\ bg = [r \in Relays |-> 0] /\ q = 0 /\ chg = [r \in Relays |-> 0]
    /\ pth = [c \in Claimants |-> <<>>] /\ hold = [c \in Claimants |-> {}]
    /\ lv = [c \in Claimants |-> {}] /\ cs = [c \in Claimants |-> "idle"]
    /\ partial = FALSE /\ rs = {} /\ nf = 0
    /\ tries = [r \in Relays |-> 0] /\ hc = [x \in Relays \X Conns |-> 0] /\ hr = FALSE
    /\ pool = Parts /\ want = [j \in Stripes |-> {}] /\ done = {}
    /\ writes = [p \in Parts |-> 0] /\ att = {} /\ died = FALSE /\ rq = FALSE
    /\ pc = PoolPairs \X Conns /\ on = [c \in Claimants |-> {}]
    /\ ride = {} /\ scoped = TRUE /\ pd = FALSE
    /\ dc = [r |-> FALSE, h |-> FALSE, l |-> FALSE]
    /\ rl = [sn |-> 0, inf |-> <<>>, dlv |-> <<>>, ack |-> 0, rsm |-> {}]
    /\ ro = "none" /\ gx = [sw |-> 0, tk |-> FALSE, dd |-> FALSE, ed |-> FALSE, st |-> FALSE, gp |-> FALSE, aw |-> FALSE]
    /\ iss = [spent |-> {}, calls |-> 0, tried |-> {}]
    /\ ek = [c \in Claimants |-> [w |-> [l \in LegIdx |-> 0], r |-> [l \in LegIdx |-> 0],
             fin |-> [l \in LegIdx |-> FALSE], eof |-> [l \in LegIdx |-> FALSE], ack |-> [l \in LegIdx |-> FALSE]]]

(* The sender opens the share at a listed relay with room (stripe 1's    *)
(* connection); a full relay answers ErrBusy and the sender picks another.*)
Open(r) ==
    /\ ss = "none" /\ r \in Listed
    /\ Mutant = "no-cap" \/ Count(r) < Cap
    /\ home' = r /\ ss' = "open" /\ snd' = "live" /\ sl' = {1}
    /\ iss' = Spend(r)
    /\ UNCHANGED <<winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED <<dc, rl, ro, gx>>
    /\ UNCHANGED ek

(* The sender presents the pass at relay r, which spends it at the issuer *)
(* and fails before the share opens (it dies, or answers busy after the   *)
(* spend); the sender retries the same share at another relay (Open).     *)
OpenFail(r) ==
    /\ Switching /\ ss = "none" /\ iss.tried = {} /\ r \in Listed
    /\ iss' = Spend(r)
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED <<dc, rl, ro, gx>>
    /\ UNCHANGED ek

\* Other sessions open at each relay, inside its cap (a restart drops them).
BgOpen(r) ==
    /\ r \in Listed /\ bg[r] < Cap /\ Count(r) < Cap
    /\ bg' = [bg EXCEPT ![r] = @ + 1]
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sx
    /\ UNCHANGED ek

\* Liveness configs replace BgOpen with NoBg (the cap is the safety configs').
NoBg(r) == FALSE
\* AnonChainPool.cfg replaces Restart with NoRestart (restarts are AnonChain.cfg's).
NoRestart(r) == FALSE

(* A receiver dials any listed relay with the code (and home's id), on    *)
(* stripe 1. The entry sees the client's address: past AttemptCap claims  *)
(* from one source it refuses at the edge ("too many attempts"). All      *)
(* claims of the model come from one source, the worst case (README).     *)
Begin(c, e) ==
    /\ cs[c] = "idle" /\ ss # "none" /\ e \in Listed
    /\ IF tries[e] < AttemptCap \/ Mutant = "no-edge-limit"
       THEN /\ pth' = [pth EXCEPT ![c] = <<e>>]
            /\ hold' = [hold EXCEPT ![c] = {<<0, 1>>, <<1, 1>>}]
            /\ lv' = [lv EXCEPT ![c] = {<<1, 1>>}]
            /\ cs' = [cs EXCEPT ![c] = "fwd"]
            /\ tries' = [tries EXCEPT ![e] = @ + 1]
       ELSE /\ cs' = [cs EXCEPT ![c] = "limited"]
            /\ UNCHANGED <<pth, hold, lv, tries>>
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, partial, rs, nf, hc, hr>>
    /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sx
    /\ UNCHANGED ek

(* The next hop: home itself, or (from the entry only) one listed gateway *)
(* that then goes to home; never past MaxHops legs; only over the pool   *)
(* (so only to a relay that authenticated as listed).                     *)
NextOK(c, n) ==
    LET r == pth[c][L(c)] IN
    /\ Dialable({r, n})
    /\ CASE Mutant = "loop" -> L(c) <= MaxHops
         [] Mutant = "no-hop-limit" -> n \notin Range(pth[c])
         [] OTHER -> L(c) <= MaxHops /\ (n = home \/ (L(c) = 1 /\ n # r))

(* A relay that is not home forwards the claim on stripe 1: a new stream *)
(* on pool connection k to n (dialed if down).                             *)
Forward(c, n) ==
    /\ cs[c] = "fwd" /\ SWhole(c, 1) /\ pth[c][L(c)] # home
    /\ NextOK(c, n)
    /\ \E k \in Conns :
         /\ pc' = pc \cup {<<{pth[c][L(c)], n}, k>>}
         /\ on' = [on EXCEPT ![c] = @ \cup {<<L(c) + 1, 1, k>>}]
    /\ pth' = [pth EXCEPT ![c] = Append(@, n)]
    /\ hold' = [hold EXCEPT ![c] = @ \cup {<<L(c) + 1, 1>>}]
    /\ lv' = [lv EXCEPT ![c] = @ \cup {<<L(c) + 1, 1>>}]
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED <<ride, scoped, pd>> /\ UNCHANGED sx
    /\ UNCHANGED ek

(* Home pairs the first claim that reaches it with the share open; any   *)
(* other is refused: home closes its end, and the close runs back. Home   *)
(* has no client address on a forwarded claim: it limits per forwarding   *)
(* relay (HolderCap), the authenticated peer of the pool connection,     *)
(* summed over all its pool connections (Mutant "limit-per-conn": per     *)
(* connection). A home that restarted answers "code lost", which is not   *)
(* a pairing failure.                                                      *)
Fwd(c) == pth[c][L(c) - 1]
Limited(c, k) == L(c) >= 2 /\ Mutant # "no-holder-limit"
                 /\ IF Mutant = "limit-per-conn" THEN hc[<<Fwd(c), k>>] >= HolderCap
                    ELSE HC(Fwd(c)) >= HolderCap
Arrive(c) == \E k \in Conns :
    /\ cs[c] = "fwd" /\ SWhole(c, 1) /\ pth[c][L(c)] = home
    /\ L(c) >= 2 => <<L(c), 1, k>> \in on[c]
    /\ Mutant = "queue-second" => ss = "open"
    /\ hc' = IF L(c) >= 2 /\ ~Limited(c, k) THEN [hc EXCEPT ![<<Fwd(c), k>>] = @ + 1] ELSE hc
    /\ IF ss = "open" /\ ~Limited(c, k)
       THEN /\ cs' = [cs EXCEPT ![c] = "paired"]
            /\ winner' = c /\ ss' = "paired" /\ pairs' = pairs + 1
            /\ att' = att \cup {<<c, 1>>}
            \* Mutant "chain-spends": the chained claim spends a pass at the issuer, keyed by the claim.
            /\ iss' = IF Mutant = "chain-spends" /\ L(c) >= 2
                      THEN [iss EXCEPT !.spent = @ \cup {<<"pass", c>>}, !.calls = @ + 1]
                      ELSE iss
            /\ UNCHANGED <<hold, lv>>
       ELSE /\ cs' = [cs EXCEPT ![c] = CASE Limited(c, k) -> "limited"
                                          [] ss = "lost" /\ Mutant # "lost-as-refused" -> "lost"
                                          [] OTHER -> "refused"]
            /\ hold' = [hold EXCEPT ![c] = DropH(c, L(c), 1)]
            /\ lv' = [lv EXCEPT ![c] = DropL(c, L(c), 1)]
            /\ UNCHANGED <<winner, ss, pairs, att, iss>>
    /\ UNCHANGED <<home, snd, sl, bg, q, chg, pth, partial, rs, nf, tries, hr>>
    /\ UNCHANGED <<pool, want, done, writes, died, rq>> /\ UNCHANGED px /\ UNCHANGED <<dc, rl, ro>>
    /\ gx' = [gx EXCEPT !.aw = @ \/ (Parking /\ ss = "open" /\ ss' = "paired" /\ sl = {})]
    /\ UNCHANGED ek

(* Stripe j joins the paired session: the receiver dials it along the    *)
(* claim's relays (its own connection on every leg) naming the session;   *)
(* home attaches it and the sender's stripe j. No new pairing and no new  *)
(* admission. Home attaches only a stripe of the paired claim's session   *)
(* (XferAnon: the stripe key is derived from that session's key);         *)
(* Mutant "join-other": home attaches a stripe dialed by another claim.   *)
(* On every relay-relay leg the stripe opens its own stream on a live     *)
(* pool connection of the pair (dialed if down). Mutant "reuse-stream": a relay *)
(* puts the stripe on a live stream another claim opened on that          *)
(* connection (cross-session mixing).                                     *)
Other(c, l, k) == {d \in Claimants \ {c} :
    \E x \in on[d] : <<x[1], x[2]>> \in lv[d] /\ x[3] = k /\ Pair(d, x[1]) = Pair(c, l)}
Join(c, j) ==
    /\ ss = "paired" /\ snd = "live" /\ j \notin sl
    /\ \E s \in Stripes : <<0, s>> \in hold[c]
    /\ L(c) >= 1 /\ pth[c][L(c)] = home
    /\ IF Mutant = "join-other" THEN cs[c] \in {"fwd", "paired"}
       ELSE c = winner /\ cs[c] = "paired"
    /\ SGone(c, j)
    /\ \E f \in [RLegs(c) -> Conns] :
         /\ pc' = pc \cup {<<Pair(c, l), f[l]>> : l \in RLegs(c)}
         /\ on' = [on EXCEPT ![c] = {x \in @ : x[2] # j} \cup {<<l, j, f[l]>> : l \in RLegs(c)}]
         /\ ride' = IF Mutant = "reuse-stream"
                    THEN ride \cup {<<d, c>> : d \in UNION {Other(c, l, f[l]) : l \in RLegs(c)}}
                    ELSE ride
    /\ hold' = [hold EXCEPT ![c] = @ \cup (Pos(c) \X {j})]
    /\ lv' = [lv EXCEPT ![c] = @ \cup (Legs(c) \X {j})]
    /\ sl' = sl \cup {j}
    /\ att' = att \cup {<<c, j>>}
    /\ UNCHANGED <<home, ss, snd, winner, pairs, bg, q, chg, pth, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED <<pool, want, done, writes, died, rq>> /\ UNCHANGED <<scoped, pd>>
    /\ UNCHANGED sx
    /\ UNCHANGED ek

\* The receiver gives stripe j a part from the pool.
Assign(c, j) ==
    /\ c = winner /\ ss = "paired" /\ <<0, j>> \in hold[c] /\ want[j] = {} /\ pool # {}
    /\ \E p \in pool : pool' = pool \ {p} /\ want' = [want EXCEPT ![j] = {p}]
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED <<done, writes, att, died, rq>> /\ UNCHANGED px /\ UNCHANGED sx
    /\ UNCHANGED ek

(* Stripe j moves its part end to end: every connection of the stripe up *)
(* (other stripes may be gone). Only home charges the share's quota.     *)
(* Mutant "half-stripe": a unit moves with a leg of the stripe gone;     *)
(* "no-ack": the part stays the stripe's after it was received.          *)
Stream(c, j) ==
    /\ c = winner /\ cs[c] = "paired" /\ ss = "paired" /\ snd = "live" /\ want[j] # {}
    /\ IF Mutant = "half-stripe"
       THEN <<0, j>> \in hold[c] /\ j \in sl
       ELSE SWhole(c, j)
    /\ q' = q + 1
    /\ chg' = IF Mutant = "charge-hops"
              THEN [r \in Relays |-> IF r \in Range(pth[c]) THEN chg[r] + 1 ELSE chg[r]]
              ELSE [chg EXCEPT ![home] = @ + 1]
    /\ partial' = (partial \/ ~SWhole(c, j))
    /\ done' = done \cup want[j]
    /\ writes' = [p \in Parts |-> IF p \in want[j] THEN writes[p] + 1 ELSE writes[p]]
    /\ want' = IF Mutant = "no-ack" THEN want ELSE [want EXCEPT ![j] = {}]
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, pth, hold, lv, cs, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED <<pool, att, died, rq>> /\ UNCHANGED px /\ UNCHANGED sx
    /\ UNCHANGED ek

(* The receiver has every part (XferAnon Finish): it sends the typed END  *)
(* on a whole stripe, the sender acks it end to end, the session is      *)
(* committed and both ends close every stripe; the relays see the closes.*)
Commit(c) ==
    /\ c = winner /\ cs[c] = "paired" /\ ss = "paired" /\ snd = "live" /\ done = Parts
    /\ Len(rl.dlv) = Recs
    /\ (\E j \in Stripes : SWhole(c, j)) \/ DWhole
    /\ ss' = "committed" /\ snd' = "done" /\ sl' = {}
    /\ hold' = [hold EXCEPT ![c] = {x \in @ : x[1] \notin {0, L(c)}}]
    /\ lv' = [lv EXCEPT ![c] = {x \in @ : x[1] \notin {1, L(c)}}]
    /\ dc' = [r |-> FALSE, h |-> FALSE, l |-> FALSE] /\ ro' = "committed"
    /\ UNCHANGED <<home, winner, pairs, bg, q, chg, pth, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED <<rl, gx, iss>>
    /\ UNCHANGED ek

(* Position i sees a connection of stripe j gone (or, at home, the       *)
(* sender's stripe j or the session gone): it closes its connections of   *)
(* that stripe only. At the receiver, the stripe's unread part goes back  *)
(* to the pool (Mutant "lost-on-death": dropped). Mutant                  *)
(* death.                                                                 *)
(* death.                                                         *)
Sees(c, i, j) ==
    \/ LegDead(c, i, j)
    \/ /\ i < L(c) /\ LegDead(c, i + 1, j)
       /\ ~(Mutant = "keep-half" /\ cs[c] = "refused" /\ i > 0)
       /\ ~(Mutant = "keep-stripe" /\ cs[c] = "paired" /\ i > 0)
    \/ HomePos(c, i) /\ (ss # "paired" \/ j \notin sl)

Cut(c, i, j) ==
    /\ <<i, j>> \in hold[c] /\ Sees(c, i, j)
    /\ IF HomePos(c, i) /\ ss = "paired" /\ Mutant = "stripe-ends-session"
       THEN EndShare("ended")
       ELSE /\ hold' = [hold EXCEPT ![c] = DropH(c, i, j)]
            /\ lv' = [lv EXCEPT ![c] = DropL(c, i, j)]
            /\ sl' = IF HomePos(c, i) THEN sl \ {j} ELSE sl
            /\ UNCHANGED <<ss, dc>>
    /\ IF i = 0 /\ c = winner /\ want[j] # {}
       THEN /\ pool' = IF Mutant = "lost-on-death" THEN pool ELSE pool \cup want[j]
            /\ want' = [want EXCEPT ![j] = {}]
            /\ rq' = TRUE
       ELSE UNCHANGED <<pool, want, rq>>
    /\ UNCHANGED <<home, snd, winner, pairs, bg, q, chg, pth, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED <<done, writes, att, died>> /\ UNCHANGED px /\ UNCHANGED sxd
    /\ UNCHANGED ek

(* Home holds no stripe of the paired session (the last one died), or the *)
(* sender's connection is gone before pairing: the session ends.           *)
(* Mutant "home-keeps-share": home keeps a paired session with no stripe; *)
(* "rearm": home opens the share again (to let the receiver retry).        *)
HomeSees ==
    /\ \/ ss = "open" /\ sl = {}
       \/ ss = "paired" /\ HomeHolds = {} /\ Mutant # "home-keeps-share"
    /\ IF Mutant = "rearm" /\ ss = "paired"
       THEN ss' = "open" /\ sl' = {1} /\ UNCHANGED <<hold, lv, dc>>
       ELSE EndShare("ended")
    /\ UNCHANGED <<home, snd, winner, pairs, bg, q, chg, pth, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sxd
    /\ UNCHANGED ek

\* The sender has no connection to home left: it ends.
SenderSees ==
    /\ snd = "live" /\ sl = {}
    /\ snd' = "ended"
    /\ UNCHANGED <<home, ss, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sx
    /\ UNCHANGED ek

\* The sender cancels: it closes every stripe.
SenderEnd ==
    /\ nf < Faults /\ nf' = nf + 1
    /\ snd = "live"
    /\ snd' = "ended" /\ sl' = {}
    /\ UNCHANGED <<home, ss, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sx
    /\ UNCHANGED ek

\* The receiver cancels: it closes every stripe.
ReceiverEnd(c) ==
    /\ nf < Faults /\ nf' = nf + 1
    /\ (\E j \in Stripes : <<0, j>> \in hold[c]) \/ (c = winner /\ dc.r)
    /\ hold' = [hold EXCEPT ![c] = {x \in @ : x[1] # 0}]
    /\ lv' = [lv EXCEPT ![c] = {x \in @ : x[1] # 1}]
    /\ IF c = winner /\ Switching
       THEN dc' = [dc EXCEPT !.r = FALSE, !.l = FALSE] /\ ro' = "cancelled"
       ELSE UNCHANGED <<dc, ro>>
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, cs, partial, rs>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED <<rl, gx, iss>>
    /\ UNCHANGED ek

\* The share's deadline (AnonShare.tla's timers) at home.
Expire ==
    /\ nf < Faults /\ nf' = nf + 1
    /\ ss \in Live
    /\ EndShare("ended")
    /\ UNCHANGED <<home, snd, winner, pairs, bg, q, chg, pth, cs, partial, rs>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sxd
    /\ UNCHANGED ek

\* One connection of any leg of stripe j dies.
Die(c, l, j) ==
    /\ nf < Faults /\ nf' = nf + 1
    /\ <<l, j>> \in lv[c]
    /\ lv' = [lv EXCEPT ![c] = @ \ {<<l, j>>}]
    /\ died' = (died \/ cs[c] = "paired")
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, cs, partial, rs>>
    /\ UNCHANGED lim /\ UNCHANGED <<pool, want, done, writes, att, rq>> /\ UNCHANGED px /\ UNCHANGED sx
    /\ UNCHANGED ek

\* The sender's connection comes back to the share home kept. Until then
\* HomeSees may end the share (the pause's own bound: spec/SharePark.tla).
\* Mutant "park-rearm": home opens the share again for a sender that is back.
SenderBack ==
    /\ Parking /\ sl = {} /\ snd = "live" /\ ss \in Live /\ sl' = {1}
    /\ ss' = IF Mutant = "park-rearm" THEN "open" ELSE ss
    /\ UNCHANGED <<home, snd, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sx
    /\ UNCHANGED ek

DieSender(j) ==
    /\ nf < Faults /\ nf' = nf + 1
    /\ j \in sl
    /\ sl' = sl \ {j}
    /\ died' = (died \/ ss = "paired")
    /\ UNCHANGED <<home, ss, snd, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs>>
    /\ UNCHANGED lim /\ UNCHANGED <<pool, want, done, writes, att, rq>> /\ UNCHANGED px /\ UNCHANGED sx
    /\ UNCHANGED ek

(* A relay restarts: it forgets every chain and session it held, and its *)
(* connections die. Home forgets the share: the code is lost (burned),    *)
(* and the receiver is told so ("code lost: ask the sender for a new      *)
(* code"), not a pairing failure.                                          *)
Restart(r) ==
    /\ nf < Faults /\ nf' = nf + 1
    /\ r \in Relays
    /\ \/ bg[r] > 0
       \/ r = home /\ ss \in Live
       \/ \E c \in Claimants : \E x \in hold[c] : x[1] > 0 /\ pth[c][x[1]] = r
    /\ LET gone(c) == {i \in Pos(c) \ {0} : pth[c][i] = r} IN
       /\ hold' = [c \in Claimants |-> {x \in hold[c] : x[1] \notin gone(c)}]
       /\ lv' = [c \in Claimants |-> {x \in lv[c] : x[1] \notin UNION {{i, i + 1} : i \in gone(c)}}]
    /\ IF r = home /\ ss \in Live
       THEN /\ ss' = IF Mutant = "lost-as-ended" THEN "ended" ELSE "lost"
            /\ sl' = {} /\ hr' = TRUE
            /\ cs' = IF winner # None /\ cs[winner] = "paired" /\ Mutant # "lost-as-ended"
                     THEN [cs EXCEPT ![winner] = "lost"] ELSE cs
       ELSE UNCHANGED <<ss, sl, hr, cs>>
    /\ dc' = IF r = home THEN [dc EXCEPT !.h = FALSE, !.l = FALSE] ELSE dc
    \* ghost: a relay of the paired chain other than home died (Switching only).
    /\ gx' = [gx EXCEPT !.ed = @ \/ (Switching /\ r # home /\ ss = "paired" /\ winner # None
                                     /\ cs[winner] = "paired" /\ r \in Range(pth[winner]))]
    /\ bg' = [bg EXCEPT ![r] = 0]
    /\ hc' = IF r = home THEN [x \in Relays \X Conns |-> 0] ELSE hc
    /\ rs' = rs \cup {r}
    /\ pc' = {x \in pc : r \notin x[1]}
    /\ UNCHANGED <<home, snd, winner, pairs, q, chg, pth, partial, tries>>
    /\ UNCHANGED xf /\ UNCHANGED <<on, ride, scoped, pd>> /\ UNCHANGED <<rl, ro, iss>>
    /\ UNCHANGED ek

(* Pool connection k of relay pair e dies: every stream on it dies, of    *)
(* every session (each then closes per stripe: Cut; the receiver refetches *)
(* the part, or the session ends with its last stripe: HomeSees). Mutant  *)
(* "pool-death-pair": every connection of the pair dies with it;          *)
(* "pool-death-spares": its streams live on.                               *)
OnConn(c, e, k) == {<<x[1], x[2]>> : x \in {x \in on[c] : Pair(c, x[1]) = e /\ x[3] = k}}
Hit(c, e, k) == lv[c] \cap
    (IF Mutant = "pool-death-pair" THEN UNION {OnConn(c, e, m) : m \in Conns} ELSE OnConn(c, e, k))
PoolDie(e, k) ==
    /\ nf < Faults /\ nf' = nf + 1
    /\ <<e, k>> \in pc
    /\ pc' = pc \ {<<e, k>>}
    /\ lv' = IF Mutant = "pool-death-spares" THEN lv ELSE [c \in Claimants |-> lv[c] \ Hit(c, e, k)]
    /\ scoped' = (scoped /\ \A c \in Claimants : Hit(c, e, k) \subseteq OnConn(c, e, k))
    /\ pd' = (pd \/ (winner # None /\ cs[winner] = "paired" /\ Hit(winner, e, k) # {}))
    /\ died' = (died \/ (winner # None /\ cs[winner] = "paired" /\ Hit(winner, e, k) # {}))
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, cs, partial, rs>>
    /\ UNCHANGED lim /\ UNCHANGED <<pool, want, done, writes, att, rq>> /\ UNCHANGED <<on, ride>>
    /\ UNCHANGED sx
    /\ UNCHANGED ek

-----------------------------------------------------------------------------
(* The chain to single switch (Switching; README "The chain to single     *)
(* switch"). The receiver's records (Recs of them, in order) ride its      *)
(* carrier: the chain's stripe 1, or after a switch the direct carrier     *)
(* receiver-home. CarrierResume/AnonAck: the sender resends from its acked *)
(* point in order; the receiver drops a record at or below its last. Per    *)
(* hop the share's rules (ShareCore.tla): a live leg delivers in order or   *)
(* dies; a dropping relay loses a record only with a later one behind it,  *)
(* so the receiver sees the gap, delivers only its next offset and asks a  *)
(* RESUME from it; nothing resends on a stall (a slow hop is not loss).     *)
Send(c) ==
    /\ CarrierUp(c) /\ rl.sn < Recs
    /\ rl' = [rl EXCEPT !.sn = @ + 1, !.inf = Append(@, rl.sn + 1)]
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED <<dc, ro, gx, iss>>
    /\ UNCHANGED ek

\* Mutants "no-dedup": the receiver keeps a duplicate; "no-gap-check": it
\* keeps a record past a gap as its next.
Deliver(c) ==
    /\ CarrierUp(c) /\ rl.inf # <<>>
    /\ LET h == Head(rl.inf) IN
       CASE h <= Len(rl.dlv) /\ Mutant # "no-dedup" ->
              rl' = [rl EXCEPT !.inf = Tail(@)] /\ gx' = [gx EXCEPT !.dd = TRUE]
         [] h > Len(rl.dlv) + 1 /\ Mutant # "no-gap-check" ->
              rl' = [rl EXCEPT !.inf = Tail(@), !.rsm = @ \cup {Len(rl.dlv)}] /\ UNCHANGED gx
         [] OTHER ->
              rl' = [rl EXCEPT !.inf = Tail(@), !.dlv = Append(@, h)] /\ UNCHANGED gx
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED <<dc, ro, iss>>
    /\ UNCHANGED ek

\* A RESUME reaches the sender: it resends from the receiver's offset.
ResumeBack(c) ==
    /\ CarrierUp(c) /\ rl.rsm # {}
    /\ \E o \in rl.rsm :
         rl' = [rl EXCEPT !.sn = o, !.ack = IF o > @ THEN o ELSE @, !.rsm = @ \ {o}]
    /\ gx' = [gx EXCEPT !.gp = TRUE]
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED <<dc, ro, iss>>
    /\ UNCHANGED ek

\* A dropping relay on the carrier's hops loses a record with a later one
\* behind it (the gap shows); a tail loss is a leg's death.
LoseRec(c) ==
    /\ nf < Faults /\ nf' = nf + 1
    /\ CarrierUp(c)
    /\ \E i \in 1..Len(rl.inf) :
         /\ \E j \in i + 1..Len(rl.inf) : rl.inf[j] > rl.inf[i]
         /\ rl' = [rl EXCEPT !.inf = SubSeq(@, 1, i - 1) \o SubSeq(@, i + 1, Len(@))]
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED <<dc, ro, gx, iss>>
    /\ UNCHANGED ek

\* Mutant "stall-resend": with records on their way and none acked, the
\* sender takes the quiet for a loss and resends from its acked one.
StallResend(c) ==
    /\ Mutant = "stall-resend"
    /\ CarrierUp(c) /\ rl.inf # <<>> /\ rl.ack < rl.sn
    /\ rl' = [rl EXCEPT !.sn = rl.ack]
    /\ gx' = [gx EXCEPT !.st = TRUE]
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED <<dc, ro, iss>>
    /\ UNCHANGED ek

\* The receiver's ack reaches the sender (it may lag: the switch resends from it).
AckBack(c) ==
    /\ CarrierUp(c) /\ rl.ack < Len(rl.dlv)
    /\ rl' = [rl EXCEPT !.ack = Len(rl.dlv)]
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED <<dc, ro, gx, iss>>
    /\ UNCHANGED ek

(* The receiver's carrier broke (it holds neither the chain's stripe nor  *)
(* a direct carrier): it re-dials its carrier directly at home (the        *)
(* "relay" alt) with the same end token; no claim, no pass. Home serves it *)
(* as a takeover: it closes the old carrier's leg at home first (the       *)
(* stream reset runs back to the entry: Cut), then splices the new one to  *)
(* the sender; the sender resends from its acked record, in-flight records *)
(* of the old carrier are gone (and the RESUMEs on it). Mutant            *)
(* "no-takeover": home keeps the old leg. (The old mutant resume-no-ack,   *)
(* the sender going on from its next record, is no bug any more: the gap   *)
(* it leaves is seen and resent from the receiver's offset; no-gap-check  *)
(* puts back the check that heals it.)                                    *)
Redial(c) ==
    /\ Switching /\ c = winner /\ cs[c] = "paired" /\ ro = "none"
    /\ ss = "paired" /\ snd = "live"
    /\ 1 \in sl \/ (Parking /\ gx.sw < 2) \* home takes it for a share whose sender is away; twice bounds the model
    /\ \A j \in Stripes : <<0, j>> \notin hold[c]
    /\ ~dc.r
    /\ IF Mutant = "no-takeover"
       THEN UNCHANGED <<hold, lv>>
       ELSE /\ hold' = [hold EXCEPT ![c] = {x \in @ : x[1] # L(c)}]
            /\ lv' = [lv EXCEPT ![c] = {x \in @ : x[1] # L(c)}]
    /\ dc' = [r |-> TRUE, h |-> TRUE, l |-> TRUE]
    /\ rl' = [rl EXCEPT !.sn = rl.ack, !.inf = <<>>, !.rsm = {}]
    /\ gx' = [gx EXCEPT !.sw = @ + 1, !.tk = @ \/ (\E j \in Stripes : <<L(c), j>> \in hold[c])]
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED <<ro, iss>>
    /\ UNCHANGED ek

\* The direct carrier's connection dies.
DieDirect ==
    /\ nf < Faults /\ nf' = nf + 1
    /\ dc.l
    /\ dc' = [dc EXCEPT !.l = FALSE]
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sxd
    /\ UNCHANGED ek

(* An end of the direct carrier sees it gone (home: also the session or   *)
(* the sender's connection gone) and closes its end. Mutant              *)
(* "keep-direct": home keeps a dead direct carrier.                        *)
DCut(e) ==
    /\ dc[e]
    /\ IF e = "r" THEN ~dc.l ELSE (~dc.l /\ Mutant # "keep-direct") \/ ss # "paired" \/ 1 \notin sl
    /\ dc' = [dc EXCEPT ![e] = FALSE, !.l = FALSE]
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sxd
    /\ UNCHANGED ek

(* The receiver, with no carrier, finds the share over at home (ended, or *)
(* home died: its re-dial is refused): "share ended, send again"; the      *)
(* partial file is not kept. Mutant "lost-committed": after home died the  *)
(* receiver keeps what it has as complete.                                 *)
RecvEnds(c) ==
    /\ Switching /\ c = winner /\ ro = "none" /\ ss \in {"ended", "lost"}
    /\ \A j \in Stripes : <<0, j>> \notin hold[c]
    /\ ~dc.r
    /\ ro' = IF Mutant = "lost-committed" /\ ss = "lost" THEN "committed" ELSE "send-again"
    /\ UNCHANGED <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>
    /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED <<dc, rl, gx, iss>>
    /\ UNCHANGED ek

-----------------------------------------------------------------------------
(* The hop end-ack (EndAck; README "The hop end-ack"). The receiver's     *)
(* last upward bytes and its half close run up its carrier, stripe 1 of   *)
(* the paired chain: leg 1 is TCP, every relay-relay leg a quiclink stream *)
(* on an ALPNEndAck connection. A relay passes the end on with            *)
(* CloseWriteSync (peerlink.Join: the entry's splice; a gateway's          *)
(* Forward); its sync returns nil only at the far end's 'E'. Home's        *)
(* ServeStream reads to the FIN and acknowledges it ('R', 'E'); a gateway  *)
(* holds its inward leg's ack (HoldEndAck) until its own outward sync      *)
(* returned nil (AckEnd). One unit stands for the bytes; a leg's death     *)
(* stops its end (no 'E' ever comes: the sync fails).                      *)
EUp(c, l) == <<l, 1>> \in lv[c]
EAt(c, i) == <<i, 1>> \in hold[c]
ECarrier(c) == EndAck /\ c = winner /\ cs[c] = "paired" /\ ss = "paired"
noek == <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf>>

\* The receiver writes its last upward unit onto leg 1 ...
UpWrite(c) ==
    /\ ECarrier(c) /\ EAt(c, 0) /\ EUp(c, 1) /\ ~ek[c].fin[1] /\ ek[c].w[1] = 0
    /\ ek' = [ek EXCEPT ![c].w[1] = 1]
    /\ UNCHANGED noek /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sx

\* ... and half-closes it (CloseWrite: a FIN after every unit).
UpFin(c) ==
    /\ ECarrier(c) /\ EAt(c, 0) /\ EUp(c, 1) /\ ~ek[c].fin[1]
    /\ ek' = [ek EXCEPT ![c].fin[1] = TRUE]
    /\ UNCHANGED noek /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sx

\* Relay i (entry or gateway) copies a unit from leg i onto leg i+1 (Join).
HopCopy(c, i) ==
    /\ ECarrier(c) /\ i \in 1..(L(c) - 1) /\ EAt(c, i) /\ EUp(c, i) /\ EUp(c, i + 1)
    /\ ek[c].r[i] < ek[c].w[i]
    /\ ek' = [ek EXCEPT ![c].r[i] = @ + 1, ![c].w[i + 1] = @ + 1]
    /\ UNCHANGED noek /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sx

(* Relay i reads leg i's FIN after every unit and passes it on: its       *)
(* CloseWriteSync on leg i+1 starts; it holds leg i's ack. Mutant         *)
(* "sync-before-ack": CloseWriteSync returns nil at its CloseWrite, before *)
(* the far end's 'E'.                                                     *)
HopFin(c, i) ==
    /\ ECarrier(c) /\ i \in 1..(L(c) - 1) /\ EAt(c, i) /\ EUp(c, i) /\ EUp(c, i + 1)
    /\ ek[c].fin[i] /\ ek[c].r[i] = ek[c].w[i] /\ ~ek[c].eof[i]
    /\ ek' = [ek EXCEPT ![c].eof[i] = TRUE, ![c].fin[i + 1] = TRUE,
                        ![c].ack[i + 1] = (Mutant = "sync-before-ack")]
    /\ UNCHANGED noek /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sx

\* Home reads a unit off its inward leg (ServeStream).
HomeRead(c) ==
    /\ ECarrier(c) /\ L(c) >= 1 /\ EAt(c, L(c)) /\ EUp(c, L(c))
    /\ ek[c].r[L(c)] < ek[c].w[L(c)]
    /\ ek' = [ek EXCEPT ![c].r[L(c)] = @ + 1]
    /\ UNCHANGED noek /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sx

(* Home reads the FIN after every unit and acknowledges it ('R', 'E': no  *)
(* hold at an end); over a relay-relay leg the 'E' reaches the hop's sync. *)
HomeEnd(c) ==
    /\ ECarrier(c) /\ L(c) >= 1 /\ EAt(c, L(c)) /\ EUp(c, L(c))
    /\ ek[c].fin[L(c)] /\ ek[c].r[L(c)] = ek[c].w[L(c)] /\ ~ek[c].eof[L(c)]
    /\ ek' = [ek EXCEPT ![c].eof[L(c)] = TRUE, ![c].ack[L(c)] = L(c) >= 2]
    /\ UNCHANGED noek /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sx

(* A gateway's outward CloseWriteSync returned nil: it acknowledges its    *)
(* inward leg's end (AckEnd; the entry's inward leg is TCP: no ack).       *)
(* Mutant "hop-acks-early": the gateway acknowledges once it passed the    *)
(* end on, without its outward sync.                                       *)
HopAck(c, i) ==
    /\ ECarrier(c) /\ i \in 2..(L(c) - 1) /\ EAt(c, i) /\ EUp(c, i)
    /\ ek[c].eof[i] /\ ~ek[c].ack[i]
    /\ ek[c].ack[i + 1] \/ Mutant = "hop-acks-early"
    /\ ek' = [ek EXCEPT ![c].ack[i] = TRUE]
    /\ UNCHANGED noek /\ UNCHANGED lim /\ UNCHANGED xf /\ UNCHANGED px /\ UNCHANGED sx

Next ==
    \/ \E r \in Relays : Open(r) \/ OpenFail(r) \/ BgOpen(r) \/ Restart(r)
    \/ \E c \in Claimants :
         \/ \E e \in Listed : Begin(c, e)
         \/ \E n \in Relays : Forward(c, n)
         \/ Arrive(c) \/ ReceiverEnd(c) \/ Commit(c)
         \/ Send(c) \/ Deliver(c) \/ AckBack(c) \/ Redial(c) \/ RecvEnds(c)
         \/ ResumeBack(c) \/ LoseRec(c) \/ StallResend(c)
         \/ UpWrite(c) \/ UpFin(c) \/ HomeRead(c) \/ HomeEnd(c)
         \/ \E i \in 1..MaxHops : HopCopy(c, i) \/ HopFin(c, i) \/ HopAck(c, i)
         \/ \E j \in Stripes :
              \/ Join(c, j) \/ Assign(c, j) \/ Stream(c, j)
              \/ \E i \in Pos(c) : Cut(c, i, j)
              \/ \E l \in Legs(c) : Die(c, l, j)
    \/ HomeSees \/ SenderSees \/ SenderBack \/ SenderEnd \/ Expire
    \/ \E j \in Stripes : DieSender(j)
    \/ \E e \in PoolPairs, k \in Conns : PoolDie(e, k)
    \/ DieDirect \/ DCut("r") \/ DCut("h")

(* Fairness: the relays and ends act on what they see (forward, pair or  *)
(* refuse, close, fetch, commit); deaths, ends, restarts, joins and other *)
(* sessions are the environment's.                                       *)
Fairness ==
    /\ \A c \in Claimants :
         /\ WF_vars(\E n \in Relays : Forward(c, n))
         /\ WF_vars(Arrive(c))
         /\ WF_vars(Commit(c))
         /\ WF_vars(\E j \in Stripes : Assign(c, j))
         /\ \A j \in Stripes :
              /\ WF_vars(Stream(c, j))
              /\ \A i \in 0..(MaxHops + 2) : WF_vars(i \in Pos(c) /\ Cut(c, i, j))
    /\ WF_vars(HomeSees) /\ WF_vars(SenderSees)
    /\ WF_vars(DCut("r")) /\ WF_vars(DCut("h"))

Spec == Init /\ [][Next]_vars

\* TLC's VIEW: a stream entry of a dead leg is never read again (every use
\* of on[c] is filtered by lv[c], Join replaces a stripe's entries).
View == <<home, ss, snd, sl, winner, pairs, bg, q, chg, pth, hold, lv, cs, partial, rs, nf,
          tries, hc, hr, pool, want, done, writes, att, died, rq, pc,
          [c \in Claimants |-> {x \in on[c] : <<x[1], x[2]>> \in lv[c]}], ride, scoped, pd,
          dc, rl, ro, gx, iss, ek>>
LiveSpec == Spec /\ Fairness

-----------------------------------------------------------------------------
TypeOK ==
    /\ home \in Relays \cup {None}
    /\ ss \in {"none", "open", "paired", "ended", "lost", "committed"}
    /\ snd \in {"none", "live", "ended", "done"} /\ sl \subseteq Stripes
    /\ winner \in Claimants \cup {None}
    /\ pool \subseteq Parts /\ done \subseteq Parts /\ want \in [Stripes -> SUBSET Parts]
    /\ \A c \in Claimants : cs[c] \in {"idle", "fwd", "paired", "refused", "limited", "lost"}
                            /\ hold[c] \subseteq Pos(c) \X Stripes
                            /\ lv[c] \subseteq Legs(c) \X Stripes
                            /\ on[c] \subseteq Legs(c) \X Stripes \X Conns
    /\ pc \subseteq PoolPairs \X Conns
    /\ dc \in [r : BOOLEAN, h : BOOLEAN, l : BOOLEAN]
    /\ ro \in {"none", "committed", "send-again", "cancelled"}
    /\ rl.sn \in 0..Recs /\ rl.ack \in 0..Recs /\ rl.rsm \subseteq 0..Recs
    /\ \A c \in Claimants : ek[c] \in [w : [LegIdx -> 0..1], r : [LegIdx -> 0..1], fin : [LegIdx -> BOOLEAN],
                                       eof : [LegIdx -> BOOLEAN], ack : [LegIdx -> BOOLEAN]]

\* A code pairs at most once, across all relays (stripes join, never pair).
PairOnce == pairs <= 1

\* No claim crosses more than MaxHops relay-to-relay legs.
HopsBounded == \A c \in Claimants : L(c) <= MaxHops + 1

\* No claim visits a relay twice.
NoLoop == \A c \in Claimants : Cardinality(Range(pth[c])) = L(c)

\* A relay forwards only to listed relays.
ListedOnly == \A c \in Claimants : Range(pth[c]) \subseteq Listed

\* No relay admits past its cap ...
CapHonoured == \A r \in Relays : Count(r) <= Cap

\* ... and a chained session counts once, at home, whatever its stripes.
CountedOnce == \A r \in Relays : Count(r) = bg[r] + (IF r = home /\ ss \in Live THEN 1 ELSE 0)

\* The quota is charged once, at home.
QuotaOnce == \A r \in Relays : chg[r] = IF r = home THEN q ELSE 0

\* No unit moves on a stripe with a connection gone.
StreamWhole == ~partial

\* Every stripe home attached belongs to the paired claim's session.
JoinOwn == \A x \in att : x[1] = winner

\* Every part is received, in the pool, or with exactly one stripe (none
\* lost on a stripe's death); none received twice.
Accounted ==
    /\ \A p \in Parts : p \in done \/ p \in pool \/ \E j \in Stripes : p \in want[j]
    /\ \A j \in Stripes : want[j] \cap pool = {}
    /\ \A j, k \in Stripes : j # k => want[j] \cap want[k] = {}
Once == \A p \in Parts : writes[p] <= 1

\* An entry takes at most AttemptCap claims from one source; home takes at
\* most HolderCap forwarded claims via one forwarding relay.
ForwardLimited == \A r \in Relays : tries[r] <= AttemptCap /\ HC(r) <= HolderCap

\* Pool connections join listed (authenticated) relays only.
PoolAuthed == \A x \in pc : x[1] \subseteq Listed

\* A live relay-relay stream rides a live pool connection: a pool death
\* kills every stream on it ...
StreamOnPool == \A c \in Claimants : \A x \in on[c] :
    <<x[1], x[2]>> \in lv[c] => <<Pair(c, x[1]), x[3]>> \in pc

\* ... and only those: other connections' streams live on.
PoolDeathScoped == scoped

\* A stream carries one session's data: never another claim's.
NoMix == \A x \in ride : x[1] = x[2]

(* A home restart is its own outcome: only it tells a claim "code lost";  *)
(* the paired claim learns it; a refusal (pairing failure) means another  *)
(* claim paired or the share ended before the restart.                    *)
LostDistinct ==
    /\ \A c \in Claimants : cs[c] = "lost" => hr /\ ss = "lost"
    /\ hr /\ winner # None => cs[winner] = "lost"
    /\ \A c \in Claimants : cs[c] = "refused" => winner \notin {None, c} \/ (ss = "ended" /\ ~hr)

\* The chain to single switch (AnonChainSwitch.cfg).
\* The receiver's delivered records are a prefix of the sender's sent ones
\* (1, 2, ..., in order), across any number of switches.
NoLossDupReorder == Len(rl.dlv) <= Recs /\ \A i \in 1..Len(rl.dlv) : rl.dlv[i] = i

\* A resend never fires on a stall, only on a gap the receiver saw or a re-dial.
NoStallResend == ~gx.st

(* After a switch home holds one carrier for the receiver: never the     *)
(* direct one and a leg (or its hold) of the old chain together. (The     *)
(* entry's half closes when it sees the reset: liveness NoOrphanLeg.)     *)
NoOrphanLegSafe == winner # None /\ dc.h =>
    \A j \in Stripes : <<L(winner), j>> \notin hold[winner] /\ <<L(winner), j>> \notin lv[winner]

(* A relay dying mid-chain: the receiver commits only with every record   *)
(* (no partial file kept as complete), never after home died; once the    *)
(* share ended or home died the receiver hears "send again" (or it had    *)
(* cancelled); the sender is done only with the receiver's commit.        *)
MidChainDeath ==
    /\ ro = "committed" => Len(rl.dlv) = Recs /\ done = Parts /\ ~hr
    /\ ss \in {"ended", "lost"} => ro \in {"none", "send-again", "cancelled"}
    /\ snd = "done" => ro = "committed"

\* The issuer holds one spend of the pass, across every hop, re-dial and retry.
PassSpentOnce == Cardinality(iss.spent) <= 1 /\ (ss # "none" => Cardinality(iss.spent) = 1)

(* The hop end-ack (AnonChainEndAck.cfg). A relay's CloseWriteSync on    *)
(* relay-relay leg l returns nil only once every relay after it, home     *)
(* included, read every unit written onto l and the FIN: no data lost at  *)
(* a hop's end ...                                                         *)
EndAckTruth == \A c \in Claimants : \A l \in 2..L(c) : ek[c].ack[l] =>
    \A m \in l..L(c) : ek[c].eof[m] /\ ek[c].r[m] = ek[c].w[l]
\* ... and a gateway acknowledges its inward end only after its outward sync returned nil.
HopHoldsAck == \A c \in Claimants : \A i \in 2..(L(c) - 1) : ek[c].ack[i] => ek[c].ack[i + 1]

\* Liveness (LiveSpec).
Gone(c) == hold[c] = {} /\ lv[c] = {}
SSome(c, j) == ~SGone(c, j)

\* A refused, limited or lost (or orphaned) forwarded claim is torn down at every relay.
NoOrphanHalf == \A c \in Claimants : [](cs[c] \in {"refused", "limited", "lost"} => <>Gone(c))

\* A stripe with a connection gone is torn down on every leg (and only it).
NoOrphanLeg == /\ \A c \in Claimants, j \in Stripes :
                    [](SSome(c, j) /\ ~SWhole(c, j) /\ cs[c] # "fwd" => <>SGone(c, j))
               \* a dead direct carrier closes at both ends, or a re-dial's takeover replaced it
               /\ [](~dc.l /\ (dc.r \/ dc.h) => <>(dc.l \/ (~dc.r /\ ~dc.h)))

\* The session ends: once no stripe is whole, or it ended, lost or
\* committed, every connection closes and the session is over.
AllGone == \A c \in Claimants : Gone(c)
SessionEnds ==
    [](ss \notin {"none", "open"} /\ (\A c \in Claimants, j \in Stripes : ~SWhole(c, j))
       => <>(ss \in {"ended", "lost", "committed"} /\ sl = {} /\ AllGone))

\* With a live stripe path and no more faults, the session commits.
Commits ==
    [](ss = "paired" /\ nf = Faults /\ (\E c \in Claimants, j \in Stripes : c = winner /\ SWhole(c, j))
       => <>(ss = "committed"))

\* A claimed share either pairs or ends.
ClaimSettles == \A c \in Claimants :
    [](cs[c] = "fwd" => <>(cs[c] = "paired" \/ Gone(c)))

\* Witnesses (non-vacuity): each must be violated.
WitnessChained == ~(\E c \in Claimants : cs[c] = "paired" /\ L(c) = MaxHops + 1)
WitnessBusy == ~(ss # "none" /\ \E r \in Listed : r # home /\ bg[r] = Cap)
WitnessRefused == ~(\E c \in Claimants : cs[c] = "refused" /\ L(c) >= 2)
WitnessParallel == ~(winner # None /\ L(winner) >= 2 /\ \A j \in Stripes : SWhole(winner, j))
WitnessSurvived == ~(ss = "committed" /\ died /\ L(winner) >= 2)
WitnessRefetched == ~(ss = "committed" /\ rq)
WitnessRestartTorn == ~(\E c \in Claimants :
    cs[c] = "paired" /\ L(c) >= 2 /\ pth[c][1] \in rs /\ Gone(c) /\ ss = "ended")
WitnessEdgeLimited == ~(\E c \in Claimants : cs[c] = "limited" /\ L(c) = 0)
WitnessHolderLimited == ~(\E c \in Claimants : cs[c] = "limited" /\ L(c) >= 2)
WitnessLost == ~(\E c, d \in Claimants : c # d /\ cs[c] = "lost" /\ cs[d] = "lost" /\ Gone(c) /\ Gone(d))
\* Two claims' live streams on one pool connection (the pool is shared).
WitnessShared == ~(\E c, d \in Claimants : c # d /\ \E x \in on[c], y \in on[d] :
    <<x[1], x[2]>> \in lv[c] /\ <<y[1], y[2]>> \in lv[d] /\ x[3] = y[3] /\ Pair(c, x[1]) = Pair(d, y[1]))
\* Committed over a chain after a pool death killed one of its streams.
WitnessPoolSurvived == ~(ss = "committed" /\ pd)
\* AnonChainSwitch.cfg: committed after a chain to single switch (NoLossDupReorder,
\* MidChainDeath); after the entry died; after a duplicate was dropped; after a
\* takeover closed a leg home still held (NoOrphanLegSafe); after a second
\* re-dial while direct; home died and the receiver told "send again"
\* (MidChainDeath); the pass presented twice, spent once (PassSpentOnce).
WitnessSwitched == ~(ro = "committed" /\ gx.sw >= 1 /\ L(winner) >= 2)
WitnessEntryDied == ~(ro = "committed" /\ gx.ed)
WitnessResent == ~(ro = "committed" /\ gx.dd)
\* AnonChainPark.cfg: committed over a chain, the claim paired while the sender was away.
WitnessParked == ~(ro = "committed" /\ gx.aw /\ L(winner) >= 2)
WitnessGapResent == ~(ro = "committed" /\ gx.gp)
WitnessTakeover == ~(ro = "committed" /\ gx.tk)
WitnessRedialDirect == ~(ro = "committed" /\ gx.sw >= 2)
WitnessHomeDied == ~(hr /\ ro = "send-again" /\ snd = "ended" /\ L(winner) >= 2)
WitnessRespent == ~(ro = "committed" /\ iss.calls >= 2)
\* AnonChainEndAck.cfg: the entry's sync returned nil over a gateway, a unit carried.
WitnessEndAcked == ~(\E c \in Claimants : L(c) = MaxHops + 1 /\ ek[c].ack[2] /\ ek[c].w[1] = 1)
\* Relays, claims and pool slots are interchangeable (safety configs only).
Sym == Permutations(Listed) \cup Permutations(Claimants) \cup Permutations(Conns)
=============================================================================

-------------------------------- MODULE Knock --------------------------------
(***************************************************************************)
(* Knock: receive later without stored bytes (core/knock). A sender parks *)
(* a share on the relay: its nf1 rid and an anonymous push token, proved  *)
(* by the address's registration proof; it may then go offline. A         *)
(* receiver whose open finds the sender offline knocks: the relay keeps a *)
(* pending request (the rid, the receiver's ephemeral contact, an expiry; *)
(* never file bytes or names) and pushes the token (the push names        *)
(* nothing). The sender, online again, answers a pending request: the     *)
(* relay wakes only the receiver waiting on that contact and forgets the  *)
(* request; the transfer then runs on the normal path, end to end         *)
(* encrypted (NF1Anon.tla, NF1Claim.tla). Requests expire at their TTL; a *)
(* duplicate knock of the same contact keeps the one request; a share     *)
(* holds at most Cap requests; a revoked share forgets its requests and   *)
(* takes no knock.                                                        *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    R,       \* receivers; each knocks with its own ephemeral contact
    MaxT,    \* time 0..MaxT
    TTL,     \* a pending request's lifetime
    Cap,     \* pending requests a share holds at once
    Mutant   \* "none", or a bug put back (spec/README.md)

VARIABLES
    now,     \* the relay's clock
    share,   \* "none", "open" (parked), "revoked"
    online,  \* the sender is connected to the relay
    pending, \* the relay's pending requests: [c (contact), x (expiry), d (payload kept)]
    pushed,  \* pushes sent to the sender's push token: [d (payload)]
    rcv,     \* each receiver: "idle", "waiting" (knocked), "gone", "answered"
    bad,     \* ghost: rules broken
    act      \* the last step, for the witnesses

vars == <<now, share, online, pending, pushed, rcv, bad, act>>

Payload == {"none", "name", "contact"}
Req == [c : R, x : 0..(MaxT + TTL + 1), d : Payload]

TypeOK ==
    /\ now \in 0..MaxT
    /\ share \in {"none", "open", "revoked"}
    /\ online \in BOOLEAN
    /\ pending \subseteq Req
    /\ pushed \subseteq [d : Payload]
    /\ rcv \in [R -> {"idle", "waiting", "gone", "answered"}]
    /\ bad \subseteq {"misrouted", "late", "after-revoke"}

Init ==
    /\ now = 0
    /\ share = "none"
    /\ online = FALSE
    /\ pending = {}
    /\ pushed = {}
    /\ rcv = [r \in R |-> "idle"]
    /\ bad = {}
    /\ act = "init"

Live(p) == now < p.x

\* Time passes; the relay treats a request at its expiry as gone (lookups
\* check the expiry, the sweep only frees memory).
Tick ==
    /\ now < MaxT
    /\ now' = now + 1
    /\ pending' = IF Mutant = "no-expiry" THEN pending ELSE {p \in pending : now + 1 < p.x}
    /\ act' = IF \E p \in pending : p.x <= now + 1 THEN "expired" ELSE "tick"
    /\ UNCHANGED <<share, online, pushed, rcv, bad>>

\* The sender parks its share (share id, push token, secret verifier).
Park ==
    /\ share = "none"
    /\ share' = "open"
    /\ act' = "park"
    /\ UNCHANGED <<now, online, pending, pushed, rcv, bad>>

Connect ==
    /\ ~online
    /\ online' = TRUE
    /\ act' = "connect"
    /\ UNCHANGED <<now, share, pending, pushed, rcv, bad>>

Disconnect ==
    /\ online
    /\ online' = FALSE
    /\ act' = "disconnect"
    /\ UNCHANGED <<now, share, pending, pushed, rcv, bad>>

\* A receiver knocks with its contact (again, after a lost reply: the same
\* contact). The relay refuses a share not parked or revoked, and a share
\* at its cap; a duplicate keeps the one request.
Knock(r) ==
    /\ rcv[r] \in {"idle", "waiting"}
    /\ LET open == share = "open" \/ (Mutant = "knock-revoked" /\ share = "revoked")
           dup == \E p \in pending : p.c = r /\ Live(p)
           full == Mutant /= "no-cap" /\ Cardinality(pending) >= Cap
           x == IF Mutant = "ttl-long" THEN now + TTL + 1 ELSE now + TTL
           d == IF Mutant = "store-name" THEN "name" ELSE "none"
       IN IF ~open
          THEN /\ act' = "refused"
               /\ UNCHANGED <<pending, pushed, rcv, bad>>
          ELSE IF dup /\ Mutant /= "dup-adds"
          THEN /\ act' = "dup"
               /\ rcv' = [rcv EXCEPT ![r] = "waiting"]
               /\ UNCHANGED <<pending, pushed, bad>>
          ELSE IF full
          THEN /\ act' = "busy"
               /\ UNCHANGED <<pending, pushed, rcv, bad>>
          ELSE /\ pending' = pending \cup {[c |-> r, x |-> x, d |-> d]}
               /\ rcv' = [rcv EXCEPT ![r] = "waiting"]
               /\ pushed' = pushed \cup {[d |-> IF Mutant = "push-contact" THEN "contact" ELSE "none"]}
               /\ bad' = IF share = "revoked" THEN bad \cup {"after-revoke"} ELSE bad
               /\ act' = "knock-pushed"
    /\ UNCHANGED <<now, share, online>>

\* A receiver closes the page or app; the relay learns it only at the TTL.
Leave(r) ==
    /\ rcv[r] = "waiting"
    /\ rcv' = [rcv EXCEPT ![r] = "gone"]
    /\ act' = "leave"
    /\ UNCHANGED <<now, share, online, pending, pushed, bad>>

\* The online sender answers the pending request of contact c: the relay
\* takes the request and hands the answer to the receiver waiting on c
\* (dropped when it left). Mutants: delivered to another waiting receiver,
\* or answered with no live request.
Answer(c) ==
    /\ online
    /\ share = "open"
    /\ \/ \E p \in pending : p.c = c /\ Live(p)
       \/ Mutant = "answer-late" /\ rcv[c] = "waiting"
    /\ LET to == IF Mutant = "answer-any" /\ \E r \in R \ {c} : rcv[r] = "waiting"
                 THEN CHOOSE r \in R \ {c} : rcv[r] = "waiting"
                 ELSE c
           live == \E p \in pending : p.c = c /\ Live(p)
       IN /\ pending' = {p \in pending : p.c /= c}
          /\ IF rcv[to] = "waiting"
             THEN /\ rcv' = [rcv EXCEPT ![to] = "answered"]
                  /\ bad' = bad \cup (IF to /= c THEN {"misrouted"} ELSE {})
                                \cup (IF ~live THEN {"late"} ELSE {})
                  /\ act' = "answered"
             ELSE /\ act' = "dropped"
                  /\ UNCHANGED <<rcv, bad>>
    /\ UNCHANGED <<now, share, online, pushed>>

\* The sender revokes the share: the relay forgets it and its requests.
Revoke ==
    /\ share = "open"
    /\ share' = "revoked"
    /\ pending' = IF Mutant = "revoke-keeps" THEN pending ELSE {}
    /\ act' = "revoke"
    /\ UNCHANGED <<now, online, pushed, rcv, bad>>

Next ==
    \/ Tick \/ Park \/ Connect \/ Disconnect \/ Revoke
    \/ \E r \in R : Knock(r) \/ Leave(r) \/ Answer(r)

Spec == Init /\ [][Next]_vars

\* The relay keeps no file bytes or names, and a push names nothing but
\* the share (no receiver contact).
NoBytes ==
    /\ \A p \in pending : p.d = "none"
    /\ \A m \in pushed : m.d = "none"
\* A request never outlives its TTL.
WithinTTL == \A p \in pending : now < p.x /\ p.x <= now + TTL
\* One request per contact; at most Cap per share.
OneKnock == \A p, q \in pending : p.c = q.c => p = q
Capped == Cardinality(pending) <= Cap
\* An answer reaches only the receiver that knocked, while its request lives.
OnlyKnocker == "misrouted" \notin bad /\ "late" \notin bad
\* A revoked share holds no request and took no knock.
RevokedClosed == share = "revoked" => (pending = {} /\ "after-revoke" \notin bad)

\* Witnesses (spec.sh mutants: each must be violated, so each state is reached).
WitnessAnswered == act /= "answered"        \* a knocker gets its answer
WitnessDropped == act /= "dropped"          \* an answer to a receiver that left is dropped
WitnessExpired == act /= "expired"          \* a request expires at its TTL
WitnessDup == act /= "dup"                  \* a duplicate knock keeps the one request
WitnessBusy == act /= "busy"                \* a share at its cap refuses a knock
WitnessRefused == act /= "refused"          \* a revoked (or unparked) share refuses a knock
WitnessPushed == act /= "knock-pushed"      \* a new request pushes the sender
=============================================================================

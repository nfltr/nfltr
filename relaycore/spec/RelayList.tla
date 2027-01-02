------------------------------ MODULE RelayList ------------------------------
(***************************************************************************)
(* The signed relay list's client cache (core/relaylist). The             *)
(* OFFLINE ROOT (pinned in apps) signs only delegations: a fleet key, an  *)
(* epoch and an expiry. The fleet key (on the unattended controllers)     *)
(* signs lists: the same epoch, a seq and an expiry, and each relay's key *)
(* pin. Rotation: the root delegates a higher epoch to a new fleet key.   *)
(* A client takes a fetched list only when the chain verifies (root ->    *)
(* delegation -> list, epochs equal), both are unexpired, and the list is *)
(* newer than the one it holds (epoch, then seq; an equal one is a        *)
(* replay). It never drops the list it holds for its age: an expired held *)
(* list, and the built-in one, stay in use for relay fallback. It reaches *)
(* a relay only when the relay answers with the key its list pins.        *)
(* The attacker replays anything ever signed, signs with its own key,     *)
(* takes a relay's address (stale DNS, a reassigned IP) and may steal a   *)
(* fleet key; never the root (offline).                                   *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    MaxE,     \* epochs 1..MaxE (the root's rotations)
    MaxS,     \* the fleet signs seqs 1..MaxS
    MaxT,     \* time 0..MaxT
    ListTTL,  \* a list's lifetime (7 days)
    DelTTL,   \* a delegation's lifetime (13 months)
    Mutant    \* "none", or a bug put back (spec/README.md)

Epochs == 1..MaxE
Fleet(e) == e            \* epoch e's fleet key; key 0 is the attacker's own
AttKey == 0
Keys == 0..MaxE
Root == MaxE + 1       \* the offline root key
RKeys == {"k0", "k1", "evil"} \* a relay's keys over time, and the attacker's
R == {1}                 \* one relay suffices: pins are per relay
NoList == [k |-> AttKey, e |-> 0, s |-> 0, x |-> 0, pin |-> "evil"]
\* The built-in (embedded) list: no signature, no expiry, the build's pin.
Builtin == [pin |-> "k0"]
Min(a, b) == IF a <= b THEN a ELSE b
After(a, b) == a.e > b.e \/ (a.e = b.e /\ a.s > b.s)

VARIABLES
    now,      \* the clock
    epoch,    \* the newest epoch the root delegated
    seq,      \* the fleet's last seq
    rk,       \* the relay's own key (k0, then k1 after a re-key)
    served,   \* the key the relay's address answers with (rk, or evil)
    comp,     \* fleet keys the attacker stole
    dels,     \* delegations ever signed by the root
    lists,    \* lists ever signed by a fleet key
    cache,    \* the client's held list (NoList: none yet)
    floor,    \* ghost: the newest list ever adopted
    bad,      \* ghost: the rules broken ({"rollback", "expired", "forged", "impostor"})
    act       \* the last step, for the witnesses

vars == <<now, epoch, seq, rk, served, comp, dels, lists, cache, floor, bad, act>>

DelRec == [k : Keys \cup {Root}, f : Keys, e : Epochs, x : 0..(MaxT + DelTTL)]
ListRec == [k : Keys, e : 0..MaxE, s : 0..MaxS, x : 0..(MaxT + ListTTL), pin : RKeys]

TypeOK ==
    /\ now \in 0..MaxT
    /\ epoch \in Epochs
    /\ seq \in 0..MaxS
    /\ rk \in {"k0", "k1"}
    /\ served \in RKeys
    /\ comp \subseteq (Keys \ {AttKey})
    /\ dels \subseteq DelRec
    /\ lists \subseteq ListRec
    /\ cache \in ListRec
    /\ floor \in ListRec
    /\ bad \subseteq {"rollback", "expired", "forged", "impostor"}

Init ==
    /\ now = 0
    /\ epoch = 1
    /\ seq = 0
    /\ rk = "k0"
    /\ served = "k0"
    /\ comp = {}
    /\ dels = {[k |-> Root, f |-> Fleet(1), e |-> 1, x |-> DelTTL]}
    /\ lists = {}
    /\ cache = NoList
    /\ floor = NoList
    /\ bad = {}
    /\ act = "init"

Tick ==
    /\ now < MaxT
    /\ now' = now + 1
    /\ act' = "tick"
    /\ UNCHANGED <<epoch, seq, rk, served, comp, dels, lists, cache, floor, bad>>

\* The root (offline, on one Mac) delegates the next epoch to a new fleet key.
Rotate ==
    /\ epoch < MaxE
    /\ epoch' = epoch + 1
    /\ dels' = dels \cup {[k |-> Root, f |-> Fleet(epoch + 1), e |-> epoch + 1, x |-> now + DelTTL]}
    /\ act' = "rotate"
    /\ UNCHANGED <<now, seq, rk, served, comp, lists, cache, floor, bad>>

\* A controller signs the next list with the current epoch's fleet key,
\* pinning the relay's key as it is now.
SignList ==
    /\ seq < MaxS
    /\ seq' = seq + 1
    /\ lists' = lists \cup {[k |-> Fleet(epoch), e |-> epoch, s |-> seq + 1, x |-> now + ListTTL, pin |-> rk]}
    /\ act' = "sign"
    /\ UNCHANGED <<now, epoch, rk, served, comp, dels, cache, floor, bad>>

\* The relay gets a new key (lost disk, rebuilt): its next list pins it.
Rekey ==
    /\ rk = "k0"
    /\ rk' = "k1"
    /\ served' = IF served = "evil" THEN "evil" ELSE "k1"
    /\ act' = "rekey"
    /\ UNCHANGED <<now, epoch, seq, comp, dels, lists, cache, floor, bad>>

\* The relay's address or name now answers for someone else.
Hijack ==
    /\ served /= "evil"
    /\ served' = "evil"
    /\ act' = "hijack"
    /\ UNCHANGED <<now, epoch, seq, rk, comp, dels, lists, cache, floor, bad>>

\* The attacker steals a delegated fleet key (a controller VM).
Steal(e) ==
    /\ e \in 1..epoch
    /\ Fleet(e) \notin comp
    /\ comp' = comp \cup {Fleet(e)}
    /\ act' = "steal"
    /\ UNCHANGED <<now, epoch, seq, rk, served, dels, lists, cache, floor, bad>>

\* What the attacker can present: anything ever signed, and what its own
\* and stolen keys sign (the strongest such: never expiring, the highest
\* seq, its own relay key pinned).
AttKeys == {AttKey} \cup comp
DelsSeen == dels \cup {[k |-> a, f |-> f, e |-> e, x |-> MaxT + DelTTL] : a \in AttKeys, f \in AttKeys, e \in Epochs}
ListsSeen == lists \cup {[k |-> a, e |-> e, s |-> MaxS, x |-> MaxT + ListTTL, pin |-> "evil"] : a \in AttKeys, e \in Epochs}

\* The client's checks (relaylist.Accept): mutants put a rule's bug back.
RootOK(d) == Mutant = "wrong-root" \/ d.k = Root
FleetOK(d, l) == l.k = d.f
EpochOK(d, l) == Mutant = "epoch-unbound" \/ l.e = d.e
FreshOK(d, l) == Mutant = "expired-replaces" \/ (now < d.x /\ now < l.x)
NewerOK(l) ==
    \/ cache = NoList
    \/ IF Mutant = "lower-seq" THEN l.e >= cache.e ELSE After(l, cache)

\* The client fetches the file at the list URL (on every use): it takes
\* the list when every check passes; else the held list stays, whatever
\* its age (a failed fetch is a stutter).
Fetch(d, l) ==
    /\ IF RootOK(d) /\ FleetOK(d, l) /\ EpochOK(d, l) /\ FreshOK(d, l) /\ NewerOK(l)
       THEN /\ cache' = l
            /\ floor' = IF floor = NoList \/ After(l, floor) THEN l ELSE floor
            /\ bad' = bad
                      \cup (IF floor /= NoList /\ ~After(l, floor) THEN {"rollback"} ELSE {})
                      \cup (IF now >= l.x \/ now >= d.x THEN {"expired"} ELSE {})
                      \cup (IF ~(\E g \in dels : g.f = l.k /\ g.e = l.e) THEN {"forged"} ELSE {})
            /\ act' = "fetch"
       ELSE /\ act' = IF l.k \in comp /\ cache.e > l.e THEN "refused-stolen" ELSE "refused-list"
            /\ UNCHANGED <<cache, floor, bad>>
    /\ UNCHANGED <<now, epoch, seq, rk, served, comp, dels, lists>>

\* The client dials the relay by the held list's pin, or the built-in
\* list's (relay fallback, no time bound); it reaches the relay only when
\* the relay answers with that key. Reaching the attacker under a list no
\* stolen key signed breaks NoImpostor.
Dial(src) ==
    /\ src = "cache" => cache /= NoList
    /\ LET pin == IF src = "cache" THEN cache.pin ELSE Builtin.pin
           ok == Mutant = "unpinned" \/ served = pin
       IN /\ act' = IF ~ok THEN "refused"
                    ELSE IF src = "cache" /\ now >= cache.x THEN "dial-expired"
                    ELSE IF src = "cache" /\ cache.e > 1 THEN "dial-rotated"
                    ELSE IF src = "cache" /\ served = "k1" THEN "dial-rekeyed"
                    ELSE "dial"
          /\ bad' = IF ok /\ served = "evil" /\ ~(src = "cache" /\ cache.k \in comp)
                    THEN bad \cup {"impostor"} ELSE bad
    /\ UNCHANGED <<now, epoch, seq, rk, served, comp, dels, lists, cache, floor>>

Next ==
    \/ Tick \/ Rotate \/ SignList \/ Rekey \/ Hijack
    \/ \E e \in Epochs : Steal(e)
    \/ \E d \in DelsSeen, l \in ListsSeen : Fetch(d, l)
    \/ \E src \in {"cache", "builtin"} : Dial(src)

Spec == Init /\ [][Next]_vars

\* The held list is never older than one held before, nor a replay.
NoRollback == "rollback" \notin bad
\* A fetched list taken was unexpired, it and its delegation.
NoExpiredAdopt == "expired" \notin bad
\* The held list was signed by a fleet key the root delegated for its epoch.
NoForged == "forged" \notin bad
\* The client reaches the attacker's key only under a list a stolen fleet
\* key signed, and never once it holds a later epoch than that key's.
NoImpostor == "impostor" \notin bad

\* Witnesses (spec.sh mutants: each must be violated, so each state is reached).
WitnessExpiredUsed == act /= "dial-expired"   \* an expired held list still reaches the relay
WitnessRotated == act /= "dial-rotated"       \* a rotated epoch's list is held and used
WitnessRekeyed == act /= "dial-rekeyed"       \* a re-keyed relay is reached under the list that pins its new key
WitnessRefused == act /= "refused"            \* a hijacked relay (or a stale pin) is refused
WitnessStolenCut == act /= "refused-stolen"   \* a stolen fleet key's list is refused after rotation
=============================================================================

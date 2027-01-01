------------------------------ MODULE RelayPlans ------------------------------
(***************************************************************************)
(* The signed plans file beside the relay list (core/relaylist            *)
(* plans.go): plan limits (free bytes a day, pass caps and allowances)    *)
(* signed by the fleet key under RelayList.tla's delegation chain, with a *)
(* version and an expiry. Who signed it is RelayList.tla's NoForged (the  *)
(* same Verify); this model is what the client does with a verified file: *)
(* it takes one only when unexpired, within the built-in hard bounds and  *)
(* newer than the one it holds, and uses the held one only while it is    *)
(* unexpired, else the built-in defaults. The attacker replays anything   *)
(* ever signed; a fleet key's bad file (out of bounds) is signed too.     *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    MaxV,     \* the fleet signs versions 1..MaxV
    MaxT,     \* time 0..MaxT
    TTL,      \* a file's lifetime
    Mutant    \* "none", or a bug put back (spec/README.md)

None == [v |-> 0, x |-> 0, ok |-> TRUE]
Defaults == [v |-> 0, x |-> MaxT + TTL + 1, ok |-> TRUE] \* the built-in plans: always in bounds, never expire

VARIABLES
    now,      \* the clock
    ver,      \* the fleet's last version
    files,    \* files ever signed: [v, x, ok (within the hard bounds)]
    held,     \* the client's held file (None: none yet)
    floor,    \* ghost: the newest version ever taken
    bad,      \* ghost: the rules broken
    act       \* the last step, for the witnesses

vars == <<now, ver, files, held, floor, bad, act>>

File == [v : 0..MaxV, x : 0..(MaxT + TTL + 1), ok : BOOLEAN]

TypeOK ==
    /\ now \in 0..MaxT
    /\ ver \in 0..MaxV
    /\ files \subseteq File
    /\ held \in File
    /\ floor \in 0..MaxV
    /\ bad \subseteq {"rollback", "unbounded", "expired"}

\* The limits in use: the held file while unexpired, else the defaults.
InUse ==
    IF held /= None /\ (Mutant = "expired-used" \/ now < held.x) THEN held ELSE Defaults

Init ==
    /\ now = 0
    /\ ver = 0
    /\ files = {}
    /\ held = None
    /\ floor = 0
    /\ bad = {}
    /\ act = "init"

Tick ==
    /\ now < MaxT
    /\ now' = now + 1
    /\ act' = "tick"
    /\ UNCHANGED <<ver, files, held, floor, bad>>

\* A controller signs the next version, in bounds or not (a bad edit, a stolen key).
Sign(ok) ==
    /\ ver < MaxV
    /\ ver' = ver + 1
    /\ files' = files \cup {[v |-> ver + 1, x |-> now + TTL, ok |-> ok]}
    /\ act' = "sign"
    /\ UNCHANGED <<now, held, floor, bad>>

\* The client's checks (relaylist.AcceptPlans, then the caller's Within).
FreshOK(f) == now < f.x
BoundsOK(f) == Mutant = "out-of-bounds" \/ f.ok
NewerOK(f) == IF Mutant = "rollback" THEN TRUE ELSE f.v > held.v

\* The client fetches the file with the relay list: it takes it when every
\* check passes; else the held one stays (and still expires).
Fetch(f) ==
    /\ IF FreshOK(f) /\ BoundsOK(f) /\ NewerOK(f)
       THEN /\ held' = f
            /\ floor' = IF f.v > floor THEN f.v ELSE floor
            /\ bad' = bad \cup (IF f.v < floor THEN {"rollback"} ELSE {})
            /\ act' = "take"
       ELSE /\ act' = IF ~f.ok THEN "refused-bounds" ELSE "refused"
            /\ UNCHANGED <<held, floor, bad>>
    /\ UNCHANGED <<now, ver, files>>

\* The client uses the limits in use (a send, the Plans screen).
Use ==
    /\ bad' = bad \cup (IF ~InUse.ok THEN {"unbounded"} ELSE {})
                  \cup (IF now >= InUse.x THEN {"expired"} ELSE {})
    /\ act' = IF InUse = Defaults /\ held /= None THEN "use-defaults"
              ELSE IF InUse = Defaults THEN "use-builtin" ELSE "use-signed"
    /\ UNCHANGED <<now, ver, files, held, floor>>

Next ==
    \/ Tick
    \/ \E ok \in BOOLEAN : Sign(ok)
    \/ \E f \in files : Fetch(f)
    \/ Use

Spec == Init /\ [][Next]_vars

\* The held version never goes back.
NoRollback == "rollback" \notin bad
\* The limits in use are always within the built-in hard bounds.
Bounded == "unbounded" \notin bad
\* An expired file is never used: the defaults stand in.
NoExpiredUse == "expired" \notin bad

\* Witnesses (spec.sh mutants: each must be violated, so each state is reached).
WitnessDefaults == act /= "use-defaults"    \* the held file expired: the defaults are used
WitnessSigned == act /= "use-signed"        \* a signed file's limits are used
WitnessRefusedBounds == act /= "refused-bounds" \* an out-of-bounds file is refused
=============================================================================

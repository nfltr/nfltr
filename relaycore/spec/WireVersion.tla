----------------------------- MODULE WireVersion -----------------------------
(***************************************************************************)
(* The share wire's version range (spec/README.md).                       *)
(* Each                             app speaks the PAKE wire versions     *)
(* lo..hi. The opener sends its range with OPEN; the relay refuses an app *)
(* whose hi is below the relay's minimum (min_app_wire) and keeps the     *)
(* opener's range with the session. The claimer sends its range with      *)
(* CLAIM; the relay checks it against its minimum and the opener's range  *)
(* BEFORE the claim: no overlap is refused and the session stays as it    *)
(* was (an older claimer: update-required, the code still claimable) or   *)
(* is ended with update-required to the opener (an older opener); the     *)
(* newer claimer is told the other side must update. With an overlap the  *)
(* claim answers the opener's range and the claimer picks the highest     *)
(* version both speak (TLS 1.3 supported_versions, RFC 8446 4.2.1); its   *)
(* PAKE frame's first byte is that version, and the opener answers it     *)
(* only when it is in its own range (else CLOSE version, the last line).  *)
(* An app may update (a newer range) after update-required and retry.     *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    MaxV,     \* versions are 1..MaxV
    Mutant    \* "none", or a bug put back (spec/README.md)

Vs == 1..MaxV
Ranges == {r \in Vs \X Vs : r[1] <= r[2]}
Lo(r) == r[1]
Hi(r) == r[2]
Min(a, b) == IF a <= b THEN a ELSE b
Max(a, b) == IF a >= b THEN a ELSE b
Overlap(a, b) == Max(Lo(a), Lo(b)) <= Min(Hi(a), Hi(b))
\* The claimer's pick: the highest version both ranges hold.
Pick(a, b) == IF Mutant = "pick-max" THEN Max(Hi(a), Hi(b))
              ELSE IF Mutant = "pick-low" THEN Max(Lo(a), Lo(b))
              ELSE Min(Hi(a), Hi(b))
Outs == {"none", "update", "peerUpdate", "version", "done"}

VARIABLES
    rmin,     \* the relay's min_app_wire
    rng,      \* p -> the range p's app speaks ("O" the opener, "C" the claimer)
    box,      \* the session at the relay: "none", "open", "claimed", "closed"
    orng,     \* the opener's range the relay keeps with the session
    pake,     \* the version byte of the claimer's PAKE frame, 0 before
    agreed,   \* the version both ends run, 0 before
    out,      \* p -> what p's app shows
    claims,   \* ghost: claims the relay took (the code's one claim)
    mism,     \* ghost: a claim whose range missed the opener's or the relay's
    bad,      \* ghost: the relay took a claim whose range missed
    retried,  \* ghost: the claimer updated after update-required
    act       \* the last step, for the witnesses

vars == <<rmin, rng, box, orng, pake, agreed, out, claims, mism, bad, retried, act>>
P == {"O", "C"}

TypeOK ==
    /\ rmin \in Vs
    /\ rng \in [P -> Ranges]
    /\ box \in {"none", "open", "claimed", "closed"}
    /\ orng \in Ranges
    /\ pake \in 0..MaxV
    /\ agreed \in 0..MaxV
    /\ out \in [P -> Outs]
    /\ claims \in 0..1
    /\ mism \in BOOLEAN
    /\ bad \in BOOLEAN
    /\ retried \in BOOLEAN

Init ==
    /\ rmin \in Vs
    /\ rng \in [P -> Ranges]
    /\ box = "none"
    /\ orng = <<1, 1>>
    /\ pake = 0
    /\ agreed = 0
    /\ out = [p \in P |-> "none"]
    /\ claims = 0
    /\ mism = FALSE
    /\ bad = FALSE
    /\ retried = FALSE
    /\ act = "init"

\* OPEN: refused (update-required, nothing opened) below the relay's minimum.
Open ==
    /\ box = "none"
    /\ out["O"] = "none"
    /\ IF Hi(rng["O"]) < rmin /\ Mutant # "no-min"
       THEN /\ out' = [out EXCEPT !["O"] = "update"]
            /\ UNCHANGED <<box, orng>>
       ELSE /\ box' = "open"
            /\ orng' = rng["O"]
            /\ UNCHANGED out
    /\ act' = "Open"
    /\ UNCHANGED <<rmin, rng, pake, agreed, claims, mism, bad, retried>>

\* CLAIM, checked before the session is touched.
Claim ==
    /\ box = "open"
    /\ out["C"] = "none"
    /\ LET c == rng["C"]
           below == Hi(c) < rmin /\ Mutant # "no-min"
           miss == ~Overlap(c, orng) /\ Mutant # "no-relay-check"
       IN \/ /\ Mutant = "claim-first"
             /\ (below \/ miss)
             /\ box' = "claimed"
             /\ claims' = claims + 1
             /\ mism' = TRUE
             /\ bad' = TRUE
             /\ out' = [out EXCEPT !["C"] = "update"]
             /\ UNCHANGED pake
          \/ /\ Mutant = "silent-refuse"
             /\ (below \/ miss)
             /\ mism' = TRUE
             /\ UNCHANGED <<claims, pake, bad, out, box>>
          \/ /\ Mutant \notin {"claim-first", "silent-refuse"}
             /\ (below \/ miss)
             /\ mism' = TRUE
             /\ UNCHANGED <<claims, pake, bad>>
             /\ IF below \/ Hi(c) < Lo(orng) \/ Mutant = "wrong-side"
                THEN \* the claimer is the older side: the code stays claimable
                     /\ out' = [out EXCEPT !["C"] = "update"]
                     /\ UNCHANGED box
                ELSE \* the opener is the older side: END update to it
                     /\ out' = [out EXCEPT !["C"] = "peerUpdate", !["O"] = "update"]
                     /\ box' = "closed"
          \/ /\ ~(below \/ miss)
             /\ box' = "claimed"
             /\ claims' = claims + 1
             /\ pake' = Pick(c, orng)
             /\ UNCHANGED <<out, mism, bad>>
    /\ act' = "Claim"
    /\ UNCHANGED <<rmin, rng, orng, agreed, retried>>

\* The opener reads the claimer's PAKE frame: its version or CLOSE version.
Answer ==
    /\ box = "claimed"
    /\ pake # 0
    /\ agreed = 0
    /\ out["O"] = "none"
    /\ IF Lo(rng["O"]) <= pake /\ pake <= Hi(rng["O"])
       THEN /\ agreed' = pake
            /\ out' = [p \in P |-> "done"]
            /\ UNCHANGED box
       ELSE /\ out' = [p \in P |-> "version"]
            /\ box' = "closed"
            /\ UNCHANGED agreed
    /\ act' = "Answer"
    /\ UNCHANGED <<rmin, rng, orng, pake, claims, mism, bad, retried>>

\* The claimer, told to update, updates its app (a newer range) and may
\* enter the same code again.
UpdateClaimer ==
    /\ out["C"] = "update"
    /\ \E r \in Ranges :
          /\ Hi(r) > Hi(rng["C"])
          /\ rng' = [rng EXCEPT !["C"] = r]
    /\ out' = [out EXCEPT !["C"] = "none"]
    /\ retried' = TRUE
    /\ act' = "UpdateClaimer"
    /\ UNCHANGED <<rmin, box, orng, pake, agreed, claims, mism, bad>>

Next == Open \/ Claim \/ Answer \/ UpdateClaimer

Spec == Init /\ [][Next]_vars
\* The relay and the apps run their steps (weak fairness); an app's update
\* after update-required is the person's choice, not fair.
LiveSpec == Spec /\ WF_vars(Open) /\ WF_vars(Claim) /\ WF_vars(Answer)

(* Invariants *)

\* Negotiation never picks a version one side lacks (or the relay retired).
NeverLacks ==
    agreed # 0 => /\ Lo(rng["O"]) <= agreed /\ agreed <= Hi(rng["O"])
                  /\ Lo(rng["C"]) <= agreed /\ agreed <= Hi(rng["C"])
                  /\ agreed >= rmin

\* The highest version both speak (a v4 pair runs v4, a v3 app with a v4 one v3).
Highest == agreed # 0 => agreed = Min(Hi(rng["O"]), Hi(rng["C"]))

\* A mismatch never spends the code's claim: the relay takes a claim only
\* when its range meets the opener's and the relay's minimum.
MismatchNoClaim == ~bad

\* Update-required is shown on the older side only, and a mismatch always
\* shows it there; never the generic version failure.
UpdateOnOlder ==
    /\ out["C"] = "update" => Hi(rng["C"]) < Max(rmin, Lo(orng))
    /\ out["O"] = "update" => Hi(rng["O"]) < rmin \/ Hi(rng["O"]) < Lo(rng["C"])
    /\ out["C"] = "peerUpdate" => out["O"] = "update"

(* Liveness (LiveSpec, WireVersionLive.cfg) *)

\* Negotiation always ends in a session (both run one version) or with
\* update-required shown, and stays there; never hangs. Mutant
\* "silent-refuse": the relay drops a mismatched claim without an answer
\* (no invariant sees it: nothing wrong is shown, nothing is shown at all).
Negotiates == <>[](agreed # 0 \/ \E p \in P : out[p] = "update")

NoGenericFailure == \A p \in P : out[p] # "version"

(* Witnesses: each must be violated (spec.sh mutants). *)
WitnessAgreed == agreed = 0
WitnessMixed == ~(agreed # 0 /\ Hi(rng["O"]) # Hi(rng["C"]))
WitnessClaimerOld == ~(out["C"] = "update" /\ box = "open")
WitnessOpenerOld == out["C"] # "peerUpdate"
WitnessRelayMin == out["O"] # "update"
WitnessRetried == ~(retried /\ agreed # 0)
=============================================================================

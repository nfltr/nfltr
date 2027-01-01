---------------------------- MODULE ClaimCarrier ----------------------------
(* The claim of a share's code as the first message of the claimer's box   *)
(* connection (README "ClaimCarrier.tla"): claim and open are one step at   *)
(* the relay, so they fail as one. They used to be two connections: a      *)
(* claim whose answer was lost burned the code for nobody.                  *)
(* A claimer picks a random claim id (128 bits, on its TLS connection to    *)
(* the relay only) and sends it with the code. The relay claims an open box *)
(* for that id and attaches the connection to its end in the same step,     *)
(* then answers with the end's token on the connection. A claimer whose     *)
(* connection was lost before it read the answer asks again with the same   *)
(* id and gets the same end; any other id is told the code is used. Once it *)
(* has the token it reopens with that (CarrierResume.tla). A request may    *)
(* reach the relay after its claimer took the connection for lost ("late"): *)
(* it then takes the end from the claimer's newer connection, as a newer    *)
(* carrier does, and the claimer opens again; but not once the claimer sent *)
(* a frame: it has the token, and its claim id is good for nothing more.    *)
(* An app from before this claims the old way (old): a request of its own,  *)
(* with no id, sent once; then it opens its connection with the token. The  *)
(* relay takes both on the one box, so whichever comes first has the code   *)
(* and the other is refused.                                                *)
EXTENDS Naturals, FiniteSets

CONSTANTS Claimers,  \* who hold the code; at most one is the sender's receiver, any other guessed it
          Tries,     \* connections one claimer opens before it gives up
          Mutant     \* "none", or a bug put back

None == "none"

VARIABLES old,     \* the claimers that claim the old way (fixed at the start: every mix)
          box,     \* "open", "claimed", "closed" (the relay's bound passed: no end attached)
          owner,   \* the claim id the box was claimed for
          at,      \* the connection the claimed end is attached to: <<claimer, try>>, or None
          conn,    \* conn[c][i]: "none", "asked" (its claim on the way), "answered" (the
                   \* relay's answer on the way), "refused" (the refusal on the way), "up", "dead",
                   \* "late" (dead to its claimer, its claim still on the way), "stale" (a late
                   \* one the relay attached and does not yet know dead)
          cl,      \* the claimer: "idle", "asking", "has" (the token), "refused", "lost" (told: gave up)
          claims,  \* ghost: times the box went from open to claimed
          ends,    \* ghost: the claimers handed the end
          silent,  \* ghost: a claimer told "used" for a code it had itself claimed
          burned,  \* ghost: the relay refused the claimer of a box it still holds for it
          spoke    \* the relay had a frame from the claimed end
vars == <<old, box, owner, at, conn, cl, claims, ends, silent, burned, spoke>>

T == 1..Tries
Gone == {"dead", "late", "stale"} \* dead to the claimer
TypeOK ==
    /\ old \subseteq Claimers
    /\ box \in {"open", "claimed", "closed"}
    /\ owner \in Claimers \cup {None}
    /\ at \in (Claimers \X T) \cup {<<None, 0>>}
    /\ conn \in [Claimers -> [T -> {"none", "asked", "answered", "refused", "up", "dead", "late", "stale"}]]
    /\ cl \in [Claimers -> {"idle", "asking", "has", "refused", "lost"}]

Init ==
    /\ old \in SUBSET Claimers
    /\ box = "open" /\ owner = None /\ at = <<None, 0>>
    /\ conn = [c \in Claimers |-> [i \in T |-> "none"]]
    /\ cl = [c \in Claimers |-> "idle"]
    /\ claims = 0 /\ ends = {} /\ silent = FALSE /\ burned = FALSE /\ spoke = FALSE

Next1(c) == CHOOSE i \in T : conn[c][i] = "none" /\ \A j \in T : j < i => conn[c][j] # "none"
More(c) == \E i \in T : conn[c][i] = "none"
\* The claimer waits on its newest connection only.
Newest(c, i) == conn[c][i] # "none" /\ \A j \in T : j > i => conn[c][j] = "none"
Set(c, i, s) == conn' = [conn EXCEPT ![c][i] = s]

\* The claimer dials: the request carries the code and its claim id. Again
\* only once the connection before is dead to it.
Ask(c) ==
    /\ cl[c] = "idle" \/ (c \notin old /\ cl[c] = "asking" /\ \E i \in T : Newest(c, i) /\ conn[c][i] \in Gone)
    /\ More(c)
    /\ Set(c, Next1(c), "asked") /\ cl' = [cl EXCEPT ![c] = "asking"]
    /\ UNCHANGED <<old, box, owner, at, claims, ends, silent, burned, spoke>>

\* The relay reads the request: claim and attach, or attach again for the
\* id that holds the box, in one step; else the refusal.
\* An old claim brings no id, so it never has the end again (mutant
\* old-ids-match: two claims without one are taken for the same).
Same(c) ==
    \/ c \notin old /\ owner = c /\ (~spoke \/ Mutant = "late-takes")
    \/ Mutant = "any-id"
    \/ Mutant = "old-ids-match" /\ c \in old /\ owner \in old
\* The connection takes the end: the claimer's one before is ended by the relay.
Attach(c, i) ==
    /\ at' = IF Mutant = "claim-then-open" /\ box = "open" THEN <<None, 0>> ELSE <<c, i>>
    /\ conn' = [d \in Claimers |-> [j \in T |->
          IF d = c /\ j = i THEN (IF conn[c][i] = "late" THEN "stale" ELSE "answered")
          ELSE IF <<d, j>> = at THEN "dead" ELSE conn[d][j]]]
Take(c, i) ==
    /\ c \notin old /\ conn[c][i] \in {"asked", "late"}
    /\ \/ /\ box = "open" /\ box' = "claimed" /\ owner' = c /\ claims' = claims + 1
          /\ Attach(c, i)
       \/ /\ box = "claimed" /\ Same(c) /\ Mutant # "no-id"
          /\ claims' = IF Mutant = "claim-again" THEN claims + 1 ELSE claims
          /\ Attach(c, i) /\ UNCHANGED <<old, box, owner>>
       \/ /\ box = "closed" \/ (box = "claimed" /\ (~Same(c) \/ Mutant = "no-id"))
          /\ Set(c, i, IF conn[c][i] = "late" THEN "dead" ELSE "refused")
          /\ UNCHANGED <<old, box, owner, at, claims>>
    /\ burned' = (burned \/ (box = "claimed" /\ owner = c /\ cl[c] = "asking" /\ conn'[c][i] = "refused"))
    /\ UNCHANGED <<old, cl, ends, silent, spoke>>

\* The relay reads an old claim: the same box, claimed for its claimer or
\* refused, and no connection attached: that comes with the token (Reopen).
\* Mutant old-own-state: it does not see what a new claim took.
TakeOld(c, i) ==
    /\ c \in old /\ conn[c][i] \in {"asked", "late"}
    /\ IF box = "open" \/ (box = "claimed" /\ (Same(c) \/ (Mutant = "old-own-state" /\ owner \notin old)))
         THEN /\ box' = "claimed" /\ owner' = c
              /\ claims' = IF Same(c) THEN claims ELSE claims + 1
              /\ Set(c, i, IF conn[c][i] = "late" THEN "dead" ELSE "answered")
         ELSE /\ Set(c, i, IF conn[c][i] = "late" THEN "dead" ELSE "refused")
              /\ UNCHANGED <<box, owner, claims>>
    /\ UNCHANGED <<old, at, cl, ends, silent, burned, spoke>>

\* The claimer reads the answer on the connection it waits on.
Read(c, i) ==
    /\ cl[c] = "asking" /\ Newest(c, i)
    /\ \/ /\ conn[c][i] = "answered" /\ Set(c, i, IF c \in old THEN "dead" ELSE "up") /\ cl' = [cl EXCEPT ![c] = "has"]
          /\ ends' = ends \cup {c} /\ UNCHANGED silent
       \/ /\ conn[c][i] = "refused" /\ Set(c, i, "dead")
          \* a claimer that asked before and never heard is told its share was lost, not "used"
          /\ LET asked == \E j \in T : j < i /\ conn[c][j] # "none" IN
             /\ cl' = [cl EXCEPT ![c] = IF asked /\ Mutant # "says-used" THEN "lost" ELSE "refused"]
             /\ silent' = (silent \/ (owner = c /\ cl'[c] = "refused"))
          /\ UNCHANGED ends
    /\ UNCHANGED <<old, box, owner, at, claims, burned, spoke>>

\* A connection is lost, whatever was on it: before the request arrived,
\* before the answer did, or while it carried the share.
Lose(c, i) ==
    /\ conn[c][i] \in {"asked", "answered", "refused", "up"}
    /\ \/ Set(c, i, "dead")
       \/ conn[c][i] = "asked" /\ Set(c, i, "late")
    /\ at' = IF at = <<c, i>> THEN <<None, 0>> ELSE at
    /\ UNCHANGED <<old, box, owner, cl, claims, ends, silent, burned, spoke>>
\* The relay finds a late one dead.
Stale(c, i) ==
    /\ conn[c][i] = "stale" /\ Set(c, i, "dead")
    /\ at' = IF at = <<c, i>> THEN <<None, 0>> ELSE at
    /\ UNCHANGED <<old, box, owner, cl, claims, ends, silent, burned, spoke>>

\* It has the token: it reopens with it (CarrierResume.tla), here in one step.
Reopen(c, i) ==
    /\ cl[c] = "has" /\ box = "claimed" /\ owner = c /\ conn[c][i] = "dead" /\ Newest(c, i)
    /\ conn' = [conn EXCEPT ![c] = [j \in T |-> IF j = i THEN "up" ELSE IF <<c, j>> = at THEN "dead" ELSE conn[c][j]]]
    /\ at' = <<c, i>>
    /\ UNCHANGED <<old, box, owner, cl, claims, ends, silent, burned, spoke>>

\* It has the token and its first frame is in.
Speak(c) ==
    /\ cl[c] = "has" /\ at[1] = c /\ conn[c][at[2]] = "up" /\ spoke' = TRUE
    /\ UNCHANGED <<old, box, owner, at, conn, cl, claims, ends, silent, burned>>

\* It gives up: told so, the code perhaps spent.
GiveUp(c) ==
    /\ cl[c] = "asking" /\ (c \in old \/ ~More(c)) /\ \A i \in T : conn[c][i] \in Gone \cup {"none"}
    /\ cl' = [cl EXCEPT ![c] = IF Mutant = "gives-up-quiet" THEN "idle" ELSE "lost"]
    /\ UNCHANGED <<old, box, owner, at, conn, claims, ends, silent, burned, spoke>>

\* The relay's bound on a claimed box with no end attached (Abandon, or
\* Handshake while unconfirmed): the box closes, its sender is told.
Expire ==
    /\ box = "claimed" /\ at[1] = None /\ box' = "closed"
    /\ UNCHANGED <<old, owner, at, conn, cl, claims, ends, silent, burned, spoke>>

Next == \/ \E c \in Claimers : Ask(c) \/ GiveUp(c) \/ Speak(c)
        \/ \E c \in Claimers, i \in T : Take(c, i) \/ TakeOld(c, i) \/ Read(c, i) \/ Lose(c, i) \/ Stale(c, i) \/ Reopen(c, i)
        \/ Expire
Spec == Init /\ [][Next]_vars
        /\ \A c \in Claimers : WF_vars(Ask(c) \/ GiveUp(c) \/ \E i \in T : Take(c, i) \/ TakeOld(c, i) \/ Read(c, i) \/ Stale(c, i))
        /\ WF_vars(Expire)

\* A code is claimed exactly once, for one claimer.
ClaimedOnce == claims <= 1 /\ Cardinality(ends) <= 1
\* The box's connection is the claimer's: no other's is ever attached, and
\* claim and attach are one step (an old claim attaches nothing).
CarrierIsClaimers == at[1] # None => (box \in {"claimed", "closed"} /\ at[1] = owner)
ClaimAttaches == \A c \in Claimers \ old, i \in T : conn[c][i] \in {"answered", "stale"} => at = <<c, i>>
\* A share that started is not disturbed by a claim that comes late.
Undisturbed == spoke /\ at[1] # None => conn[at[1]][at[2]] = "up"
\* A claimer is never told "used" of a code it claimed itself: it is told
\* the connection was lost.
NeverSilent == ~silent
\* A claim whose answer was lost is not a code burned: its claimer asks
\* again and has the end for as long as the relay holds the box.
NeverBurned == ~burned
\* Everyone who asked hears: the end, a refusal, or that it was lost; and a
\* box nobody took up closes, so its sender hears.
Hears == \A c \in Claimers : (cl[c] = "asking") ~> (cl[c] \in {"has", "refused", "lost"})
NoneLeft == (box = "claimed" /\ at[1] = None) ~> (box = "closed" \/ at[1] # None)

\* Witnesses: each must be violated.
W_AskedAgainAndGot == ~(\E c \in Claimers : cl[c] = "has" /\ conn[c][1] \in Gone /\ conn[c][2] = "up" /\ owner = c)
W_LostAfterClaim == ~(\E c \in Claimers : cl[c] = "lost" /\ owner = c)
W_OtherRefused == ~(\E c \in Claimers : cl[c] = "refused" /\ owner # c /\ owner # None)
W_LateTookTheEnd == ~(\E c \in Claimers : cl[c] = "has" /\ at = <<c, 1>> /\ conn[c][1] = "stale")
W_OldRefusedByNew == ~(\E c \in old : cl[c] = "refused" /\ owner \in Claimers \ old /\ spoke)
W_NewRefusedByOld == ~(\E c \in Claimers \ old : cl[c] = "refused" /\ owner \in old /\ spoke)
W_ClosedUnread == ~(box = "closed" /\ ends = {})
=============================================================================

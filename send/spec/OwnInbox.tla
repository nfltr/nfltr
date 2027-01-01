------------------------------ MODULE OwnInbox ------------------------------
(* A paired phone sends to a computer that has no account (README.md        *)
(* "OwnInbox.tla"). The computer is served by one *)
(* of two processes, the desktop app or nfltr up, at a parked address whose *)
(* relay carries small messages only (relaycore/spec/ParkedAddr.tla). The   *)
(* phone sends on a direct path; when none forms it asks, by a message, and *)
(* the computer opens an ordinary share for the same transfer, which the    *)
(* phone claims and sends on. The computer always opens, the phone always   *)
(* sends. Either way the bytes go into the one stage of the transfer, so a  *)
(* cut on one path goes on by the other. What a session of a transfer does  *)
(* is Stripe.tla's, the grant is InboxGrant.tla's.                          *)
EXTENDS Naturals, FiniteSets

CONSTANTS Units,    \* the file, in units
          Shares,   \* shares the free limits allow
          Cuts,     \* cuts, lost answers and shares that end
          Turns,    \* times a process starts or stops, or the network changes
          Mutant    \* "none", or a bug put back

Procs == {"app", "up"}
None == "none"

VARIABLES
    on,      \* the processes that run
    serving, \* those that serve the inbox (they hold the lock)
    good,    \* the grant is good (else revoked)
    way,     \* a direct path can form now
    ph,      \* the phone: "try", "ask", "claim", or how it ended
    sess,    \* the paths with a session up, of "direct", "share"
    share,   \* the live shares of the transfer: their numbers
    opened,  \* shares opened so far
    used,    \* the live share's code was claimed: it works once
    has,     \* the phone knows the share it claimed
    fly,     \* i -> the path unit i is under way on, None
    held,    \* the units in the computer's stage
    got,     \* i -> times it arrived
    cuts, turns,
    bad      \* what may never happen, as it happened

vars == <<on, serving, good, way, ph, sess, share, opened, used, has, fly, held, got, cuts, turns, bad>>
Ends == {"done", "refused", "limit"}

TypeOK ==
    /\ on \subseteq Procs /\ serving \subseteq Procs /\ good \in BOOLEAN /\ way \in BOOLEAN
    /\ ph \in {"try", "ask", "claim", "nopath"} \cup Ends
    /\ sess \subseteq {"direct", "share"} /\ share \subseteq 1..Shares /\ opened \in 0..Shares
    /\ used \in BOOLEAN /\ has \in BOOLEAN
    /\ fly \in [Units -> {None, "direct", "share"}] /\ held \subseteq Units
    /\ got \in [Units -> 0..2] /\ cuts \in 0..Cuts /\ turns \in 0..Turns
    /\ bad \subseteq {"late", "bulk"}

Init ==
    /\ on = {"app"} /\ serving = {} /\ good = TRUE /\ way \in BOOLEAN
    /\ ph = "try" /\ sess = {} /\ share = {} /\ opened = 0 /\ used = FALSE /\ has = FALSE
    /\ fly = [i \in Units |-> None] /\ held = {} /\ got = [i \in Units |-> 0]
    /\ cuts = 0 /\ turns = 0 /\ bad = {}

\* The sessions left are S: what was under way on another is lost.
Left(S) == /\ sess' = S
           /\ fly' = [i \in Units |-> IF fly[i] \in S THEN fly[i] ELSE None]
           /\ ph' = IF S = {} /\ ph \notin Ends /\ sess # {} THEN "try" ELSE ph

\* Someone answers at the address: the one key, whoever serves
\* ("new-door": nfltr up serves another address than the app did).
Answers == serving # {} /\ ~(Mutant = "new-door" /\ "up" \in serving)

-----------------------------------------------------------------------------
(* The computer's two processes. *)

Start(p) == /\ p \notin on /\ turns < Turns /\ turns' = turns + 1 /\ on' = on \cup {p}
            /\ UNCHANGED <<serving, good, way, ph, sess, share, opened, fly, held, got, cuts, bad, used, has>>

\* p ends, or gives the inbox up: its sessions and its share end with it,
\* the stage stays.
Drop(p) == /\ serving' = serving \ {p}
           /\ IF p \in serving THEN Left({}) /\ share' = {} /\ used' = FALSE ELSE UNCHANGED <<sess, fly, ph, share, used>>
Stop(p) == /\ p \in on /\ turns < Turns /\ turns' = turns + 1 /\ on' = on \ {p} /\ Drop(p)
           /\ UNCHANGED <<good, way, opened, held, got, cuts, bad, has>>

\* p takes the lock; the app only while nfltr up does not run.
Serve(p) == /\ p \in on \ serving /\ (serving = {} \/ Mutant = "no-lock")
            /\ p = "app" => "up" \notin on
            /\ serving' = serving \cup {p}
            /\ UNCHANGED <<on, good, way, ph, sess, share, opened, fly, held, got, cuts, turns, bad, used, has>>
Yield == /\ "app" \in serving /\ "up" \in on /\ Mutant # "app-keeps"
         /\ Drop("app")
         /\ UNCHANGED <<on, good, way, opened, held, got, cuts, turns, bad, has>>

-----------------------------------------------------------------------------
(* The phone. *)

Active == ph \notin Ends \cup {"nopath"}

\* A session opens on path p, the device's proof given: a revoked one is
\* told so ("share-unasked": a share's session asks for no proof).
Open(p) == IF good \/ (p = "share" /\ Mutant = "share-unasked")
           THEN sess' = sess \cup {p} /\ UNCHANGED ph
           ELSE ph' = "refused" /\ UNCHANGED sess

Direct == /\ Active /\ way /\ Answers /\ "direct" \notin sess /\ Open("direct")
          /\ UNCHANGED <<on, serving, good, way, share, opened, fly, held, got, cuts, turns, bad, used, has>>

\* No direct path in time: ask for a share ("dead-end": tell the person).
Late == /\ ph = "try" /\ sess = {} /\ ~has /\ Answers
        /\ ph' = IF Mutant = "dead-end" THEN "nopath" ELSE "ask"
        /\ UNCHANGED <<on, serving, good, way, sess, share, opened, fly, held, got, cuts, turns, bad, used, has>>

\* The message and its answer: the transfer's live share while its code was not
\* claimed, or a new one. The answer may be lost: asked again, the same share is
\* named. A phone that asks after the claim has lost that share, which ends
\* ("code-again": its code is named again, which works no more).
Asked == /\ ph = "ask" /\ Answers
         /\ \/ /\ ~good /\ ph' = "refused" /\ UNCHANGED <<share, opened, used, cuts>>
            \/ /\ good /\ share # {} /\ (~used \/ Mutant = "code-again") /\ Mutant # "share-each"
               /\ ph' = "claim" /\ UNCHANGED <<share, opened, used, cuts>>
            \/ /\ good /\ (share = {} \/ (used /\ Mutant # "code-again") \/ Mutant = "share-each")
               /\ used' = FALSE
               /\ IF opened < Shares
                  THEN /\ opened' = opened + 1
                       /\ share' = (IF Mutant = "share-each" THEN share ELSE {}) \cup {opened + 1}
                       /\ \/ ph' = "claim" /\ UNCHANGED cuts
                          \/ ph' = "try" /\ cuts < Cuts /\ cuts' = cuts + 1
                  ELSE ph' = "limit" /\ share' = {} /\ UNCHANGED <<opened, cuts>>
         /\ bad' = IF Mutant = "message-carries" THEN bad \cup {"bulk"} ELSE bad
         /\ UNCHANGED <<on, serving, good, way, sess, fly, held, got, turns, has>>

\* The phone claims it, once ("both-open": the phone opened one too, and each
\* waits for the other). The claim's answer may be lost, with the share.
Claim == /\ ph = "claim" /\ Answers /\ share # {} /\ ~used /\ Mutant # "both-open"
         /\ used' = TRUE
         /\ \/ has' = TRUE /\ Open("share") /\ UNCHANGED cuts
            \/ ph' = "try" /\ cuts < Cuts /\ cuts' = cuts + 1 /\ UNCHANGED <<has, sess>>
         /\ UNCHANGED <<on, serving, good, way, share, opened, fly, held, got, turns, bad>>
\* Another session at the share it has, or it finds that the share ended.
Reopen == /\ Active /\ has /\ share # {} /\ Answers /\ "share" \notin sess /\ Open("share")
          /\ UNCHANGED <<on, serving, good, way, share, opened, used, has, fly, held, got, cuts, turns, bad>>
Forget == /\ has /\ share = {} /\ has' = FALSE
          /\ UNCHANGED <<on, serving, good, way, ph, sess, share, opened, used, fly, held, got, cuts, turns, bad>>
\* The share is gone before it was claimed, its code works no more, or nobody
\* answers.
Again == /\ ph \in {"ask", "claim"} /\ sess = {} /\ (share = {} \/ used \/ ~Answers \/ Mutant = "both-open")
         /\ ph = "ask" => ~Answers
         /\ ph' = "try"
         /\ UNCHANGED <<on, serving, good, way, sess, share, opened, fly, held, got, cuts, turns, bad, used, has>>

\* Unit i goes on path p: one the computer does not hold, by its word at the
\* session's start ("from-the-start": a new session sends it all again).
Send(i, p) == /\ ph \notin Ends /\ p \in sess /\ fly[i] = None
              /\ i \notin held \/ (Mutant = "from-the-start" /\ got[i] < 2 /\ held # Units)
              /\ fly' = [fly EXCEPT ![i] = p]
              /\ UNCHANGED <<on, serving, good, way, ph, sess, share, opened, held, got, cuts, turns, bad, used, has>>
Land(i) == /\ fly[i] \in sess
           /\ fly' = [fly EXCEPT ![i] = None] /\ held' = held \cup {i} /\ got' = [got EXCEPT ![i] = @ + 1]
           /\ bad' = IF good THEN bad ELSE bad \cup {"late"}
           /\ UNCHANGED <<on, serving, good, way, ph, sess, share, opened, cuts, turns, used, has>>
Done == /\ held = Units /\ sess # {} /\ ph \notin Ends /\ good
        /\ ph' = "done" /\ sess' = {} /\ share' = {} /\ used' = FALSE /\ has' = FALSE
        /\ fly' = [i \in Units |-> None]
        /\ UNCHANGED <<on, serving, good, way, opened, held, got, cuts, turns, bad>>

-----------------------------------------------------------------------------
(* What happens to them. *)

Cut(p) == /\ p \in sess /\ cuts < Cuts /\ cuts' = cuts + 1 /\ Left(sess \ {p})
          /\ UNCHANGED <<on, serving, good, way, share, opened, held, got, turns, bad, used, has>>
ShareEnds == /\ share # {} /\ cuts < Cuts /\ cuts' = cuts + 1 /\ share' = {} /\ used' = FALSE /\ Left(sess \ {"share"})
             /\ UNCHANGED <<on, serving, good, way, opened, held, got, turns, bad, has>>
\* The phone's app ends and is opened again: the same transfer, a share that
\* only the computer knows.
Killed == /\ Active /\ has /\ cuts < Cuts /\ cuts' = cuts + 1
          /\ has' = FALSE /\ sess' = {} /\ fly' = [i \in Units |-> None] /\ ph' = "try"
          /\ UNCHANGED <<on, serving, good, way, share, opened, used, held, got, turns, bad>>
Moves == /\ turns < Turns /\ turns' = turns + 1 /\ way' = ~way
         /\ IF way THEN Left(sess \ {"direct"}) ELSE UNCHANGED <<sess, fly, ph>>
         /\ UNCHANGED <<on, serving, good, share, opened, held, got, cuts, bad, used, has>>
\* The owner ends the grant: no unit lands after that, on either path
\* ("revoke-direct": those of the share do). The share itself ends at the
\* server's next look (Swept); until then a session on it is refused as any.
Revoke == /\ good /\ good' = FALSE
          /\ Left(IF Mutant = "revoke-direct" THEN sess \ {"direct"} ELSE {})
          /\ UNCHANGED <<on, serving, way, share, opened, held, got, cuts, turns, bad, used, has>>
Swept == /\ ~good /\ share # {} /\ share' = {} /\ used' = FALSE /\ Left(sess \ {"share"})
         /\ UNCHANGED <<on, serving, good, way, opened, held, got, cuts, turns, bad, has>>

Next ==
    \/ \E p \in Procs : Start(p) \/ Stop(p) \/ Serve(p)
    \/ Yield \/ Direct \/ Late \/ Asked \/ Claim \/ Reopen \/ Forget \/ Again \/ Done
    \/ \E i \in Units : Land(i) \/ \E p \in {"direct", "share"} : Send(i, p)
    \/ \E p \in {"direct", "share"} : Cut(p)
    \/ ShareEnds \/ Killed \/ Moves \/ Revoke \/ Swept

Spec == Init /\ [][Next]_vars
        /\ \A p \in Procs : WF_vars(Serve(p))
        /\ WF_vars(Yield) /\ WF_vars(Direct) /\ WF_vars(Late) /\ WF_vars(Asked) /\ WF_vars(Claim) /\ WF_vars(Reopen) /\ WF_vars(Forget) /\ WF_vars(Again) /\ WF_vars(Done) /\ WF_vars(Swept)
        /\ \A i \in Units : WF_vars(Land(i)) /\ WF_vars(\E q \in {"direct", "share"} : Send(i, q))

-----------------------------------------------------------------------------
OneServer == Cardinality(serving) <= 1
NothingTwice == \A i \in Units : got[i] <= 1
NoneAfterRevoke == "late" \notin bad
ParkedCarriesNoFile == "bulk" \notin bad
OneShare == Cardinality(share) <= 1
NeverNoPath == ph # "nopath"
DoneIsAll == ph = "done" => held = Units
LimitIsTrue == ph = "limit" => opened = Shares

\* The transfer ends, and never by both waiting: done, or a reason that
\* names what to do, unless nothing runs on the computer.
Ended == <>[](ph \in Ends \/ on = {})
\* The app gives the inbox to nfltr up.
UpServes == [](("up" \in on) => <>("up" \in serving \/ "up" \notin on))

WitnessShareDone == ~(ph = "done" /\ opened > 0 /\ way = FALSE)
WitnessGoesOnByShare == ~(ph = "done" /\ opened > 0 /\ cuts > 0 /\ "app" \notin on)
WitnessBothPaths == sess # {"direct", "share"}
WitnessUpGoesOn == ~(ph = "done" /\ serving = {"up"} /\ turns > 0)
WitnessLimit == ph # "limit"
WitnessRefused == ~(ph = "refused" /\ held # {})
WitnessSameShare == ~(ph = "claim" /\ cuts > 0 /\ opened = 1 /\ share = {1} /\ sess = {})
WitnessAnotherShare == ~(ph = "claim" /\ opened = 2 /\ held # {} /\ turns = 0 /\ cuts = 1)
=============================================================================

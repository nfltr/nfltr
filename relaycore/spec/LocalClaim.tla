----------------------------- MODULE LocalClaim -----------------------------
(* The start of a share between two devices on one network, with no relay *)
(* (spec/README.md "LocalClaim.tla"). At a relay the rendezvous lets one  *)
(* claimer have a code and keeps every other away; here the sender does   *)
(* it itself. The code's number names the sender's host on its network    *)
(* and its port; the receiver puts it behind the prefix of each network   *)
(* it is on, dials those hosts, goes on with one that answers and sends   *)
(* its PAKE there only. The sender answers any connection with the        *)
(* session id, and the first stream that brings a PAKE is the claim:      *)
(* every other one, before or after, is told that the code is used. The   *)
(* sender runs one PAKE for a code (anonshare Sender), so a stranger on   *)
(* the network has one guess at each side, as a relay has.                *)
(* The attacker X dials the sender, sends junk, silence or a guess,       *)
(* and answers on addresses of its own (or in the sender's place). CPace  *)
(* is abstract (spec/proverif/anon_cpace.pv): the two sides agree only    *)
(* with the same words, or on a right guess, which Next leaves out (its   *)
(* odds are the code's: 2^-33 a guess); what is counted is the guesses.   *)
(* After Confirm the share is ShareAddr.tla with Local.                   *)
EXTENDS Naturals, FiniteSets

CONSTANTS XConns,  \* the stranger's connections to the sender
          Hosts,   \* the hosts the receiver's networks give for the number; "S" is the sender, the others X's
          Mutant   \* "none", or a bug put back (spec/README.md)

None == "none"
Conns == XConns \cup {"R"}  \* the sender's connections: X's, and the receiver's

VARIABLES
    sock,     \* the sender's socket is open
    sd,       \* the sender: "waiting", "claimed", "confirmed", "ended"
    conn,     \* each connection at the sender: "none", "open" (it has the session id), "claimer", "used" (told so), "gone"
    paked,    \* the connections whose PAKE the sender answered
    guessesS, \* the stranger's guesses at the sender's words
    dialled,  \* hosts the receiver has an answer from
    to,       \* the host the receiver sent its PAKE to, None before
    pakesR,   \* how many PAKEs the receiver sent
    guessesR, \* the stranger's guesses at the receiver's words
    rv,       \* the receiver: "dialling", "sent", "confirmed", "failed"
    addr,     \* the connections the sender sent its sealed address on
    served,   \* the connections whose data streams the sender served
    late      \* ghost: something was answered after the sender ended

vars == <<sock, sd, conn, paked, guessesS, dialled, to, pakesR, guessesR, rv, addr, served, late>>

TypeOK ==
    /\ sock \in BOOLEAN
    /\ sd \in {"waiting", "claimed", "confirmed", "ended"}
    /\ conn \in [Conns -> {"none", "open", "claimer", "used", "gone"}]
    /\ paked \subseteq Conns /\ addr \subseteq Conns /\ served \subseteq Conns
    /\ guessesS \in 0..Cardinality(Conns) /\ guessesR \in 0..Cardinality(Hosts)
    /\ dialled \subseteq Hosts /\ to \in Hosts \cup {None}
    /\ pakesR \in 0..Cardinality(Hosts)
    /\ rv \in {"dialling", "sent", "confirmed", "failed"}
    /\ late \in BOOLEAN

Init ==
    /\ sock = TRUE /\ sd = "waiting"
    /\ conn = [c \in Conns |-> "none"]
    /\ paked = {} /\ guessesS = 0 /\ dialled = {} /\ to = None /\ pakesR = 0 /\ guessesR = 0
    /\ rv = "dialling" /\ addr = {} /\ served = {} /\ late = FALSE

\* A connection reaches the sender and gets the session id, which is
\* public. One that says nothing stays "open" and spends nothing.
Open(c) ==
    /\ sock /\ conn[c] = "none"
    /\ c = "R" => rv = "dialling"
    /\ conn' = [conn EXCEPT ![c] = IF sd = "waiting" THEN "open" ELSE "used"]
    /\ dialled' = IF c = "R" /\ sd = "waiting" THEN dialled \cup {"S"} ELSE dialled
    /\ late' = (late \/ sd = "ended")
    /\ UNCHANGED <<sock, sd, paked, guessesS, to, pakesR, guessesR, rv, addr, served>>

\* The first bytes were junk, or the bound for a PAKE passed: that
\* connection goes. Mutant junk-spends: it spends the code.
Junk(c) ==
    /\ c # "R" /\ conn[c] = "open" /\ sock
    /\ conn' = [conn EXCEPT ![c] = "gone"]
    /\ IF Mutant = "junk-spends" THEN sd' = "ended" /\ sock' = FALSE ELSE UNCHANGED <<sd, sock>>
    /\ UNCHANGED <<paked, guessesS, dialled, to, pakesR, guessesR, rv, addr, served, late>>

\* A PAKE on connection c: the first is the claim. Mutant two-claims: a
\* later one is answered too.
Pake(c) ==
    /\ sock /\ conn[c] = "open"
    /\ sd = "waiting" \/ (Mutant = "two-claims" /\ sd \in {"claimed", "confirmed"})
    /\ sd' = "claimed" /\ paked' = paked \cup {c}
    /\ guessesS' = IF c = "R" THEN guessesS ELSE guessesS + 1
    /\ conn' = [d \in Conns |-> IF d = c THEN "claimer"
                                ELSE IF conn[d] = "open" /\ Mutant # "two-claims" THEN "used" ELSE conn[d]]

XPake(c) == c # "R" /\ Pake(c) /\ UNCHANGED <<sock, dialled, to, pakesR, guessesR, rv, addr, served, late>>

\* A host of X's on one of the receiver's networks answers its dial.
XAnswers(h) ==
    /\ h # "S" /\ rv = "dialling" /\ h \notin dialled
    /\ dialled' = dialled \cup {h}
    /\ UNCHANGED <<sock, sd, conn, paked, guessesS, to, pakesR, guessesR, rv, addr, served, late>>

\* The receiver sends its one PAKE to one host that answered. Mutant
\* pake-to-all: to each. To a host of X's it is X's one guess at it.
RPake(h) ==
    /\ h \in dialled
    /\ rv = "dialling" \/ (Mutant = "pake-to-all" /\ rv \in {"sent", "failed"} /\ to # h)
    /\ to' = h /\ pakesR' = pakesR + 1 /\ rv' = "sent"
    /\ dialled' = dialled \ {h}
    /\ IF h = "S" /\ conn["R"] = "open" /\ sd = "waiting"
         THEN Pake("R") /\ UNCHANGED guessesR
         ELSE /\ UNCHANGED <<sd, conn, paked, guessesS>>
              /\ guessesR' = IF h = "S" THEN guessesR ELSE guessesR + 1
    /\ UNCHANGED <<sock, addr, served, late>>

\* Key confirmation: with the receiver's PAKE the two agree; with a
\* stranger's guess, which was wrong, the code is burnt and the socket
\* closes (mutant keeps-listening: it stays open).
Confirm ==
    /\ sd = "claimed" /\ conn["R"] = "claimer" /\ rv = "sent" /\ to = "S"
    /\ sd' = "confirmed" /\ rv' = "confirmed" /\ addr' = addr \cup {"R"}
    /\ UNCHANGED <<sock, conn, paked, guessesS, dialled, to, pakesR, guessesR, served, late>>

WrongGuess ==
    /\ sd = "claimed" /\ \E c \in XConns : conn[c] = "claimer"
    /\ sd' = "ended" /\ sock' = (Mutant = "keeps-listening")
    /\ UNCHANGED <<conn, paked, guessesS, dialled, to, pakesR, guessesR, rv, addr, served, late>>

\* The receiver hears that the code is used, that its PAKE went to a
\* stranger, or nothing within its bound.
RFails ==
    /\ rv = "sent" \/ (rv = "dialling" /\ dialled = {})
    /\ ~(to = "S" /\ conn["R"] = "claimer" /\ sd = "claimed")
    /\ rv' = "failed"
    /\ UNCHANGED <<sock, sd, conn, paked, guessesS, dialled, to, pakesR, guessesR, addr, served, late>>

\* A data stream: served on the claimed connection only, once the share
\* is confirmed. The address's own proof is ShareAddr.tla's Admit; that
\* the stream is the claimer's is this rule. Mutant any-connection.
Data(c) ==
    /\ sock /\ sd = "confirmed" /\ conn[c] \in {"claimer", "open", "used"}
    /\ conn[c] = "claimer" \/ Mutant = "any-connection"
    /\ served' = served \cup {c}
    /\ UNCHANGED <<sock, sd, conn, paked, guessesS, dialled, to, pakesR, guessesR, rv, addr, late>>

\* The share ends (a verdict, a cancel, 10 minutes with no claim): the
\* socket closes with it.
End ==
    /\ sd # "ended"
    /\ sd' = "ended" /\ sock' = (Mutant = "keeps-listening")
    /\ UNCHANGED <<conn, paked, guessesS, dialled, to, pakesR, guessesR, rv, addr, served, late>>

Next ==
    \/ \E c \in Conns : Open(c) \/ Junk(c) \/ XPake(c) \/ Data(c)
    \/ \E h \in Hosts : XAnswers(h) \/ RPake(h)
    \/ Confirm \/ WrongGuess \/ RFails \/ End

Fair == WF_vars(Confirm) /\ WF_vars(WrongGuess) /\ WF_vars(RFails) /\ WF_vars(End)
        /\ \A h \in Hosts : WF_vars(RPake(h))

Spec == Init /\ [][Next]_vars
LiveSpec == Spec /\ Fair

\* One PAKE is answered for a code, so a stranger has one guess at the sender.
OneClaim == Cardinality(paked) <= 1 /\ guessesS <= 1
\* The receiver sends one PAKE for a claim, whatever answers it.
OneDial == pakesR <= 1 /\ guessesR <= 1
\* The address and every data stream go to the confirmed receiver alone.
OnlyClaimer == addr \subseteq {"R"} /\ served \subseteq {"R"}
\* A code is spent only by a PAKE or its share's end, never by a
\* connection that brought none: End is the owner's step, so junk alone
\* leaves the sender waiting (action property).
JunkSpendsNothing == [][(\E c \in XConns : conn[c] = "open" /\ conn'[c] = "gone") => sd' = sd]_vars
\* Nothing listens and nothing is answered once the share ended.
BurntAfter == (sd = "ended" => ~sock) /\ ~late

\* Every share ends at both sides.
Ends == <>[](sd = "ended") /\ <>[](rv \in {"confirmed", "failed"})

\* Witnesses (spec.sh: each must be violated, so each is reached).
WitnessPaired == ~(sd = "confirmed" /\ served = {"R"})
WitnessPairedBesideJunk == ~(sd = "confirmed" /\ \E c \in XConns : conn[c] = "gone")
WitnessStrangerBurns == ~(sd = "ended" /\ guessesS = 1 /\ rv = "failed")
WitnessWrongHost == ~(rv = "failed" /\ guessesR = 1 /\ sd = "waiting")
WitnessTold == ~(sd = "confirmed" /\ \E c \in XConns : conn[c] = "used")
=============================================================================

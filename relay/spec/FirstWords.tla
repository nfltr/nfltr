----------------------------- MODULE FirstWords -----------------------------
(* The first messages of a session to a capability address (README        *)
(* "FirstWords.tla"), from the connection it runs on to its first bytes.  *)
(* Three steps used to wait for the one before with no need to:           *)
(*   - the data connection to the relay, for the address: it is opened    *)
(*     while a share's code is still being proved (Ready). It says        *)
(*     nothing but that this machine is here, which its claim said;       *)
(*   - the TLS ClientHello, for the listener's answer: it goes with the   *)
(*     open and offers both kinds of session. It holds no secret and      *)
(*     nothing of the answer (proverif/cap_address.pv, step 3);           *)
(*   - the client's first bytes (a share's transfer id), for the          *)
(*     listener's verdict: they go right behind the proof.                *)
(* The client's proof still waits for the answer it checked against the   *)
(* address, and for the listener's TLS under the pinned key. The relay    *)
(* cannot read, change or reorder what the TLS carries; it can put an     *)
(* answer of its own in place of the listener's, cut the session at any   *)
(* point, and anyone may dial with a wrong secret.                        *)
(* The listener takes the proof first and nothing behind it before the    *)
(* proof passed: a refused session's bytes are dropped with it. The       *)
(* client's dial returns on the verdict alone, so no session is up, and   *)
(* no address of this device is sent (PunchRound.tla AsksForASession),    *)
(* on bytes that were only sent.                                          *)
EXTENDS Naturals, Sequences

CONSTANTS Dials,  \* dials the client makes for its one transfer: a cut one is dialled again
          Mutant  \* "none", or a bug put back

VARIABLES pair,   \* the code: "open", "proved" (the client has the address), "failed"
          conn,   \* the connection opened ahead: "none", "up", "taken", "gone"
          takes,  \* the listener's answer says it takes framed sessions (signed)
          n,      \* the dial under way
          good,   \* this dial's secret is the address's
          c,      \* the client: "idle", "hello" (open and hello out), "sent" (proof and bytes out),
                  \* "up", "refused", "other" (the answer was not this address's), "cut", "done"
          chk,    \* the client checked this dial's answer
          fr,     \* the client frames this session for direct paths
          up,     \* what is on its way to the listener
          down,   \* and to the client: "answer", "forged", "flight" (TLS), "verdict", "end", "data" (the service's)
          l,      \* the listener's session: "wait", "admitted", "refused", "cut"
          passed, \* ghost: this session's proof passed
          took,   \* ghost: the service got this session's first bytes
          early,  \* ghost: it got them from a session whose proof had not passed
          bare,   \* ghost: a proof went out on an answer nobody checked
          asked,  \* ghost: the client sent its addresses
          asks,   \* ghost: before the verdict
          ran     \* ghost: sessions the connection opened ahead carried
vars == <<pair, conn, takes, n, good, c, chk, fr, up, down, l, passed, took, early, bare, asked, asks, ran>>

TypeOK ==
    /\ pair \in {"open", "proved", "failed"} /\ conn \in {"none", "up", "taken", "gone"}
    /\ takes \in BOOLEAN /\ n \in 0..Dials /\ good \in BOOLEAN
    /\ c \in {"idle", "hello", "sent", "up", "refused", "other", "cut", "done"}
    /\ chk \in BOOLEAN /\ fr \in BOOLEAN
    /\ l \in {"wait", "admitted", "refused", "cut"}
    /\ Len(up) <= 2 /\ Len(down) <= 2 /\ ran \in 0..Dials

Init ==
    /\ pair = "open" /\ conn = "none" /\ takes \in BOOLEAN
    /\ n = 0 /\ good = TRUE /\ c = "idle" /\ chk = FALSE /\ fr = FALSE
    /\ up = <<>> /\ down = <<>> /\ l = "wait"
    /\ passed = FALSE /\ took = FALSE /\ early = FALSE /\ bare = FALSE
    /\ asked = FALSE /\ asks = FALSE /\ ran = 0

\* The data connection, opened as the code is claimed; no session is on it.
Ready ==
    /\ pair = "open" /\ conn = "none" /\ conn' = "up"
    /\ UNCHANGED <<pair, takes, n, good, c, chk, fr, up, down, l, passed, took, early, bare, asked, asks, ran>>
\* The pairing ends: the client holds the address, or the share is over.
Pair(ok) ==
    /\ pair = "open" /\ pair' = IF ok THEN "proved" ELSE "failed"
    /\ UNCHANGED <<conn, takes, n, good, c, chk, fr, up, down, l, passed, took, early, bare, asked, asks, ran>>
\* A connection nobody took ends: its bound, the share's end, or the path's.
Drop ==
    /\ conn = "up" /\ Mutant # "ready-left" /\ conn' = "gone"
    /\ UNCHANGED <<pair, takes, n, good, c, chk, fr, up, down, l, passed, took, early, bare, asked, asks, ran>>

\* A dial: the open and the hello in one flight, on the connection opened
\* ahead (one session's, ever; mutant ready-twice) or on one of its own.
Dial(g) ==
    /\ pair = "proved" \/ (Mutant = "dial-unpaired" /\ pair = "open")
    /\ c \in {"idle", "cut"} /\ n < Dials
    /\ conn' = IF conn = "up" /\ Mutant # "ready-twice" THEN "taken" ELSE conn
    /\ ran' = IF conn = "up" THEN ran + 1 ELSE ran
    /\ n' = n + 1 /\ good' = g /\ c' = "hello" /\ l' = "wait" /\ chk' = FALSE /\ fr' = FALSE
    /\ up' = <<"hello">> /\ down' = <<>> /\ passed' = FALSE /\ took' = FALSE
    /\ UNCHANGED <<pair, takes, early, bare, asked, asks>>

\* The listener's answer and its TLS flight; or an answer of the relay's.
Answer(own) ==
    /\ up # <<>> /\ Head(up) = "hello" /\ up' = Tail(up)
    /\ down' = <<IF own THEN "answer" ELSE "forged", "flight">>
    /\ UNCHANGED <<pair, conn, takes, n, good, c, chk, fr, l, passed, took, early, bare, asked, asks, ran>>
\* The client checks the answer before TLS reads a byte: another's ends the
\* dial, its proof unsent (mutant answer-unchecked: TLS runs on).
Check ==
    /\ c = "hello" /\ down # <<>> /\ Head(down) \in {"answer", "forged"}
    /\ down' = Tail(down)
    /\ chk' = (Head(down) = "answer")
    /\ c' = IF Head(down) = "forged" /\ Mutant # "answer-unchecked" THEN "other" ELSE c
    /\ UNCHANGED <<pair, conn, takes, n, good, fr, up, l, passed, took, early, bare, asked, asks, ran>>
\* The listener's TLS under the pinned key, which names the session's kind:
\* the proof, then the first bytes, in one flight. The client frames the
\* session as the checked answer and the TLS both say, not as it offered
\* (mutant frames-offered).
Prove ==
    /\ c = "hello" /\ down # <<>> /\ Head(down) = "flight"
    /\ down' = Tail(down) /\ c' = "sent"
    /\ fr' = (takes \/ Mutant = "frames-offered")
    /\ bare' = (bare \/ ~chk)
    /\ up' = IF Mutant = "bytes-lead" THEN <<"bytes", "proof">> ELSE <<"proof", "bytes">>
    /\ UNCHANGED <<pair, conn, takes, n, good, chk, l, passed, took, early, asked, asks, ran>>

\* The listener reads the proof. A pass: the verdict goes. A failure: the
\* session ends with no verdict and what is behind the proof goes with it
\* (mutant keep-refused: the service still reads it).
Proof ==
    /\ l = "wait" /\ up # <<>> /\ Head(up) = "proof"
    /\ up' = Tail(up)
    /\ IF good \/ Mutant = "no-check"
         THEN l' = "admitted" /\ passed' = good /\ down' = Append(down, "verdict")
         ELSE l' = "refused" /\ passed' = FALSE /\ down' = Append(down, "end")
    /\ UNCHANGED <<pair, conn, takes, n, good, c, chk, fr, took, early, bare, asked, asks, ran>>

\* The service reads the first bytes and answers (the manifest).
Take ==
    /\ up # <<>> /\ Head(up) = "bytes"
    /\ l = "admitted" \/ (Mutant = "keep-refused" /\ l = "refused") \/ (Mutant = "bytes-lead" /\ l = "wait")
    /\ up' = Tail(up) /\ took' = TRUE /\ early' = (early \/ ~passed)
    /\ down' = IF l = "admitted" THEN Append(down, "data") ELSE down
    /\ UNCHANGED <<pair, conn, takes, n, good, c, chk, fr, l, passed, bare, asked, asks, ran>>

\* The client reads: the verdict makes its dial return, the end refuses it.
\* Mutant up-on-send is below.
Read ==
    /\ down # <<>> /\ c \in {"sent", "up"}
    /\ down' = Tail(down)
    /\ c' = CASE Head(down) = "verdict" -> "up"
              [] Head(down) = "end" -> "refused"
              [] OTHER -> "done"
    /\ UNCHANGED <<pair, conn, takes, n, good, chk, fr, up, l, passed, took, early, bare, asked, asks, ran>>

\* The client's direct paths ask: their addresses go only on a session that is up.
Ask ==
    /\ c = "up" \/ (Mutant = "up-on-send" /\ c = "sent")
    /\ ~asked /\ asked' = TRUE /\ asks' = (c = "sent")
    /\ UNCHANGED <<pair, conn, takes, n, good, c, chk, fr, up, down, l, passed, took, early, bare, ran>>

\* The relay cuts the session. A client that had no verdict was not
\* refused: it dials again.
Cut ==
    /\ c \in {"hello", "sent", "up"}
    /\ up' = <<>> /\ down' = <<>> /\ c' = IF Mutant = "cut-refuses" THEN "refused" ELSE "cut"
    /\ l' = IF l = "refused" THEN l ELSE "cut"
    /\ UNCHANGED <<pair, conn, takes, n, good, chk, fr, passed, took, early, bare, asked, asks, ran>>

Next == \/ Ready \/ Drop
        \/ \E b \in BOOLEAN : Pair(b) \/ Dial(b) \/ Answer(b)
        \/ Check \/ Prove \/ Proof \/ Take \/ Read \/ Ask \/ Cut

Spec == Init /\ [][Next]_vars
        /\ WF_vars((\E b \in BOOLEAN : Answer(b)) \/ Check \/ Prove \/ Proof \/ Take \/ Read) /\ WF_vars(Drop)

\* Before the code is proved the relay sees a connection and no session.
QuietUnpaired == pair # "proved" => (n = 0 /\ up = <<>>)
\* The connection opened ahead carries one session at most.
OneSession == ran <= 1
\* The proof goes only to a listener whose answer was the address's.
ProofAfterAnswer == ~bare
\* Both ends frame the session, or neither does.
SameFraming == c \in {"sent", "up", "done"} => fr = takes
\* The service acts on the first bytes only after a passing verdict, and a
\* failed proof discards them.
AfterVerdict == ~early
RefusedTakesNothing == (l = "refused" \/ ~good) => ~took
\* The dial returns up only on the verdict; refused only by the listener.
UpIsAdmitted == c \in {"up", "done"} => passed
RefusedIsRefused == c = "refused" => l = "refused"
\* No address of the device before the verdict.
AsksWhenUp == ~asks
\* A session that is not cut answers.
Answers == (c \in {"hello", "sent"}) ~> (c \in {"done", "refused", "other", "cut"})
\* A connection nobody takes does not stay.
NoneLeft == (conn = "up") ~> (conn # "up")

\* Witnesses: each must be violated.
W_BytesBeforeVerdictRead == ~(took /\ c = "sent")
W_RefusedWithBytes == ~(l = "refused" /\ up # <<>>)
W_CutThenDone == ~(c = "done" /\ n = 2)
W_ReadyCarried == ~(c = "done" /\ conn = "taken" /\ n = 1)
W_ReadyUnused == ~(pair = "failed" /\ conn = "gone")
W_OtherRefused == ~(c = "other")
=============================================================================

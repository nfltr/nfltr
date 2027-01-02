------------------------------ MODULE ShareAddr ------------------------------
(* One address per engine (spec/README.md "ShareAddr.tla"; design        *)
(* spec/README.md). The                   share code is a short handle:  *)
(* the anonshare rendezvous runs CPace (wire v4), then the sender mints  *)
(* an ephemeral nf1 capability address for this one transfer, binds its  *)
(* rid to the share's box at the relay (so the relay applies the share's *)
(* budget and life to it, and drops it with the box), and sends the     *)
(* address to the receiver sealed under a key derived from the v4 ISK.   *)
(* The transfer then runs on nf1 only (send's engine: direct first,      *)
(* relay fallback); the box carries signalling only (the end word, the   *)
(* abandon and detach notices), never a data record. The relay is the    *)
(* attacker: it routes, sees every relayed byte, may guess the code once *)
(* (CPace, spec/proverif/anon_cpace.pv: a wrong guess burns the code),   *)
(* hands the rid to anyone (an outsider X dials it), answers the         *)
(* receiver's nf1 open itself, and may die. Cryptography is abstract:    *)
(* a party knows the address's secret only if it was given it in clear   *)
(* or under a key it holds; anon_cpace.pv and cap_address.pv prove the   *)
(* two primitives this composes (ISK secrecy, the pin and proof).        *)
(* The end: the receiver commits and sends its OK; what it committed it  *)
(* keeps, whether or not the sender's word comes (the final session's    *)
(* clean end, END over the box), unless its user cancelled before it     *)
(* kept. It answers on the final session that it                         *)
(* kept; the sender says sent only on that answer, else unconfirmed.     *)
(* Local: the share of two devices on one network with no relay          *)
(* (LocalClaim.tla has its claim): the box and the nf1 sessions are      *)
(* streams of the one connection the claimer made to the sender, the     *)
(* attacker "relay" is whoever else is on that network (it sits between, *)
(* answers in the sender's place, dials the sender), and there is nobody *)
(* to BIND to: the sender serves the rid itself.                         *)
EXTENDS Naturals, FiniteSets

CONSTANTS MaxUnits,  \* data units one transfer moves
          RelayDies, \* the relay (the box) may go away
          Local,     \* no relay: the box and nf1 are one connection between the two
          Mutant     \* "none", or a bug put back (spec/README.md)

Dialers == {"R", "relay", "X"}  \* the receiver, the relay itself, an outsider
None == "none"

VARIABLES
    rdv,    \* the rendezvous: "open", "confirmed" (CPace done), "burnt" (a wrong guess)
    cap,    \* the capability: "none", "minted", "bound" (rid bound to the box), "spent" (admitted), "burnt"
    seen,   \* what the relay learnt of the address: subset of {"rid", "sec"}
    offer,  \* the address in flight to the receiver: None, "sealed", "clear"
    rcap,   \* the receiver holds the address
    adm,    \* the dialers the sender's nf1 server admitted (the proof checked)
    uses,   \* transfers the server admitted on the address (stripes and resumes of one transfer are one)
    rsrv,   \* whom the receiver's nf1 session reached: None, "S", "relay"
    data,   \* the paths data units took: subset of {"nf1", "box"}
    leak,   \* data units the relay could read
    moved,  \* data units delivered to the receiver
    nf1,    \* the nf1 session: "none", "up", "dead"
    box,    \* the anonshare box (signalling): "up", "dead"
    rb,     \* the relay holds the rid bound to the box (W2): it budgets its relayed legs as the box's
    rok,    \* the receiver committed every unit and sent its OK
    okq,    \* the OK in flight on nf1
    sok,    \* the sender holds the OK
    word,   \* the sender's word in flight: subset of {"nf1", "box"}
    sv,     \* the sender's verdict: "", "sent", "unconfirmed", "failed", "abandoned"
    rv,     \* the receiver's verdict: "", "kept", "refused" (its user cancelled before it kept),
            \* "removed" (what it committed went for a word that did not come: mutant only), "failed", "abandoned"
    cls,    \* the sender's CLOSE on the box: "no", "sent", "cut" (ghost: it cut the only word there was)
    late,   \* ghost: an admission came after a verdict
    act,    \* the last step, for the witnesses
    asked,  \* times the receiver's person was asked whether to take the offer (and took it)
    pakes   \* CPace runs the relay let anyone make on the code: each one is a guess

vars == <<rdv, cap, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rb,
          rok, okq, sok, word, sv, rv, cls, late, act, asked, pakes>>

TypeOK ==
    /\ rdv \in {"open", "confirmed", "burnt"}
    /\ cap \in {"none", "minted", "bound", "spent", "burnt"}
    /\ seen \subseteq {"rid", "sec"}
    /\ offer \in {None, "sealed", "clear"}
    /\ rcap \in BOOLEAN
    /\ adm \subseteq Dialers /\ uses \in 0..2
    /\ rsrv \in {None, "S", "relay"}
    /\ data \subseteq {"nf1", "box"}
    /\ leak \in 0..MaxUnits /\ moved \in 0..MaxUnits
    /\ nf1 \in {"none", "up", "dead"} /\ box \in {"up", "dead"} /\ rb \in BOOLEAN
    /\ rok \in BOOLEAN /\ okq \in BOOLEAN /\ sok \in BOOLEAN
    /\ word \subseteq {"nf1", "box"}
    /\ sv \in {"", "sent", "unconfirmed", "failed", "abandoned"}
    /\ rv \in {"", "kept", "refused", "removed", "failed", "abandoned"}
    /\ cls \in {"no", "sent", "cut"}
    /\ late \in BOOLEAN /\ asked \in 0..2 /\ pakes \in 0..2

Init ==
    /\ rdv = "open" /\ cap = "none" /\ seen = {} /\ offer = None /\ rcap = FALSE
    /\ adm = {} /\ uses = 0 /\ rsrv = None /\ data = {} /\ leak = 0 /\ moved = 0
    /\ nf1 = "none" /\ box = "up" /\ rb = FALSE /\ rok = FALSE /\ okq = FALSE /\ sok = FALSE
    /\ word = {} /\ sv = "" /\ rv = "" /\ cls = "no" /\ late = FALSE /\ act = "init"
    /\ asked = 0 /\ pakes = 0

Live == cap \in {"minted", "bound", "spent"}
Ended(v) == v # ""
\* The address burns at both ends' verdict, and at every early end
\* (mutants no-burn-on-end, no-burn-on-abandon keep it usable).
Burn(m) == IF Mutant = m THEN cap ELSE "burnt"

\* CPace through the box: the relay's one guess (a wrong one burns the
\* code; CPace gives it no better than one guess per party), or the two
\* parties' run with key confirmation (anon_cpace.pv: only they hold ISK).
Guess ==
    /\ rdv = "open" /\ box = "up"
    /\ rdv' = "burnt" /\ sv' = "failed" /\ rv' = "failed"
    /\ act' = "Guess"
    /\ UNCHANGED <<cls, cap, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, late, rb>>

Confirm ==
    /\ rdv = "open" /\ box = "up"
    /\ rdv' = "confirmed" /\ act' = "Confirm"
    /\ UNCHANGED <<cls, cap, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, sv, rv, late, rb>>

\* The sender mints a fresh nf1 address (key pair, secret) for this transfer.
Mint ==
    /\ rdv = "confirmed" /\ cap = "none" /\ sv = ""
    /\ cap' = "minted" /\ act' = "Mint"
    /\ UNCHANGED <<cls, rdv, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, sv, rv, late, rb>>

\* The sender binds the rid to the box at the relay (BIND: rid and the
\* registration proof; the relay learns the rid, never the secret).
Bind ==
    /\ cap = "minted" /\ box = "up"
    /\ cap' = "bound" /\ seen' = seen \cup {"rid"} /\ rb' = ~Local
    /\ act' = "Bind"
    /\ UNCHANGED <<cls, rdv, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, sv, rv, late>>

\* The sender sends the address in an AEAD record under the v4 key
\* "address S->R" (HKDF(ISK, salt sid_output)). Mutant cap-clear: in
\* clear; seal-routing-id: under a key from the relay's routing id.
SendCap ==
    /\ cap = "bound" /\ offer = None /\ box = "up" /\ sv = ""
    /\ offer' = IF Mutant = "cap-clear" THEN "clear" ELSE "sealed"
    /\ seen' = IF Mutant \in {"cap-clear", "seal-routing-id"} THEN seen \cup {"sec"} ELSE seen
    /\ act' = "SendCap"
    /\ UNCHANGED <<cls, rdv, cap, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, sv, rv, late, rb>>

RecvCap ==
    /\ offer # None /\ ~rcap /\ box = "up" /\ rv = ""
    /\ rcap' = TRUE /\ act' = "RecvCap"
    /\ UNCHANGED <<cls, rdv, cap, seen, offer, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, sv, rv, late, rb>>

Knows(d) == CASE d = "R" -> rcap [] d = "relay" -> "sec" \in seen [] d = "X" -> FALSE

\* A new transfer's nf1 open of the rid (the relay routes any; X has the
\* rid from the relay) reaching the sender's server: admitted only with
\* the proof over the TLS exporter (needs the secret; mutant no-proof)
\* and only while the address is bound and no transfer used it (mutant
\* reuse: a second transfer, the receiver's again or anyone's). The
\* stripes and resumed sessions of the admitted transfer carry its id
\* and are that transfer, not a new one.
Admit(d) ==
    /\ cap \in {"bound", "spent"} /\ "rid" \in seen /\ uses < 2
    /\ Knows(d) \/ Mutant = "no-proof"
    /\ Local => box = "up" \* a session is a stream of the claimed connection
    /\ cap = "bound" \/ Mutant = "reuse"
    /\ adm' = adm \cup {d} /\ uses' = uses + 1 /\ cap' = "spent"
    /\ nf1' = IF d = "R" THEN "up" ELSE nf1
    /\ rsrv' = IF d = "R" THEN "S" ELSE rsrv
    /\ late' = (late \/ Ended(sv) \/ Ended(rv)) /\ act' = "Admit"
    /\ UNCHANGED <<cls, rdv, seen, offer, rcap, data, leak, moved, box, rok, okq, sok, word, sv, rv, rb>>

\* The receiver's person takes the offer, once the address is there: the
\* question of this share. No session is opened before it.
Ask ==
    /\ rcap /\ asked = 0 /\ rv = ""
    /\ asked' = 1 /\ act' = "Ask"
    /\ UNCHANGED <<cls, rdv, cap, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, sv, rv, late, rb, pakes>>

\* The receiver opens a session again after one that was cut, the
\* transfer's first one too (send spec/Reopen.tla: when, and for how long),
\* until either side's verdict: the same transfer on the address it
\* holds. It claims no code and asks nobody: a cut one gives no second
\* guess at the code and no second question. (An open that failed before
\* the sender admitted it changed nothing here: Admit is still to come.)
\* Mutant again-claims: it starts over from the code; again-asks: from the
\* offer.
Again ==
    /\ nf1 = "dead" /\ rsrv = "S" /\ cap = "spent" /\ box = "up"
    /\ sv = "" /\ rv = "" /\ ~rok
    /\ nf1' = "up" /\ act' = "Again"
    /\ pakes' = IF Mutant = "again-claims" THEN pakes + 1 ELSE pakes
    /\ asked' = IF Mutant = "again-asks" THEN asked + 1 ELSE asked
    /\ UNCHANGED <<cls, rdv, cap, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, box, rok, okq, sok, word, sv, rv, late, rb>>

\* The relay answers the receiver's open itself: the receiver takes it
\* only if the answer's key matches the pin, which needs the secret,
\* and refuses it otherwise (mutant no-pin: it takes any answer).
Impersonate ==
    /\ rcap /\ rsrv = None /\ rv = ""
    /\ IF "sec" \in seen \/ Mutant = "no-pin"
         THEN rsrv' = "relay" /\ nf1' = "up"
         ELSE UNCHANGED <<rsrv, nf1, rb>>
    /\ act' = "Impersonate"
    /\ UNCHANGED <<cls, rdv, cap, seen, offer, rcap, adm, uses, data, leak, moved, box, rok, okq, sok, word, sv, rv, late, rb>>

\* One data unit: on the nf1 session (direct or relayed: both nf1, both
\* end to end under the session's TLS), or (mutant box-data, the old
\* CLI share path) as a record on the box.
Move ==
    /\ nf1 = "up" /\ moved < MaxUnits /\ sv = "" /\ rv = ""
    /\ IF Mutant = "box-data" /\ box = "up"
         THEN data' = data \cup {"box"} ELSE data' = data \cup {"nf1"}
    /\ moved' = moved + 1
    /\ leak' = IF rsrv = "relay" THEN leak + 1 ELSE leak
    /\ act' = "Move"
    /\ UNCHANGED <<cls, rdv, cap, seen, offer, rcap, adm, uses, rsrv, nf1, box, rok, okq, sok, word, sv, rv, late, rb>>

\* The end (ShareEnd.tla on nf1): the receiver commits and sends OK.
Commit ==
    /\ nf1 = "up" /\ moved = MaxUnits /\ ~rok /\ rv = ""
    /\ rok' = TRUE /\ okq' = TRUE /\ act' = "Commit"
    /\ UNCHANGED <<cls, rdv, cap, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, sok, word, sv, rv, late, rb>>

\* The sender takes the OK and gives its word: the final session's clean
\* end, and END over the box, which may fail to go (a chained box that lost
\* a frame takes no more words, only a CLOSE).
RecvOK ==
    /\ okq /\ nf1 = "up" /\ rsrv = "S" /\ sv = ""
    /\ okq' = FALSE /\ sok' = TRUE /\ word' \in {{"nf1", "box"}, {"nf1"}}
    /\ act' = "RecvOK"
    /\ UNCHANGED <<cls, rdv, cap, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, sv, rv, late, rb>>

\* The sender's CLOSE on the box, after its word. The receiver's side ends
\* the share on it, its nf1 session too, unless the END came before it; so
\* with no END it waits until the receiver took the clean end (it kept), or
\* the session is dead. The code sees both on the session: the receiver
\* answers there that it kept (one byte, after the clean end), and the
\* sender closes nothing (the session, its listener, the box) before that
\* answer or the session's end. Mutant close-overtakes: it does not wait.
SendClose ==
    /\ sok /\ cls = "no" /\ box = "up"
    /\ "box" \in word \/ rv # "" \/ nf1 # "up" \/ Mutant = "close-overtakes"
    /\ cls' = IF "box" \notin word /\ rv = "" /\ nf1 = "up" THEN "cut" ELSE "sent"
    /\ nf1' = "dead" /\ act' = "SendClose"
    /\ UNCHANGED <<rdv, cap, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, box, rok, okq, sok, word, sv, rv, late, rb>>

\* The receiver keeps what it committed: its own decision (the transfer's
\* manifest was the offer's before a byte was written). No word of the sender's
\* is needed for it, and none missing undoes it (a path that dies after
\* the commit leaves the files where they are). Reject: its user
\* cancelled before it kept: what landed goes, and the receiver never says
\* it kept. What else appears in its directory is no reason for it.
Keep ==
    /\ rok /\ rv = ""
    /\ rv' = "kept" /\ act' = "Keep"
    /\ cap' = IF Ended(sv) THEN Burn("no-burn-on-end") ELSE cap
    /\ UNCHANGED <<cls, rdv, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, sv, late, rb>>

Reject ==
    /\ rok /\ rv = ""
    /\ rv' = "refused" /\ act' = "Reject"
    /\ cap' = IF Ended(sv) THEN Burn("no-burn-on-end") ELSE cap
    /\ UNCHANGED <<cls, rdv, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, sv, late, rb>>

\* The receiver's answer that it kept rides the final nf1 session, behind
\* its OK: the sender says sent only when it reads it there. Mutant
\* end-says-sent: the sender says sent once its END went on the box,
\* whatever the receiver answered (the code before this rule: a receiver
\* whose network dropped after its OK had kept nothing it could say).
Answered ==
    /\ sok /\ sv = ""
    /\ \/ rv = "kept" /\ nf1 = "up"
       \/ Mutant = "end-says-sent" /\ "box" \in word /\ box = "up"
    /\ sv' = "sent" /\ cap' = Burn("no-burn-on-end") /\ act' = "Answered"
    /\ UNCHANGED <<cls, rdv, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, rv, late, rb>>

\* The sender's bound with no answer: unconfirmed if it holds the OK,
\* failed if not (mutants fin-says-incomplete, fail-says-done).
SenderBound ==
    /\ sv = "" /\ ~(rv = "kept" /\ nf1 = "up")
    /\ nf1 # "up" \/ box # "up" \/ (Ended(rv) /\ rv # "kept")
    /\ sv' = CASE Mutant = "fin-says-incomplete" /\ sok -> "failed"
               [] Mutant = "fail-says-done" -> "sent"
               [] sok -> "unconfirmed"
               [] OTHER -> "failed"
    /\ cap' = CASE cap = "none" -> "none"
               [] Ended(rv) -> Burn("no-burn-on-end")
               [] OTHER -> Burn("no-burn-on-abandon")
    /\ act' = "SenderBound"
    /\ UNCHANGED <<cls, rdv, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, rv, late, rb>>

\* The receiver's bound passes before it committed (its session dead and
\* no box, or the sender ended with no word): failed. A receiver that
\* committed never ends here: it keeps (Keep). Mutant linger-removes: it
\* does, and what it committed goes for a word that did not come.
Linger ==
    /\ rv = "" /\ ((nf1 # "up" /\ (box # "up" \/ (sok /\ "box" \notin word))) \/ (Ended(sv) /\ word = {}))
    /\ ~rok \/ Mutant = "linger-removes"
    /\ rv' = IF rok THEN "removed" ELSE "failed"
    /\ cap' = CASE cap = "none" -> "none"
               [] Ended(sv) -> Burn("no-burn-on-end")
               [] OTHER -> Burn("no-burn-on-abandon")
    /\ act' = "Linger"
    /\ UNCHANGED <<cls, rdv, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, sv, late, rb>>

\* Either side quits before the end (Ctrl-C, the life or quiet bound):
\* the address burns at once; the notice goes over the box, and the
\* other side ends on it or on its own bound.
AbandonS ==
    /\ sv = "" /\ ~sok
    /\ sv' = "abandoned" /\ word' = {}
    /\ cap' = IF cap = "none" THEN "none" ELSE Burn("no-burn-on-abandon")
    /\ act' = "AbandonS"
    /\ UNCHANGED <<cls, rdv, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, rv, late, rb>>

AbandonR ==
    /\ rv = "" /\ ~rok
    /\ rv' = "abandoned"
    /\ cap' = IF cap = "none" THEN "none" ELSE Burn("no-burn-on-abandon")
    /\ act' = "AbandonR"
    /\ UNCHANGED <<cls, rdv, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, nf1, box, rok, okq, sok, word, sv, late, rb>>

PathDies ==
    /\ ~Local \* there the connection dies whole (RelayDie)
    /\ nf1 = "up" /\ nf1' = "dead" /\ okq' = FALSE /\ act' = "PathDies"
    /\ UNCHANGED <<cls, rdv, cap, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, box, rok, sok, word, sv, rv, late, rb>>

\* The box ends (the relay goes away): the relay drops the rid bound to
\* it in the same step (W5; mutant bind-outlives-box keeps it bound).
\* Local: the one connection dies, the nf1 sessions with the box.
RelayDie ==
    /\ RelayDies /\ box = "up" /\ box' = "dead" /\ act' = "RelayDie"
    /\ rb' = (rb /\ Mutant = "bind-outlives-box")
    /\ nf1' = IF Local /\ nf1 = "up" THEN "dead" ELSE nf1
    /\ okq' = (okq /\ ~Local)
    /\ UNCHANGED <<cls, rdv, cap, seen, offer, rcap, adm, uses, rsrv, data, leak, moved, rok, sok, word, sv, rv, late>>

\* The steps that ask nobody and run no CPace, the two that run it, and the
\* sessions the receiver opens: none before its person took the offer.
Still == UNCHANGED <<asked, pakes>>
Pake == pakes' = pakes + 1 /\ UNCHANGED asked
Opens(d) == Admit(d) /\ (d = "R" => asked > 0) /\ Still

Next ==
    \/ (Guess \/ Confirm) /\ Pake
    \/ (Mint \/ Bind \/ SendCap \/ RecvCap) /\ Still
    \/ Ask \/ Again
    \/ \E d \in Dialers : Opens(d)
    \/ (Impersonate \/ Move \/ Commit \/ RecvOK \/ SendClose \/ Keep \/ Reject \/ Answered) /\ Still
    \/ (SenderBound \/ Linger \/ AbandonS \/ AbandonR \/ PathDies \/ RelayDie) /\ Still

\* Again is not fair: a path that dies each time ends on a bound.
Fair == WF_vars((Confirm /\ Pake) \/ Ask \/ Opens("R")
                \/ ((Mint \/ Bind \/ SendCap \/ RecvCap \/ Move \/ Commit \/ RecvOK \/ SendClose
                     \/ Keep \/ Answered \/ SenderBound \/ Linger) /\ Still))

Spec == Init /\ [][Next]_vars
LiveSpec == Spec /\ Fair

\* The relay never holds a usable capability.
RelayNoCap == "sec" \notin seen
\* The capability works once and only for the receiver; the relay never
\* reads a data unit (it never stands in for the sender).
OnlyParties == adm \subseteq {"R"} /\ rsrv # "relay" /\ leak = 0
OneUse == uses <= 1
\* One code, one CPace run, whoever makes it and however often the
\* transfer's sessions are cut: a session opened again is no guess.
OneGuess == pakes <= 1
\* The person is asked once for a share.
OneQuestion == asked <= 1
\* A bound rid never outlives its box: the relay budgets its relayed
\* legs as the box's only while the box lives (W5).
BindWithBox == rb => box = "up"
\* No data path besides nf1 after the exchange.
OnlyNF1 == data \subseteq {"nf1"}
\* No admission after either end's verdict: the address is burnt.
NoUseAfterEnd == ~late /\ ((Ended(sv) /\ Ended(rv)) => cap \in {"none", "burnt"})
\* The end's rules: the sender holding the OK never says failed; Sent
\* only when the receiver kept; the receiver keeps only what it committed,
\* and what it committed never goes for a word that did not come.
NoIncomplete == sok => sv # "failed"
DoneKept == sv = "sent" => rv = "kept"
KeptCommitted == rv = "kept" => rok
CommittedStays == rv # "removed"
\* The sender's CLOSE never ends the final session while the receiver's
\* answer may still come on it and no END went (the sender would be
\* unconfirmed with nothing wrong).
CloseLosesNoWord == cls # "cut"

\* Every share ends at both sides and its address burns (LiveSpec).
EndsBurnt == <>[](Ended(sv) /\ Ended(rv) /\ cap \in {"none", "burnt"})

\* Witnesses (spec.sh: each must be violated, so each is reached).
WitnessSent == ~(sv = "sent" /\ rv = "kept")
WitnessUnconfirmed == ~(sv = "unconfirmed" /\ rv = "kept")
WitnessKeptNoWord == ~(rv = "kept" /\ nf1 = "dead" /\ ~sok)
WitnessRefused == ~(rv = "refused" /\ sv = "unconfirmed")
WitnessClosedNoEnd == ~(cls = "sent" /\ "box" \notin word /\ rv = "kept")
WitnessAgain == ~(act = "Again" /\ moved = 0)
WitnessGuessBurns == ~(rdv = "burnt")
WitnessAbandonBurns == ~(rv = "abandoned" /\ cap = "burnt" /\ "rid" \in seen)
=============================================================================

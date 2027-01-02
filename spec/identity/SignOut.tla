---------------------------- MODULE SignOut ----------------------------
(* Signing out on the computer that runs its organisation, and in again
   (spec/identity/README.md "SignOut.tla").

   The computer holds organisation A (root, issuer, its own membership) in
   one directory. nfltr logout pauses the service, moves that directory
   aside with one rename (the only step that decides: before it the computer
   is signed in, from it on it is signed out), ends the session at the relay
   and forgets it. nfltr login makes a session of some person and then asks
   the relay which organisation the session's account holds: A's moves the
   directory back, any other is undone. Either command can be stopped
   between any two steps (Stop: a kill; the power), and the service manager
   starts an installed service again whenever it is not paused.

   A member machine's certificate runs out while no issuer answers; it asks
   again by itself, and an issuer renews it (within the 90-day grace, which
   is outside this model: Keep.tla). *)
EXTENDS Naturals

CONSTANTS Mutant, None

Accounts == {"A", "B"} \* the owner's, and somebody else's

VARIABLES
    live,   \* the organisation in the directory every command reads
    aside,  \* the one signed out of
    sess,   \* whose session is on disk
    adm,    \* the relay admits that session
    inst,   \* the service is installed
    mem,    \* a process has A's keys open (it runs, and began with live = A)
    pc,     \* where a running logout is: idle, paused, aside, ended
    cert,   \* the member's certificate: good, over
    madeB,  \* ghost: another organisation was made or joined here
    silent  \* ghost: nothing of A was signed or served while signed out

vars == <<live, aside, sess, adm, inst, mem, pc, cert, madeB, silent>>

TypeOK ==
    /\ live \in Accounts \cup {None} /\ aside \in {"A", None}
    /\ sess \in Accounts \cup {None} /\ adm \in BOOLEAN /\ inst \in BOOLEAN /\ mem \in BOOLEAN
    /\ pc \in {"idle", "paused", "aside", "ended"} /\ cert \in {"good", "over"}
    /\ madeB \in BOOLEAN /\ silent \in BOOLEAN

Init ==
    /\ live = "A" /\ aside = None /\ sess = "A" /\ adm = TRUE /\ inst = TRUE /\ mem = TRUE
    /\ pc = "idle" /\ cert = "good" /\ madeB = FALSE /\ silent = TRUE

SignedOut == live # "A"

-----------------------------------------------------------------------------
\* nfltr logout.

\* The person said yes: the service stops, still installed.
Pause ==
    /\ pc = "idle" /\ live = "A"
    /\ pc' = "paused" /\ mem' = (Mutant = "aside-while-serving")
    /\ UNCHANGED <<live, aside, sess, adm, inst, cert, madeB, silent>>

\* The rename. Mutant "end-first": the session ends before it.
Aside ==
    /\ pc = (IF Mutant = "end-first" THEN "ended" ELSE "paused") /\ live = "A"
    /\ aside' = "A" /\ live' = None /\ pc' = "aside"
    /\ UNCHANGED <<sess, adm, inst, mem, cert, madeB, silent>>

\* A logout run again after one that was stopped goes on here.
Again ==
    /\ pc = "idle" /\ aside = "A" /\ sess # None
    /\ pc' = "aside"
    /\ UNCHANGED <<live, aside, sess, adm, inst, mem, cert, madeB, silent>>

End ==
    /\ pc = (IF Mutant = "end-first" /\ live = "A" THEN "paused" ELSE "aside")
    /\ adm' = FALSE /\ pc' = "ended"
    /\ UNCHANGED <<live, aside, sess, inst, mem, cert, madeB, silent>>

Forget ==
    /\ pc = "ended" /\ live # "A"
    /\ sess' = None /\ inst' = FALSE /\ mem' = FALSE /\ pc' = "idle"
    /\ UNCHANGED <<live, aside, adm, cert, madeB, silent>>

-----------------------------------------------------------------------------
\* nfltr login.

\* The browser's sign-in: anybody's.
Login(p) ==
    /\ pc = "idle" /\ sess = None
    /\ sess' = p /\ adm' = TRUE
    /\ UNCHANGED <<live, aside, inst, mem, pc, cert, madeB, silent>>

\* The same command goes on, or nfltr login run again after a stop: the
\* relay's word on whose the session is. Mutant "resume-anybody": not asked.
Resume ==
    /\ pc = "idle" /\ aside = "A" /\ sess # None /\ adm
    /\ (sess = "A" \/ Mutant = "resume-anybody")
    /\ live' = "A" /\ aside' = None
    /\ inst' = (Mutant # "resume-without-service")
    /\ UNCHANGED <<sess, adm, mem, pc, cert, madeB, silent>>

Undo ==
    /\ pc = "idle" /\ aside = "A" /\ sess = "B"
    /\ sess' = None /\ adm' = FALSE
    /\ UNCHANGED <<live, aside, inst, mem, pc, cert, madeB, silent>>

\* nfltr org init, join, org move receive, a pairing: refused while an
\* organisation is signed out here. Mutant "make-beside": they are not.
Make ==
    /\ Mutant = "make-beside" /\ pc = "idle" /\ live = None
    /\ live' = "B" /\ madeB' = TRUE
    /\ UNCHANGED <<aside, sess, adm, inst, mem, pc, cert, silent>>

-----------------------------------------------------------------------------
\* The rest of the world.

\* A kill: the command is gone. The power: every process is.
Stop(power) ==
    /\ (pc # "idle" \/ (power /\ mem))
    /\ pc' = "idle" /\ mem' = (mem /\ ~power)
    /\ UNCHANGED <<live, aside, sess, adm, inst, cert, madeB, silent>>

\* The service manager starts an installed service; it opens what is live.
Start ==
    /\ inst /\ ~mem /\ pc # "paused" /\ live = "A"
    /\ mem' = TRUE
    /\ UNCHANGED <<live, aside, sess, adm, inst, pc, cert, madeB, silent>>

\* A process with A's keys signs, serves and answers renewals through the
\* relay, which must admit its session.
Serve ==
    /\ mem /\ adm
    /\ cert' = "good" /\ silent' = (silent /\ ~SignedOut)
    /\ UNCHANGED <<live, aside, sess, adm, inst, mem, pc, madeB>>

RunsOut ==
    /\ cert = "good" /\ cert' = "over"
    /\ UNCHANGED <<live, aside, sess, adm, inst, mem, pc, madeB, silent>>

Next ==
    \/ Pause \/ Aside \/ Again \/ End \/ Forget
    \/ \E p \in Accounts : Login(p)
    \/ Resume \/ Undo \/ Make
    \/ Stop(FALSE) \/ Stop(TRUE) \/ Start \/ Serve \/ RunsOut

Spec == Init /\ [][Next]_vars
\* The power may fail again and again, but not for ever before an answer.
LiveSpec == Spec /\ WF_vars(Start) /\ SF_vars(Serve) /\ WF_vars(Stop(FALSE))

-----------------------------------------------------------------------------
\* A signed-out computer signs nothing, serves nobody, renews nobody.
SignedOutIsSilent == silent

\* Whenever no command runs the computer is signed in, whole, or signed out:
\* never an organisation whose session is gone.
OneOfTwoStates == pc = "idle" => (live = "A" => sess = "A" /\ adm)

\* The organisation is in exactly one place, and nothing was put over another.
NothingLost == ((live = "A") # (aside = "A")) /\ (madeB => live = "B")

\* Only its owner's session has it back.
OnlyItsOwner == live = "A" /\ sess # None => sess = "A"

\* A member whose certificate ran out meanwhile gets in again by itself once
\* the owner is signed in and stays so.
GetsInAgain == <>[](live = "A" /\ sess = "A" /\ pc = "idle") => []<>(cert = "good")

-----------------------------------------------------------------------------
\* Each must be violated: the judged case is reached.
WitnessSilent == ~(SignedOut /\ sess = None /\ cert = "over")
WitnessResumed == ~(live = "A" /\ cert = "over" /\ sess = "A" /\ ~mem /\ pc = "idle")
WitnessCutLogout == ~(pc = "idle" /\ aside = "A" /\ sess = "A" /\ adm)
WitnessSomebodyElse == ~(aside = "A" /\ sess = "B")
=============================================================================

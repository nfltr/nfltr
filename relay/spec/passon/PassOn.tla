------------------------------- MODULE PassOn -------------------------------
\* Access that its holder passes on (spec/passon/README.md; the code:
\* client/orgid pass.go).
\*
\* A giver, a member whom an access rule or a grant lets use a service, signs
\* a step: "key K may use service S until T, and pass it on N more times". K
\* signs the next step for the next key, and so on: a chain. Whoever holds
\* the last key presents the whole chain when it opens a session, and the
\* serving machine decides alone, from the chain and from what it holds of
\* the organisation:
\*  - the first step is signed by a key it would admit to S itself, now;
\*  - each later step is signed by the key the step before names;
\*  - the session's key is the last step's;
\*  - it takes the smallest of every limit: each step's service, end and
\*    steps, and the giver's own end and the steps its rule allows;
\*  - no signer of the chain, nor the session's key, is known to have lost
\*    its place in its organisation (a key with no place there has none to
\*    lose);
\*  - no step is known to be revoked, by its signer, by a signer above it or
\*    by an admin;
\*  - a key that a giver's nfltr made for one command (a run's) has no place in
\*    any organisation: it is let in as the last key alone, and only when the
\*    organisation never knew it, since nobody would hear of its loss;
\*  - its newest statement of revocations (the issuer's list, a checkpoint)
\*    is younger than Bound.
\* It checks this again whenever it learns something and whenever a limit
\* is reached, and ends the session that no longer stands.
\*
\* The attacker: every holder signs what it likes, wider than what it holds
\* too; a stranger ("z") signs steps and revokes; the relay withholds or
\* delays every statement and revoke, also from the issuer (told). It forges
\* nothing: signatures are spec/proverif/passon.pv's.
\*
\* One revoke, one loss and one session at a time: each check is a "none of
\* these" over the chain, so a second one adds a refusal and no admission.
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    MaxToks,  \* steps signed
    MaxTime,
    Bound,    \* a statement's life at the serving machine
    S,        \* services
    Untils,   \* ends a signer may write
    Steps,    \* how many more steps a signer may write
    OwnEnd,   \* OwnEnd[s]: when the giver's own access to s ends (a grant's end)
    OwnSteps, \* steps the giver's rule allows in all
    RunKeys,  \* keys made for one command, no member's: a signer may call any key one
    Revokers, \* who signs revokes, with a say or without
    Mutant

\* OwnEnd in the configs: a grant for s1 that ends at 3, or rules, which
\* have no end.
GrantEnd == [s \in S |-> IF s = "s1" THEN 3 ELSE 99]
NoEnd == [s \in S |-> 99]

Giver == "a"
Admin == "admin"
Stranger == "z"
Ids == 1..MaxToks
\* The key step i names. Who signs it is the attacker's choice.
To(i) == CASE i = 1 -> "b" [] i = 2 -> "c" [] OTHER -> "d"
\* What else can be lost: the rule's leave to pass on, the giver's own access
\* to the service staying.
Switch == "switch"
\* The certificate of the giver ends and is not renewed (a sign-in that ended):
\* nobody removed it. Every step here is signed at the start, and stands for one
\* signed after this too: when it was signed is its signer's word, so the
\* machine cannot tell the two apart.
Lapse == "lapse"
Losses == {Switch, Lapse}
Keys == {Giver, Stranger} \cup {To(i) : i \in Ids}

VARIABLES
    now,
    toks,     \* toks[i]: [by, up, s, until, more, run]; up = 0: a first step
    rev,      \* the one revoke: [id, by, told]; id = 0: none; told: when the issuer heard, or -1
    gone,     \* the one loss: [k, at]; k = "-": none
    at,       \* when the statement the machine holds was signed
    knows,    \* what it goes by: "rev", "gone"
    learned,  \* history: the same, never forgotten
    sess,     \* the open session: [k, i, s]; i = 0: none
    why,      \* history: what ended the last session, until the next opens
    wrong     \* history: a session ended by a revoke whose signer had no say

vars == <<now, toks, rev, gone, at, knows, learned, sess, why, wrong>>
NoSess == [k |-> "-", i |-> 0, s |-> "-"]
Tok(i) == toks[i]
Made == DOMAIN toks

Init ==
    /\ now = 0
    /\ toks = <<>>
    /\ rev = [id |-> 0, by |-> "-", told |-> -1]
    /\ gone = [k |-> "-", at |-> -1]
    /\ at = 0
    /\ knows = {} /\ learned = {}
    /\ sess = NoSess
    /\ why = "-"
    /\ wrong = FALSE

TypeOK ==
    /\ now \in 0..MaxTime /\ at \in 0..now
    /\ Len(toks) <= MaxToks
    /\ \A i \in Made : /\ Tok(i).by \in Keys /\ Tok(i).up \in 0..(i - 1) /\ Tok(i).s \in S
                       /\ Tok(i).until \in Untils /\ Tok(i).more \in Steps /\ Tok(i).run \in BOOLEAN
    /\ rev.id \in 0..MaxToks /\ rev.told \in -1..now
    /\ gone.k \in Keys \cup {"-"} \cup Losses /\ gone.at \in -1..now
    /\ knows \subseteq learned /\ learned \subseteq {"rev", "gone"}
    /\ sess = NoSess \/ (sess.k \in Keys /\ sess.i \in Made /\ sess.s \in S)
    /\ wrong \in BOOLEAN

-----------------------------------------------------------------------------
\* The chain, as it was signed.

\* The steps of i's chain, i among them.
RECURSIVE Chain(_)
Chain(i) == IF i = 0 THEN {} ELSE {i} \cup Chain(Tok(i).up)
First(i) == CHOOSE j \in Chain(i) : Tok(j).up = 0
Signers(i) == {Tok(j).by : j \in Chain(i)}
\* ... and the key that i names: everybody the session of i stands on.
Party(i) == Signers(i) \cup {To(i)}
\* The steps of i's chain that come after j.
Below(i, j) == {x \in Chain(i) : x > j}

\* Whose revoke of step j counts: an admin's, its signer's, a signer's above.
HasSay(k, j) == k = Admin \/ k \in Signers(j)
\* The revoke that is signed ends i: it names a step of its chain.
Ends(i) == rev.id \in Chain(i) /\ HasSay(rev.by, rev.id)

-----------------------------------------------------------------------------
\* What the serving machine checks, at time t, holding kn and a statement of
\* time a. "open": the session runs already.

Linked(i) ==
    /\ \A j \in Chain(i) : Tok(j).up = 0 \/ Tok(j).by = To(Tok(j).up) \/ Mutant = "link-unchecked"
    /\ Tok(First(i)).by = Giver \/ Mutant = "stranger-starts"

InTime(i, s, t) ==
    /\ CASE Mutant = "no-end-check" -> TRUE
         [] Mutant = "last-end-only" -> t < Tok(i).until
         [] OTHER -> \A j \in Chain(i) : t < Tok(j).until
    /\ t < OwnEnd[s] \/ Mutant \in {"no-end-check", "giver-end-ignored"}

\* A run's key is called one, the last, and no member's; a member's key is
\* called none.
InRuns(i) ==
    \A j \in Chain(i) :
        IF Tok(j).run
        THEN /\ j = i \/ Mutant = "run-passes-on"
             /\ To(j) \in RunKeys \/ Mutant = "run-unchecked"
        ELSE To(j) \notin RunKeys

InService(i, s) ==
    IF Mutant = "last-service-only" THEN Tok(i).s = s ELSE \A j \in Chain(i) : Tok(j).s = s

InSteps(i, kn) ==
    /\ CASE Mutant = "steps-unchecked" -> TRUE
         \* each step is held against the one before it alone, so a holder
         \* writes itself more steps than it was given
         [] Mutant = "steps-of-parent" -> \A j \in Chain(i) : IF Tok(j).up = 0 THEN TRUE ELSE Tok(Tok(j).up).more > 0
         [] OTHER -> \A j \in Chain(i) : Cardinality(Below(i, j)) <= Tok(j).more
    /\ Cardinality(Chain(i)) <= OwnSteps \/ Mutant = "rule-steps-ignored"
    /\ "gone" \notin kn \/ gone.k # Switch \/ Mutant = "switch-ignored"

Unrevoked(i, kn) ==
    \/ "rev" \notin kn
    \/ CASE Mutant = "revoke-of-last-only" -> ~(rev.id = i /\ HasSay(rev.by, i))
         [] Mutant = "admin-revoke-ignored" -> ~(Ends(i) /\ rev.by # Admin)
         [] Mutant = "revoke-by-signer-only" -> ~(Ends(i) /\ rev.by \in {Admin, Tok(rev.id).by})
         [] Mutant = "anyone-revokes" -> rev.id \notin Chain(i)
         [] OTHER -> ~Ends(i)

InPlace(i, kn) ==
    \/ "gone" \notin kn
    \/ gone.k = Lapse /\ Mutant = "lapse-ignored"
    \/ gone.k # Lapse /\
       CASE Mutant = "giver-loss-ignored" -> gone.k \notin Party(i) \ {Giver}
         [] Mutant = "middle-loss-ignored" -> gone.k \notin {Tok(First(i)).by, To(i)}
         [] Mutant = "holder-loss-ignored" -> gone.k \notin Signers(i)
         \* nobody is asked about a run's key
         [] Mutant = "run-unchecked" -> gone.k \notin Party(i) \ {To(j) : j \in {x \in Chain(i) : Tok(x).run}}
         [] OTHER -> gone.k \notin Party(i)

Fresh(t, a) == t < a + Bound \/ Mutant = "no-lapse"

Admits(k, i, s, t, kn, a) ==
    /\ k = To(i) \/ Mutant = "any-holder"
    /\ Linked(i) /\ InTime(i, s, t) /\ InService(i, s) /\ InSteps(i, kn) /\ InRuns(i)
    /\ Unrevoked(i, kn) /\ InPlace(i, kn) /\ Fresh(t, a)

\* The machine's state moves to time t, kn, a: a session that no longer
\* stands ends. "refuses-only": what it learned refuses new sessions alone;
\* "end-refuses-only": so does a limit that is reached.
Recheck(t, kn, a, cause) ==
    LET x == sess
        stands == x.i = 0 \/ Admits(x.k, x.i, x.s, t, kn, a)
                  \/ (Mutant = "refuses-only" /\ cause # "time")
                  \/ (Mutant = "end-refuses-only" /\ cause = "time")
    IN /\ sess' = IF stands THEN x ELSE NoSess
       /\ why' = IF stands THEN why ELSE cause
       /\ wrong' = (wrong \/ (~stands /\ cause = "rev" /\ ~Ends(x.i)))

-----------------------------------------------------------------------------
\* The next step of the one chain, signed by the key the step before names or
\* by a stranger, with any limits. All steps are signed before anything else
\* happens: one that nobody presents yet changes nothing, so signing it later
\* reaches no other session. A second chain, or a second step after the same
\* one, is to a session what a step below its own is: not in its chain.
Sign(by, s, un, m, run) ==
    /\ Len(toks) < MaxToks
    /\ now = 0 /\ rev.id = 0 /\ gone.k = "-" /\ sess = NoSess /\ why = "-"
    /\ by \in {Stranger, IF Len(toks) = 0 THEN Giver ELSE To(Len(toks))}
    /\ toks' = Append(toks, [by |-> by, up |-> Len(toks), s |-> s, until |-> un, more |-> m, run |-> run])
    /\ UNCHANGED <<now, rev, gone, at, knows, learned, sess, why, wrong>>

\* Anybody signs a revoke of step i.
Revoke(i, by) ==
    /\ rev.id = 0 /\ i \in Made
    /\ rev' = [id |-> i, by |-> by, told |-> -1]
    /\ UNCHANGED <<now, toks, gone, at, knows, learned, sess, why, wrong>>

\* The issuer hears of the revoke: its next statements list it. An honest
\* issuer lists no revoke of one without a say.
Tell ==
    /\ rev.id # 0 /\ rev.told = -1 /\ HasSay(rev.by, rev.id)
    /\ rev' = [rev EXCEPT !.told = now]
    /\ UNCHANGED <<now, toks, gone, at, knows, learned, sess, why, wrong>>

\* A key loses its place: the giver's rule or grant is withdrawn, its
\* machine is revoked or removed, or a holder in the middle leaves the
\* organisation. Or the rule no longer lets anybody pass on, or the giver's
\* newest certificate ends. The organisation itself does it, or gave that
\* certificate its end, so the issuer knows.
Lose(k) ==
    /\ gone.k = "-"
    /\ gone' = [k |-> k, at |-> now]
    /\ UNCHANGED <<now, toks, rev, at, knows, learned, sess, why, wrong>>

\* The relay hands over the issuer's statement of time t, a newer one than
\* the machine holds. What it learned another way stays (mutant
\* "list-replaces": the list is all it goes by).
Statement(t) ==
    /\ at < t /\ t <= now
    /\ LET has == (IF rev.told # -1 /\ rev.told <= t THEN {"rev"} ELSE {})
                  \cup (IF gone.k # "-" /\ gone.at <= t THEN {"gone"} ELSE {})
           kn == IF Mutant = "list-replaces" THEN has ELSE knows \cup has
       IN /\ at' = t /\ knows' = kn /\ learned' = learned \cup has
          /\ Recheck(now, kn, t, "list")
    /\ UNCHANGED <<now, toks, rev, gone>>

\* The revoke arrives by itself: from its signer's mailbox, or from a
\* machine that holds it.
HearRevoke ==
    /\ rev.id # 0 /\ "rev" \notin knows
    /\ knows' = knows \cup {"rev"} /\ learned' = learned \cup {"rev"}
    /\ Recheck(now, knows', at, "rev")
    /\ UNCHANGED <<now, toks, rev, gone, at>>

\* So does the loss: the member log's entry, or new rules.
HearLoss ==
    /\ gone.k # "-" /\ "gone" \notin knows
    /\ knows' = knows \cup {"gone"} /\ learned' = learned \cup {"gone"}
    /\ Recheck(now, knows', at, "gone")
    /\ UNCHANGED <<now, toks, rev, gone, at>>

Open(k, i, s) ==
    /\ sess = NoSess /\ i \in Made
    /\ Admits(k, i, s, now, knows, at)
    /\ sess' = [k |-> k, i |-> i, s |-> s] /\ why' = "-"
    /\ UNCHANGED <<now, toks, rev, gone, at, knows, learned, wrong>>

Close ==
    /\ sess # NoSess /\ sess' = NoSess /\ why' = "closed"
    /\ UNCHANGED <<now, toks, rev, gone, at, knows, learned, wrong>>

Tick ==
    /\ now < MaxTime /\ now' = now + 1
    /\ Recheck(now + 1, knows, at, "time")
    /\ UNCHANGED <<toks, rev, gone, at, knows, learned>>

Next ==
    \/ \E by \in Keys, s \in S, un \in Untils, m \in Steps, run \in (IF RunKeys = {} THEN {FALSE} ELSE BOOLEAN) :
            Sign(by, s, un, m, run)
    \/ \E i \in Ids, by \in Revokers : Revoke(i, by)
    \/ Tell
    \/ \E k \in (Keys \cup Losses) \ ({Stranger} \cup RunKeys) : Lose(k)
    \/ \E t \in 1..MaxTime : Statement(t)
    \/ HearRevoke
    \/ HearLoss
    \/ \E k \in Keys, i \in Ids, s \in S : Open(k, i, s)
    \/ Close
    \/ Tick

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* The properties: of the open session, from what was signed and learned,
\* with none of the machine's own functions above.
Running == sess.i # 0
C == Chain(sess.i)

\* No step past its time carries a session, nor does the giver's own end.
EndHeld == Running => now < OwnEnd[sess.s] /\ \A j \in C : now < Tok(j).until

\* A passed-on step gives no other service than each one before it.
ServiceHeld == Running => \A j \in C : Tok(j).s = sess.s

\* ... and no more steps than each one before it, and the rule, left.
StepsHeld == Running =>
    /\ Cardinality(C) <= OwnSteps
    /\ \A j \in C : Cardinality({x \in C : x > j}) <= Tok(j).more

\* A session stands on the giver's signature and an unbroken chain to its
\* own key.
ChainHeld == Running =>
    /\ sess.k = To(sess.i)
    /\ \A j \in C : Tok(j).by = IF Tok(j).up = 0 THEN Giver ELSE To(Tok(j).up)

\* A run's key passed nothing on: whoever signed is a member.
RunHeld == Running => \A j \in C : Tok(j).by \notin RunKeys

\* Once a revoke reached the machine, the step and all below it carry none.
RevokedEnds == Running /\ "rev" \in learned => ~Ends(sess.i)

\* Once it knows that a key lost its place, neither that key nor what it
\* passed on does. The same once the rule lets nobody pass on, or the giver's
\* certificate ended.
LossEnds == Running /\ "gone" \in learned => gone.k \notin {Tok(j).by : j \in C} \cup {sess.k} \cup Losses

\* A machine that hears nothing for Bound carries none, so a revoke the
\* issuer heard, and a loss, end every session within Bound, whatever the
\* relay withholds.
BlindEnds == Running =>
    /\ now < at + Bound
    /\ Ends(sess.i) /\ rev.told # -1 => now < rev.told + Bound
    /\ gone.k \in {Tok(j).by : j \in C} \cup {sess.k} \cup Losses => now < gone.at + Bound

\* Nobody without a say ends another's session.
OnlyWithSay == ~wrong

-----------------------------------------------------------------------------
\* Each must be reached.
WitnessPassedOn == ~(Running /\ Cardinality(C) = 2)
WitnessThree == ~(Running /\ Cardinality(C) = 3)
WitnessRevokeAboveCuts == ~(why = "rev" /\ rev.id = 1 /\ Len(toks) = 2 /\ Tok(2).up = 1 /\ Tok(2).by = "b" /\ rev.by = Giver)
WitnessLossCuts == ~(why = "gone" /\ gone.k = Giver)
WitnessMiddleLossCuts == ~(why = "gone" /\ gone.k = "b")
WitnessSwitchCuts == ~(why = "gone" /\ gone.k = Switch)
WitnessLapseCuts == ~(why = "list" /\ gone.k = Lapse)
WitnessRun == ~(Running /\ sess.k \in RunKeys /\ Cardinality(C) = 2)
WitnessTimeCuts == ~(why = "time" /\ now < at + Bound)
WitnessBlindCuts == ~(why = "time" /\ now = at + Bound /\ \E i \in Made : now < Tok(i).until)
WitnessListCuts == ~(why = "list")
WitnessStrangersRevokeIdle == ~(Running /\ "rev" \in knows /\ rev.id \in C)
\* The limit that stays: the relay keeps a revoke from the machine and from
\* the issuer, and the session goes on to its written end.
WitnessWithheldFromIssuer == ~(Running /\ Ends(sess.i) /\ rev.told = -1 /\ now >= Bound)
=============================================================================

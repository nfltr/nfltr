------------------------------ MODULE PassVendor ------------------------------
\* Access that its holder passes on to a key of another organisation
\* (spec/passon/README.md; the code: client/orgid pass.go, passvendor.go).
\* PassOn.tla is the chain inside one organisation; here is only what a
\* second one adds.
\*
\* A giver "a" of the customer C signs a step for the key of the vendor V's
\* engineer "e", who may sign the next one for the colleague "f". Each step
\* names the organisation its key belongs to by that organisation's genesis.
\* The serving machine is C's. It holds V's genesis and what V's own
\* statements (the head of its member log, its list of revoked certificates)
\* told it, and decides alone:
\*  - all of PassOn.tla's of the giver and of the steps' limits;
\*  - the root's rule lets the giver pass on to outsiders, in a word of its
\*    own: leave to pass on to colleagues is not leave for this;
\*  - a key counts as the organisation's that its step names, by a
\*    certificate and a log of that organisation, not of another one that the
\*    machine holds too;
\*  - once a step left C, every later one stays in the same organisation;
\*  - no key that C's own log ever named comes back as an outsider's;
\*  - whoever signed a step for V's next key did so under a certificate that
\*    still stands: C sees no status of V's that would name them after it;
\*  - V replaced its root (both recovery keys): what stood under the old one
\*    ends, a certificate under the new one is taken;
\*  - V's newest statement, too, is younger than Bound;
\*  - it takes up an organisation it does not hold only for a chain whose
\*    giver it checked: a stranger's chain leaves nothing behind.
\* C's issuer lists the pass for the relay, which lets V's account dial.
\* The relay lists what it likes: Open asks nothing of the list.
\*
\* The attacker: the relay (withholds and delays), a stranger "z", and the
\* hostile organisation "W", which the machine holds from another approval,
\* and whose log names every key there is, V's too. "r" is a key C removed,
\* which V's log names now; "b" is C's member.
\*
\* One session, and one of a revoke, a loss and a change of root: each check
\* is a "none of these", so a second one adds a refusal and no admission.
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    MaxToks, MaxTime, Bound,
    Untils, Steps,
    CertEnds,  \* when a certificate a step was signed under may end
    Names,     \* whom a signer names, as whose: pairs of a key and an organisation
    OwnSteps,  \* steps the giver's rule allows in all
    Outside,   \* the giver's rule lets outsiders in: BOOLEAN
    Mutant

Giver == "a"
Admin == "admin"
Orgs == {"C", "V", "W"}
\* Names in the configs: the honest ones; and every claim that is worth one.
Honest == {<<"e", "V">>, <<"f", "V">>}
Claims == {<<"b", "C">>, <<"e", "V">>, <<"f", "V">>, <<"r", "V">>, <<"e", "W">>, <<"f", "W">>, <<"b", "W">>}
Keys == {"a", "b", "e", "f", "r", "z"}
Ids == 1..MaxToks

VARIABLES
    now,
    toks,    \* toks[i]: [by, corg, to, org, until, more, ce]: signed by key by under a certificate of organisation corg that ends at ce, for key to of organisation org
    rev,     \* the one revoke: [id, by, told]
    gone,    \* the one loss: [k, at]; "switch": the rule lets no outsider in any more
    rot,     \* when V replaced its root, or -1
    at,      \* C's newest statement at the machine
    vat,     \* V's newest statement there, or -1: the machine does not hold V
    knows,   \* "rev", "gone", "rot"
    sess,    \* [i, k, o, ep]: key k by a certificate of o, under V's root of before (0) or after (1) the change
    listed,  \* C's issuer lists the pass for the relay
    took,    \* history: V was taken up for a chain whose giver has no say
    why, wrong

vars == <<now, toks, rev, gone, rot, at, vat, knows, sess, listed, took, why, wrong>>
NoSess == [i |-> 0, k |-> "-", o |-> "-", ep |-> 0]
Tok(i) == toks[i]
Made == DOMAIN toks
N == Len(toks)

Init ==
    /\ now = 0 /\ toks = <<>>
    /\ rev = [id |-> 0, by |-> "-", told |-> -1]
    /\ gone = [k |-> "-", at |-> -1]
    /\ rot = -1 /\ at = 0 /\ vat = -1 /\ knows = {}
    /\ sess = NoSess /\ listed = FALSE /\ took = FALSE /\ why = "-" /\ wrong = FALSE

TypeOK ==
    /\ now \in 0..MaxTime /\ at \in 0..now /\ vat \in -1..now /\ rot \in -1..now
    /\ N <= MaxToks
    /\ rev.id \in 0..MaxToks /\ rev.told \in -1..now
    /\ gone.k \in Keys \cup {"-", "switch"} /\ gone.at \in -1..now
    /\ knows \subseteq {"rev", "gone", "rot"}
    /\ sess = NoSess \/ (sess.i \in Made /\ sess.k \in Keys /\ sess.o \in Orgs /\ sess.ep \in 0..1)
    /\ {listed, took, wrong} \subseteq BOOLEAN

-----------------------------------------------------------------------------
\* The facts.

\* Whose log names key k: W's names all.
InLog(k, o) == CASE o = "C" -> k \in {"a", "b"}
                 [] o = "V" -> k \in {"e", "f", "r"}
                 [] OTHER -> TRUE
OwnOnce == {"a", "b", "r"}
Steps1(i) == 1..i
Out(i) == \E j \in Steps1(i) : Tok(j).org # "C"
\* Which organisation a loss is told by.
VLoss == gone.k \in {"e", "f"}
HasSay(k, j) == k = Admin \/ \E x \in 1..j : Tok(x).by = k
Ends(i) == rev.id \in Steps1(i) /\ HasSay(rev.by, rev.id)

-----------------------------------------------------------------------------
\* What the machine checks. Giving: the giver's part and C's word alone,
\* before anything is asked of the other organisation.
Giving(i, t, kn, a) ==
    /\ \/ /\ Tok(1).by = Giver /\ Tok(1).corg = "C"
          /\ \A j \in 2..i : Tok(j).by = Tok(j - 1).to
       \/ Mutant = "relay-decides"
    /\ \A j \in Steps1(i) : t < Tok(j).until
    /\ i <= OwnSteps /\ \A j \in Steps1(i) : i - j <= Tok(j).more \/ Mutant = "steps-unchecked"
    /\ ~Out(i) \/ Outside \/ Mutant = "outside-by-colleagues-rule"
    /\ \/ "gone" \notin kn
       \/ /\ gone.k # Giver
          /\ gone.k = "switch" => ~Out(i) \/ Mutant = "outside-switch-ignored"
    /\ \/ "rev" \notin kn
       \/ CASE Mutant = "engineer-revoke-ignored" -> ~(Ends(i) /\ rev.by \in {Admin, Giver})
            [] Mutant = "giver-revoke-of-last-only" -> ~(Ends(i) /\ (rev.id = i \/ rev.by # Giver))
            [] Mutant = "admin-revoke-ignored" -> ~(Ends(i) /\ rev.by # Admin)
            [] Mutant = "anyone-revokes" -> rev.id \notin Steps1(i)
            [] OTHER -> ~Ends(i)
    /\ t < a + Bound

\* Key k, by a certificate of organisation o under root ep, is in place as
\* one of organisation org's: at the signing of a step (role "mid") or now.
Place(k, o, org, ep, kn, role) ==
    /\ o = org \/ Mutant = (IF role = "mid" THEN "signer-org-unchecked" ELSE "org-unchecked")
    /\ InLog(k, o)
    /\ org = "C" \/ k \notin OwnOnce \/ Mutant = "own-key-as-outsider"
    \* W says that everybody is in place, always
    /\ \/ o = "W" \/ "gone" \notin kn \/ gone.k # k
       \/ Mutant = (IF role = "mid" THEN "engineer-loss-ignored" ELSE "holder-loss-ignored")
    /\ \/ o # "V" \/ "rot" \notin kn \/ ep = 1
       \/ Mutant = (IF role = "mid" THEN "middle-root-ignored" ELSE "root-ignored")

Admits(i, k, o, ep, t, kn, a, va) ==
    /\ Giving(i, t, kn, a)
    /\ k = Tok(i).to
    /\ \A j \in 2..i : Tok(j - 1).org # "C" => Tok(j).org = Tok(j - 1).org \/ Mutant = "leaves-again"
    /\ Place(k, o, Tok(i).org, ep, kn, "last")
    /\ \A j \in 2..i :
        /\ Place(Tok(j).by, Tok(j).corg, Tok(j - 1).org, 0, kn, "mid")
        /\ Tok(j).corg # "C" => t < Tok(j).ce \/ Mutant = "middle-certificate-ignored"
    /\ (\E j \in Steps1(i) : Tok(j).org = "V") =>
        va # -1 /\ (t < va + Bound \/ Mutant = "vendor-no-lapse")

Recheck(t, kn, a, va, cause) ==
    LET x == sess
        stands == x.i = 0 \/ Admits(x.i, x.k, x.o, x.ep, t, kn, a, va)
                  \/ (Mutant = "vendor-refuses-only" /\ cause \in {"vendor", "rot"})
    IN /\ sess' = IF stands THEN x ELSE NoSess
       /\ why' = IF stands THEN why ELSE cause
       /\ wrong' = (wrong \/ (~stands /\ cause = "rev" /\ ~Ends(x.i)))

\* The step that leaves C, which the giver of it sends to C's issuer with
\* all it stands on; past the last one when none does.
Leaves == CHOOSE i \in 1..(N + 1) : (i = N + 1 \/ Tok(i).org # "C") /\ \A j \in 1..(i - 1) : Tok(j).org = "C"
\* C's issuer keeps a pass on its list as long as every step of it stands by
\* what the issuer itself heard: the machine reads a revoke of any of them, and
\* the relay is to let nobody dial whom the machine then refuses.
IssuerStands(t, r, g) ==
    LET i == IF Mutant = "lists-unsigned" /\ Leaves > N THEN N ELSE Leaves
    IN /\ i \in Made
       /\ \/ /\ Tok(1).by = Giver /\ \A j \in Steps1(i) : Tok(j).corg = "C"
             /\ \A j \in 2..i : Tok(j).by = Tok(j - 1).to
             /\ i <= OwnSteps /\ \A j \in Steps1(i) : i - j <= Tok(j).more
             /\ Outside
          \/ Mutant = "lists-unsigned"
       /\ \A j \in Steps1(i) : t < Tok(j).until
       /\ g.k # "switch"
       /\ \/ \A j \in Steps1(i) : Tok(j).by # g.k
          \/ Mutant = "lists-removed" /\ g.k # Giver
       /\ \/ ~(r.told # -1 /\ r.id \in Steps1(i) /\ HasSay(r.by, r.id))
          \/ Mutant = "lists-revoked"
          \/ Mutant = "lists-by-the-last-step" /\ r.id # i

-----------------------------------------------------------------------------
\* As in PassOn: all steps are signed first.
\* What never matters is written one way: a first step's certificate end (its
\* giver's place is PassOn's), and how many steps the last possible one lets follow.
Sign(by, corg, to, org, un, m, ce) ==
    /\ N < MaxToks
    /\ now = 0 /\ rev.id = 0 /\ gone.k = "-" /\ rot = -1 /\ sess = NoSess /\ why = "-" /\ vat = -1 /\ ~listed
    /\ by \in {"z", IF N = 0 THEN Giver ELSE Tok(N).to}
    /\ InLog(by, corg)
    /\ <<to, org>> \in Names
    /\ N = 0 => ce = CHOOSE x \in CertEnds : \A y \in CertEnds : y <= x
    /\ N = MaxToks - 1 => m = CHOOSE x \in Steps : \A y \in Steps : y <= x
    /\ toks' = Append(toks, [by |-> by, corg |-> corg, to |-> to, org |-> org, until |-> un, more |-> m, ce |-> ce])
    /\ UNCHANGED <<now, rev, gone, rot, at, vat, knows, sess, listed, took, why, wrong>>

\* The giver sends the step to C's issuer, which lists it.
Announce ==
    /\ ~listed /\ IssuerStands(now, rev, gone) /\ listed' = TRUE
    /\ UNCHANGED <<now, toks, rev, gone, rot, at, vat, knows, sess, took, why, wrong>>

Quiet == rev.id = 0 /\ gone.k = "-" /\ rot = -1

Revoke(i, by) ==
    /\ Quiet /\ i \in Made
    /\ rev' = [id |-> i, by |-> by, told |-> -1]
    /\ UNCHANGED <<now, toks, gone, rot, at, vat, knows, sess, listed, took, why, wrong>>

\* C's issuer hears of it: the engineer's comes through the drop box a
\* foreign account may write to.
Tell ==
    /\ rev.id # 0 /\ rev.told = -1 /\ HasSay(rev.by, rev.id)
    /\ rev' = [rev EXCEPT !.told = now]
    /\ listed' = (listed /\ IssuerStands(now, rev', gone))
    /\ UNCHANGED <<now, toks, gone, rot, at, vat, knows, sess, took, why, wrong>>

Lose(k) ==
    /\ Quiet /\ gone' = [k |-> k, at |-> now]
    /\ listed' = (listed /\ IssuerStands(now, rev, gone'))
    /\ UNCHANGED <<now, toks, rev, rot, at, vat, knows, sess, took, why, wrong>>

Rotate ==
    /\ Quiet /\ rot' = now
    /\ UNCHANGED <<now, toks, rev, gone, at, vat, knows, sess, listed, took, why, wrong>>

\* C's statement of time t: revokes its issuer heard, losses in C.
Statement(t) ==
    /\ at < t /\ t <= now /\ at' = t
    /\ knows' = knows \cup (IF rev.told # -1 /\ rev.told <= t THEN {"rev"} ELSE {})
                      \cup (IF gone.k # "-" /\ ~VLoss /\ gone.at <= t THEN {"gone"} ELSE {})
    /\ Recheck(now, knows', t, vat, "list")
    /\ UNCHANGED <<now, toks, rev, gone, rot, vat, listed, took>>

\* What V's statement of time t says.
VSays(t) == (IF VLoss /\ gone.at <= t THEN {"gone"} ELSE {}) \cup (IF rot # -1 /\ rot <= t THEN {"rot"} ELSE {})

\* V's statement of time t, for a machine that holds V: from whoever has it.
VStatement(t) ==
    /\ vat # -1 /\ vat < t /\ t <= now /\ vat' = t
    /\ knows' = knows \cup VSays(t)
    /\ Recheck(now, knows', at, t, IF "rot" \in knows' \ knows THEN "rot" ELSE "vendor")
    /\ UNCHANGED <<now, toks, rev, gone, rot, at, listed, took>>

\* The machine does not hold V: whoever dials with a chain that names V
\* brings its genesis, log and list, of any age. It takes them up only for a
\* chain whose giver has the say.
TakeUp(i, t) ==
    /\ vat = -1 /\ sess = NoSess /\ i \in Made /\ t <= now
    /\ \E j \in Steps1(i) : Tok(j).org = "V"
    /\ Giving(i, now, knows, at) \/ Mutant = "takes-up-any"
    /\ vat' = t /\ knows' = knows \cup VSays(t)
    /\ took' = (took \/ Tok(1).by # Giver \/ Tok(1).corg # "C")
    /\ UNCHANGED <<now, toks, rev, gone, rot, at, sess, listed, why, wrong>>

HearRevoke ==
    /\ rev.id # 0 /\ "rev" \notin knows /\ knows' = knows \cup {"rev"}
    /\ Recheck(now, knows', at, vat, "rev")
    /\ UNCHANGED <<now, toks, rev, gone, rot, at, vat, listed, took>>

\* Key k opens with the chain of i, by a certificate of o. Whoever dials
\* past a list that does not name them has the relay's help.
Open(i, k, o, ep) ==
    /\ sess = NoSess /\ i \in Made /\ InLog(k, o)
    /\ ep = 1 => o = "V" /\ rot # -1 /\ gone.k # k   \* V renews nobody it removed
    /\ Admits(i, k, o, ep, now, knows, at, vat)
    /\ sess' = [i |-> i, k |-> k, o |-> o, ep |-> ep] /\ why' = "-"
    /\ UNCHANGED <<now, toks, rev, gone, rot, at, vat, knows, listed, took, wrong>>

Tick ==
    /\ now < MaxTime /\ now' = now + 1
    /\ listed' = (listed /\ IssuerStands(now + 1, rev, gone))
    /\ Recheck(now + 1, knows, at, vat, "time")
    /\ UNCHANGED <<toks, rev, gone, rot, at, vat, knows, took>>

Next ==
    \/ \E by \in Keys, corg \in Orgs, to \in Keys \ {"a", "z"}, org \in Orgs, un \in Untils, m \in Steps, ce \in CertEnds :
            Sign(by, corg, to, org, un, m, ce)
    \/ Announce
    \/ \E i \in Ids, by \in {Admin, "a", "e", "f"} : Revoke(i, by)
    \/ Tell
    \/ \E k \in {"a", "b", "e", "f", "switch"} : Lose(k)
    \/ Rotate
    \/ \E t \in 0..MaxTime : Statement(t) \/ VStatement(t)
    \/ \E i \in Ids, t \in 0..MaxTime : TakeUp(i, t)
    \/ HearRevoke
    \/ \E i \in Ids, k \in Keys, o \in Orgs, ep \in 0..1 : Open(i, k, o, ep)
    \/ Tick

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* The properties, from what was signed and what is so, with none of the
\* machine's own functions above.
Running == sess.i # 0
C == 1..sess.i
Foreign == Running /\ \E j \in C : Tok(j).org # "C"

\* The relay's word opens nothing: C's giver signed first, each step is
\* signed by the key before it, within every limit.
ChainHeld == Running =>
    /\ Tok(1).by = Giver /\ sess.k = Tok(sess.i).to
    /\ \A j \in 2..sess.i : Tok(j).by = Tok(j - 1).to
    /\ \A j \in C : now < Tok(j).until /\ sess.i - j <= Tok(j).more
\* An outsider is let in by a rule that says so.
OutsideHeld == Foreign => Outside /\ ~("gone" \in knows /\ gone.k = "switch")
\* Every key stands by the organisation its step names, and by no other.
OrgHeld == Running =>
    /\ sess.o = Tok(sess.i).org
    /\ \A j \in 2..sess.i : Tok(j).corg = Tok(j - 1).org
\* Once out, a chain stays in that organisation.
StaysOut == Running => \A j \in 2..sess.i : Tok(j - 1).org # "C" => Tok(j).org = Tok(j - 1).org
\* A key C removed does not come back through another organisation.
RemovedStays == Running => \A j \in C : Tok(j).to = "r" => Tok(j).org = "C"
RevokedEnds == Running /\ "rev" \in knows => ~Ends(sess.i)
\* The machine heard that V removed somebody the session stands on as V's,
\* or that C removed the giver.
OnGone == /\ gone.k = Giver \/ \E j \in C : Tok(j).to = gone.k /\ Tok(j).org = "V"
LossEnds == Running /\ "gone" \in knows => ~OnGone
\* ... or that V replaced its root: nobody stands on the old one.
OldRoot == \/ Tok(sess.i).org = "V" /\ sess.ep = 0
           \/ \E j \in 2..sess.i : Tok(j - 1).org = "V"
RootEnds == Running /\ "rot" \in knows => ~OldRoot
\* No step of an outsider's outlives the certificate it was signed under.
SignerEnds == Running => \A j \in 2..sess.i : Tok(j - 1).org # "C" => now < Tok(j).ce
\* Whatever is withheld, each organisation's removal, V's new root and a
\* revoke C's issuer heard end the session within Bound.
BlindEnds == Running =>
    /\ now < at + Bound
    /\ Ends(sess.i) /\ rev.told # -1 => now < rev.told + Bound
    /\ gone.k # "-" /\ OnGone => now < gone.at + Bound
    /\ rot # -1 /\ OldRoot => now < rot + Bound
\* A stranger's chain leaves no organisation behind at the machine.
NothingLeft == ~took
\* An honest issuer lists what a giver signed, for an outsider, while all it
\* stands on does by what the issuer heard.
ListHeld == listed => \E i \in Made :
    /\ Tok(1).by = Giver /\ Tok(i).org # "C" /\ Outside
    /\ \A j \in 2..i : Tok(j).by = Tok(j - 1).to /\ Tok(j - 1).org = "C"
    /\ \A j \in Steps1(i) : now < Tok(j).until /\ Tok(j).by # gone.k
    /\ ~(Ends(i) /\ rev.told # -1) /\ gone.k # "switch"
OnlyWithSay == ~wrong

-----------------------------------------------------------------------------
\* Each must be reached.
WitnessEngineer == ~(Running /\ sess.i = 1 /\ sess.k = "e" /\ sess.o = "V" /\ listed)
WitnessColleague == ~(Running /\ sess.i = 2 /\ sess.k = "f" /\ Tok(2).by = "e")
WitnessMemberThenVendor == ~(Running /\ sess.i = 2 /\ sess.k = "e" /\ Tok(2).by = "b")
WitnessListedOverAMember == ~(listed /\ Tok(1).org = "C" /\ Tok(2).by = "b" /\ Running /\ sess.i = 2)
WitnessNewRoot == ~(Running /\ sess.ep = 1 /\ "rot" \in knows)
WitnessRootCuts == ~(why = "rot")
WitnessVendorLossCuts == ~(why = "vendor" /\ gone.k = "e")
WitnessEngineerRevokeCuts == ~(why = "rev" /\ rev.by = "e" /\ rev.id = 2)
WitnessUnlisted == ~(Running /\ sess.o = "V" /\ ~listed)
\* The limit that stays, as in PassOn: a revoke hidden from the machine and
\* from the issuer does not end the session before its written end.
WitnessWithheldFromIssuer == ~(Running /\ sess.o = "V" /\ Ends(sess.i) /\ rev.told = -1 /\ now >= Bound)
=============================================================================

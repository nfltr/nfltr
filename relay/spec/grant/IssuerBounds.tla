------------------------- MODULE IssuerBounds -------------------------
\* What one sender can make the issuer hold (spec/grant/README.md
\* "IssuerBounds.tla"). The issuer signs a status every round: the access
\* rules, the revoked names and the open grant requests, whole. The relay
\* takes a status of at most Room; a machine's rules end RulesLife after the
\* signing of the status it holds. So a member who asks and asks could make
\* the status too large to be taken, and every member's rules would end.
\* And each request made and each refusal is a line of the issuer's log,
\* which is kept for good.
\*
\* The issuer therefore holds at most MaxOpen open requests of one sender
\* and takes MaxDay of one in Day, answered ones too; it logs MaxRef
\* refusals of one sender in Day and MaxStr of all the senders it does not
\* know together, and only counts the rest; and it cuts the status to
\* Room: the open requests first, those of who has the most of them before
\* the others', the revoked names last, and then it says the list is not
\* whole.
\*
\* A sender is who the issuer knows it to be: the key that signed, not a
\* name the request carries (a spent code can name a new machine each
\* time). Sizes are units: a request is one, a revoked name is one.
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    M,          \* members (senders the issuer knows)
    Names,      \* the names a request may carry
    MaxOpen,    \* open requests of one sender (32)
    MaxDay,     \* requests of one sender in Day (256)
    MaxRef,     \* refusals of one sender logged in Day (64)
    MaxStr,     \* refusals of all unknown senders logged in Day (16)
    Room,       \* the largest status the relay takes (1 MiB as it is put)
    MaxRev,     \* names revoked (state bound)
    MaxTry,     \* requests one sender sends in one tick (state bound)
    Day,        \* a request's life, and the refusals' period (OrderLife)
    RulesLife,  \* a status's life at a machine
    MaxTime,    \* clock bound
    Mutant

Stranger == "stranger"
Senders == M \cup {Stranger}

VARIABLES
    now,
    open,       \* open[m][t]: m's requests made at t, not answered
    done,       \* done[m][t]: those answered or given back
    rev,        \* names revoked
    cnt,        \* cnt[k]: [from, n], the refusals logged under key k since from
    refs,       \* ghost: refs[s]: [from, n], those really of sender s
    tries,      \* tries[s]: what s sent in this tick
    held        \* when the status the machines hold was signed

vars == <<now, open, done, rev, cnt, refs, tries, held>>

RECURSIVE Sum(_, _)
Sum(f, D) == IF D = {} THEN 0 ELSE LET x == CHOOSE x \in D : TRUE IN f[x] + Sum(f, D \ {x})
Min(a, b) == IF a < b THEN a ELSE b
Live == {t \in 0..now : now < t + Day}
Open(m) == Sum(open[m], Live)
Made(m) == Open(m) + Sum(done[m], Live)
Keys == Senders \cup Names

TypeOK ==
    /\ now \in 0..MaxTime
    /\ open \in [M -> [0..MaxTime -> Nat]] /\ done \in [M -> [0..MaxTime -> Nat]]
    /\ rev \in 0..MaxRev
    /\ \A k \in Keys : cnt[k].from \in 0..MaxTime /\ cnt[k].n \in Nat
    /\ held \in 0..MaxTime

Init ==
    /\ now = 0
    /\ open = [m \in M |-> [t \in 0..MaxTime |-> 0]]
    /\ done = open
    /\ rev = 0
    /\ cnt = [k \in Keys |-> [from |-> 0, n |-> 0]]
    /\ refs = [s \in Senders |-> [from |-> 0, n |-> 0]]
    /\ tries = [s \in Senders |-> 0]
    /\ held = 0

\* c with one more refusal logged, its period over or not.
More(c) == IF now - c.from >= Day THEN [from |-> now, n |-> 1] ELSE [c EXCEPT !.n = @ + 1]
In(c) == IF now - c.from >= Day THEN 0 ELSE c.n
Limit(s) == IF s = Stranger THEN MaxStr ELSE MaxRef

\* The issuer refuses sender s, whose request names name n: logged while
\* s has room in the period, else only counted. Mutant refusal-by-name:
\* counted under the name in the request; refusal-unbounded (the code
\* before): each of a member's is logged.
Refused(s, n) ==
    LET k == IF Mutant = "refusal-by-name" /\ s # Stranger THEN n ELSE s
        log == In(cnt[k]) < Limit(s) \/ (Mutant = "refusal-unbounded" /\ s # Stranger)
    IN  /\ cnt' = IF log THEN [cnt EXCEPT ![k] = More(@)] ELSE cnt
        /\ refs' = IF log THEN [refs EXCEPT ![s] = More(@)] ELSE refs

Try(s) == tries[s] < MaxTry /\ tries' = [tries EXCEPT ![s] = @ + 1]

\* Member m asks for access.
Ask(m) ==
    /\ Try(m)
    /\ IF (Open(m) < MaxOpen \/ Mutant = "open-unbounded")
          /\ ((IF Mutant = "given-back-free" THEN Open(m) ELSE Made(m)) < MaxDay)
       THEN /\ open' = [open EXCEPT ![m][now] = @ + 1]
            /\ UNCHANGED <<cnt, refs>>
       ELSE /\ Refused(m, CHOOSE n \in Names : TRUE)
            /\ UNCHANGED open
    /\ UNCHANGED <<now, done, rev, held>>

\* Someone sends what is refused whatever is open: a spent code with a name
\* of its choice, an unknown token, a bad signature. (A configuration with
\* a limit of 0 leaves these out: they touch the log alone.)
Bad(s, n) ==
    /\ Limit(s) > 0
    /\ Try(s)
    /\ Refused(s, n)
    /\ UNCHANGED <<now, open, done, rev, held>>

\* An answer, or m gives the request back.
Answer(m, t) ==
    /\ open[m][t] > 0
    /\ open' = [open EXCEPT ![m][t] = @ - 1]
    /\ done' = [done EXCEPT ![m][t] = @ + 1]
    /\ UNCHANGED <<now, rev, cnt, refs, tries, held>>

Revoke ==
    /\ rev < MaxRev
    /\ rev' = rev + 1
    /\ UNCHANGED <<now, open, done, cnt, refs, tries, held>>

\* The rounds of requests that fit in r: each sender's first, then each
\* one's second (Status.fit). The requests of the round that does not fit
\* whole are left out here; the code shows some of them.
Rounds(r) == CHOOSE n \in 0..MaxTry * (MaxTime + 1) :
    /\ Sum([m \in M |-> Min(Open(m), n)], M) <= r
    /\ \/ n = MaxTry * (MaxTime + 1)
       \/ Sum([m \in M |-> Min(Open(m), n + 1)], M) > r

\* The status signed now: rev, how many revoked names it lists; all, whether
\* it says those are all; req, how many requests of each m it shows. Mutant status-uncut (the code before): whole, however
\* large; cut-revoked-first: the revoked names make room for the requests;
\* cut-says-whole: a list of revoked names that was cut says it is whole;
\* cut-by-sender: the first senders' requests are shown whole.
Status ==
    LET all == Sum([m \in M |-> Open(m)], M)
        rv == CASE Mutant = "status-uncut" -> rev
                [] Mutant = "cut-revoked-first" -> Min(rev, IF all > Room THEN 0 ELSE Room - all)
                [] OTHER -> Min(rev, Room)
        left == Room - rv
        first == CHOOSE m \in M : TRUE
    IN  [rev |-> rv, all |-> rv = rev \/ Mutant = "cut-says-whole",
         req |-> CASE Mutant = "status-uncut" -> [m \in M |-> Open(m)]
                   [] Mutant = "cut-by-sender" -> [m \in M |-> IF m = first THEN Min(Open(m), left) ELSE Min(Open(m), left - Min(Open(first), left))]
                   [] OTHER -> [m \in M |-> Min(Open(m), Rounds(left))]]

Size(x) == x.rev + Sum(x.req, M)

\* A round: the issuer signs the status and puts it on the relay, which
\* takes one of at most Room; the machines read it. Then time passes.
Tick ==
    /\ now < MaxTime
    /\ held' = IF Size(Status) <= Room THEN now ELSE held
    /\ now' = now + 1
    /\ tries' = [s \in Senders |-> 0]
    /\ UNCHANGED <<open, done, rev, cnt, refs>>

Next ==
    \/ \E m \in M : Ask(m)
    \/ \E s \in Senders, n \in Names : Bad(s, n)
    \/ \E m \in M, t \in Live : Answer(m, t)
    \/ Revoke
    \/ Tick

Spec == Init /\ [][Next]_vars

---------------------------------------------------------------------------
\* Whatever the members ask, the machines' rules do not end while the
\* issuer runs: each round's status is one the relay takes.
RulesArrive == now - held < RulesLife

\* One sender's part of the status, and of the log.
OpenBound == \A m \in M : Open(m) <= MaxOpen
DayBound == \A m \in M : Made(m) <= MaxDay
LogBound == \A s \in Senders : refs[s].n <= Limit(s)

\* A revoked name is left out only when the revoked alone do not fit, and
\* then the status says that its list is not whole.
RevokedWhole == LET x == Status IN (x.all => x.rev = rev) /\ (rev <= Room => x.rev = rev)

\* Who has a request open is shown when there is room for one of each.
OthersShown == rev + Cardinality(M) <= Room => LET x == Status IN \A m \in M : Open(m) > 0 => x.req[m] > 0

WitnessCut == LET x == Status IN ~\E m \in M : x.req[m] > 0 /\ x.req[m] < Open(m)
WitnessNotWhole == Status.all
WitnessCounted == ~\E m \in M : refs[m].n = MaxRef /\ tries[m] > MaxRef
WitnessDayFull == ~\E m \in M : Made(m) = MaxDay /\ Open(m) < MaxOpen
=============================================================================

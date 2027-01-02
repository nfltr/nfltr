#!/bin/sh
# check.sh: TLC on Resume.tla, End.tla, Commit.tla, Offer.tla, Stripe.tla, Reopen.tla, SwitchStatus.tla, Delivered.tla, CopyEnd.tla, InboxLink.tla, InboxGrant.tla, InboxPair.tla, InboxStore.tla, OwnInbox.tla, PeerMeet.tla and PeerLife.tla (spec/README.md): the model with -coverage 1000
# (exit 1 on an action no state took), each witness violated, each mutant
# caught. java and tla2tools.jar from $TLA_JAVA and $TLA_JAR, else
# github.com/nfltr/link's scripts/fetch-tla.sh output (the pinned versions).
# PhoneBuffer.tla is checked the same way, last. checks runs twice: once to
# start every TLC run, TLC_JOBS (8) at once, then to judge their outputs in order.
# -coverage takes minutes between interim reports, and the checks read every
# report: with 1, a slow machine's first one still has actions no state took yet
# (PhoneBufferCopies). 1000 leaves the one TLC prints at the end.
set -eu
cd "$(dirname "$0")"
java=${TLA_JAVA:-java} jar=${TLA_JAR:?set TLA_JAR to tla2tools.jar (1.8.0)}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkfifo "$tmp/tokens"
exec 9<>"$tmp/tokens"
i=0
while [ $i -lt "${TLC_JOBS:-8}" ]; do echo >&9; i=$((i + 1)); done
# tlc MOD CFG [args]: started once a run ends (a token on fd 9); no run when judging.
tlc() {
	[ "$pass" = start ] || return 0
	[ ! -e "$tmp/$2.out" ] || { echo "check.sh: $2 is run twice" >&3; exit 2; }
	: >"$tmp/$2.out"
	read -r _ <&9
	(run1 "$@"; echo >&9) &
}
run1() { mod=$1 cfg=$2; shift 2; "$java" -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers 2 -cleanup -noGenerateSpecTE -metadir "$tmp/$cfg" "$@" -config "$cfg.cfg" "$mod.tla" 2>&1 | sed 's/^/  /' >"$tmp/$cfg.out" || true; }
# catch MOD CFG: a witness or mutant run. The search is exhaustive (no
# simulation, depth or time bound) and stops at the first error any worker
# reports, so a second error kind would race the one looked for: deadlock
# checking is off (-deadlock). End close-cuts and Commit sweep-deletes-intent
# also reach a deadlock; with it on, a loaded machine sometimes reported that
# first and the mutant read "not caught". The models keep deadlock checking.
catch() { last=$2; tlc "$1" "$2" -deadlock; }
# miss: the FAIL line's evidence, the last catch's TLC output.
miss() { tail -n 20 "$tmp/$last.out"; }
checks() {
fail=0
tlc Resume Resume -coverage 1000
# zero coverage outside CleanEnd (enabled only under mutant commit-cut) and
# the action properties' subscripts
zero=$(awk '/^  <[A-Za-z]+ line/ {a=$1} / of module Resume: 0$/ && a != "<CleanEnd" && a != "<Action" {print}' "$tmp/Resume.out")
if grep -q 'No error has been found' "$tmp/Resume.out" && [ -z "$zero" ]; then echo "ok   Resume: invariants and Done hold, every action taken"
else echo "FAIL Resume"; cat "$tmp/Resume.out"; fail=1; fi
for c in WitnessResumedCommit WitnessChangedThenCommit WitnessDiscarded WitnessRefusedThenCommit WitnessGap WitnessAdoptedCommit; do
	catch Resume "$c"
	if grep -q "Invariant $c is violated" "$tmp/$c.out"; then echo "ok   $c violated (reachable)"; else echo "FAIL $c not violated"; miss; fail=1; fi
done
for m in accept-unverified resume-unverified adopt-unverified skip-missing resend-verified root-unbound commit-cut no-final-check; do
	catch Resume "mutant-$m"
	if v=$(grep -E -o '(Invariant|Action property) [A-Za-z]+ (of the PROPERTIES )?is violated' "$tmp/mutant-$m.out"); then echo "ok   mutant $m caught ($v)"; else echo "FAIL mutant $m not caught"; miss; fail=1; fi
done
tlc End End -coverage 1000
# zero coverage only in Close's mutant branch (close-cuts) and Over's subscript
zero=$(awk '/^  <[A-Za-z]+ line/ {a=$1} / of module End: 0$/ && a != "<Close" {print}' "$tmp/End.out")
if grep -q 'No error has been found' "$tmp/End.out" && [ -z "$zero" ]; then echo "ok   End: invariants and Done hold, every action taken"
else echo "FAIL End"; cat "$tmp/End.out"; fail=1; fi
for c in WitnessCommittedCut WitnessTold WitnessRetold; do
	catch End "End$c"
	if grep -q "Invariant $c is violated" "$tmp/End$c.out"; then echo "ok   End $c violated (reachable)"; else echo "FAIL End $c not violated"; miss; fail=1; fi
done
for m in close-cuts exit-on-answer no-retell close-confirms sender-gives-up; do
	catch End "End-mutant-$m"
	if v=$(grep -E -o 'Invariant [A-Za-z]+ is violated' "$tmp/End-mutant-$m.out"); then echo "ok   End mutant $m caught ($v)"; else echo "FAIL End mutant $m not caught"; miss; fail=1; fi
done
tlc Commit Commit -coverage 1000
# zero coverage only in the action properties' subscripts
zero=$(awk '/^  <[A-Za-z]+ line/ {a=$1} / of module Commit: 0$/ && a != "<Action" {print}' "$tmp/Commit.out")
if grep -q 'No error has been found' "$tmp/Commit.out" && [ -z "$zero" ]; then echo "ok   Commit: invariants and Done hold, every action taken"
else echo "FAIL Commit"; cat "$tmp/Commit.out"; fail=1; fi
for c in WitnessPartWay WitnessRecoveredAfterCrash WitnessOtherFinished WitnessBusy WitnessForeignRefused WitnessRefusedMidCommit WitnessReplacedRefused WitnessExpired WitnessSettled WitnessToldPartWay; do
	catch Commit "Commit$c"
	if grep -q "Invariant $c is violated" "$tmp/Commit$c.out"; then echo "ok   Commit $c violated (reachable)"; else echo "FAIL Commit $c not violated"; miss; fail=1; fi
done
for m in drop-stage no-intent trust-foreign replace sweep-deletes-intent no-lock trust-moved sweep-trust-moved refuse-saved fetch-saved refuse-gone say-moved; do
	catch Commit "Commit-mutant-$m"
	if v=$(grep -E -o '(Invariant|Action property) [A-Za-z]+ (of the PROPERTIES )?is violated|Temporal propert(y [A-Za-z]+ was|ies were) violated' "$tmp/Commit-mutant-$m.out"); then echo "ok   Commit mutant $m caught ($v)"; else echo "FAIL Commit mutant $m not caught"; miss; fail=1; fi
done
tlc Offer Offer -coverage 1000
zero=$(grep ' of module Offer: 0$' "$tmp/Offer.out" || true)
if grep -q 'No error has been found' "$tmp/Offer.out" && [ -z "$zero" ]; then echo "ok   Offer: invariants and Ended hold, every action taken"
else echo "FAIL Offer"; cat "$tmp/Offer.out"; fail=1; fi
for c in WitnessEarlierChanged WitnessEarlierTouched WitnessCutThenCommit WitnessChangedAfterDone; do
	catch Offer "Offer$c"
	if grep -q "Invariant $c is violated" "$tmp/Offer$c.out"; then echo "ok   Offer $c violated (reachable)"; else echo "FAIL Offer $c not violated"; miss; fail=1; fi
done
for m in no-sender-recheck no-receiver-recheck; do
	catch Offer "Offer-mutant-$m"
	if v=$(grep -E -o 'Invariant [A-Za-z]+ is violated' "$tmp/Offer-mutant-$m.out"); then echo "ok   Offer mutant $m caught ($v)"; else echo "FAIL Offer mutant $m not caught"; miss; fail=1; fi
done
tlc Stripe Stripe -coverage 1000
# zero coverage only in Close's mutant branch (steal-live), in the final report (a run over a minute also prints interim ones)
zero=$(awk '/Model checking completed/ {z=""} /^  <[A-Za-z]+ line/ {a=$1} / of module Stripe: 0$/ && a != "<Close" {z=z $0 "\n"} END {printf "%s", z}' "$tmp/Stripe.out")
if grep -q 'No error has been found' "$tmp/Stripe.out" && [ -z "$zero" ]; then echo "ok   Stripe: invariants and Done hold, every action taken"
else echo "FAIL Stripe"; cat "$tmp/Stripe.out"; fail=1; fi
for c in WitnessParallel WitnessDiedThenCommit WitnessClosedThenCommit WitnessRefusedThenCommit WitnessResumedCommit WitnessTrustedCommit WitnessRotThenCommit WitnessTouchedThenCommit WitnessBrokenOpenThenCommit WitnessReopenedCommit WitnessSplitThenCommit WitnessSplitOvertakes; do
	catch Stripe "Stripe$c"
	if grep -q "Invariant $c is violated" "$tmp/Stripe$c.out"; then echo "ok   Stripe $c violated (reachable)"; else echo "FAIL Stripe $c not violated"; miss; fail=1; fi
done
for m in lost-on-death steal-live resume-trust-log no-window accept-unverified commit-early trust-resumed no-recheck fresh-across-runs split-keeps split-returned split-lost split-reads-on split-empties; do
	catch Stripe "Stripe-mutant-$m"
	if v=$(grep -E -o '(Invariant|Action property) [A-Za-z]+ (of the PROPERTIES )?is violated' "$tmp/Stripe-mutant-$m.out"); then echo "ok   Stripe mutant $m caught ($v)"; else echo "FAIL Stripe mutant $m not caught"; miss; fail=1; fi
done
tlc Reopen Reopen -coverage 1000
# zero coverage only in the UNCHANGED of Tick's ENABLED GiveUp and in the
# action properties' subscripts: an action no state took has "0:0"
if grep -q 'No error has been found' "$tmp/Reopen.out" && ! grep -qE '^<[A-Za-z]+ line .*>: 0:0$' "$tmp/Reopen.out"; then echo "ok   Reopen: Patient, Bounded, Paced and Ends hold, every action taken"
else echo "FAIL Reopen"; cat "$tmp/Reopen.out"; fail=1; fi
for c in WitnessOutlasted WitnessBudgetSpent WitnessNeverBack WitnessBackTooLate; do
	catch Reopen "Reopen$c"
	if grep -q "Invariant $c is violated" "$tmp/Reopen$c.out"; then echo "ok   Reopen $c violated (reachable)"; else echo "FAIL Reopen $c not violated"; miss; fail=1; fi
done
for m in no-backoff uncapped unbounded-retry count-opens first-once cut-counts-each open-hides-cut budget-per-piece no-reset; do
	catch Reopen "Reopen-mutant-$m"
	if v=$(grep -E -o '(Invariant|Action property) [A-Za-z]+ is violated|Temporal propert(y [A-Za-z]+ was|ies were) violated' "$tmp/Reopen-mutant-$m.out"); then echo "ok   Reopen mutant $m caught ($v)"; else echo "FAIL Reopen mutant $m not caught"; miss; fail=1; fi
done
tlc SwitchStatus SwitchStatus -coverage 1000
zero=$(awk '/^  <[A-Za-z]+ line/ {a=$1} / of module SwitchStatus: 0$/ {print}' "$tmp/SwitchStatus.out")
if grep -q 'No error has been found' "$tmp/SwitchStatus.out" && [ -z "$zero" ]; then echo "ok   SwitchStatus: StatusKept and Done hold, every action taken"
else echo "FAIL SwitchStatus"; cat "$tmp/SwitchStatus.out"; fail=1; fi
for c in WitnessResent WitnessRefusedAfterStatus WitnessReadOnRelay; do
	catch SwitchStatus "SwitchStatus$c"
	if grep -q "Invariant $c is violated" "$tmp/SwitchStatus$c.out"; then echo "ok   SwitchStatus $c violated (reachable)"; else echo "FAIL SwitchStatus $c not violated"; miss; fail=1; fi
done
for m in register-after-open remove-before-acked sender-ends-early; do
	catch SwitchStatus "SwitchStatus-mutant-$m"
	if grep -q 'Invariant StatusKept is violated' "$tmp/SwitchStatus-mutant-$m.out"; then echo "ok   SwitchStatus mutant $m caught (StatusKept)"; else echo "FAIL SwitchStatus mutant $m not caught"; miss; fail=1; fi
done
tlc Delivered Delivered -coverage 1000
# zero coverage only in DoneAtTotal (enabled only under mutant done-at-total)
# and Monotone's subscript
zero=$(awk '/^  <[A-Za-z]+ line/ {a=$1} / of module Delivered: 0$/ && a != "<DoneAtTotal" && a != "<Action" {print}' "$tmp/Delivered.out")
if grep -q 'No error has been found' "$tmp/Delivered.out" && [ -z "$zero" ]; then echo "ok   Delivered: invariants, Monotone and Done hold, every action taken"
else echo "FAIL Delivered"; cat "$tmp/Delivered.out"; fail=1; fi
tlc Delivered DeliveredSlow
if grep -q 'No error has been found' "$tmp/DeliveredSlow.out"; then echo "ok   Delivered: Received holds with a sender that never reads the reverse direction"
else echo "FAIL DeliveredSlow"; cat "$tmp/DeliveredSlow.out"; fail=1; fi
for c in WitnessAhead WitnessNoEcho WitnessLostEcho WitnessResumed; do
	catch Delivered "Delivered$c"
	if grep -q "Invariant $c is violated" "$tmp/Delivered$c.out"; then echo "ok   Delivered $c violated (reachable)"; else echo "FAIL Delivered $c not violated"; miss; fail=1; fi
done
for m in blocking-echo delta-echo done-waits-for-echo done-at-total; do
	catch Delivered "Delivered-mutant-$m"
	if v=$(grep -E -o 'Invariant [A-Za-z]+ is violated|Temporal propert(y [A-Za-z]+ was|ies were) violated' "$tmp/Delivered-mutant-$m.out"); then echo "ok   Delivered mutant $m caught ($v)"; else echo "FAIL Delivered mutant $m not caught"; miss; fail=1; fi
done
tlc CopyEnd CopyEnd -coverage 1000
# zero coverage only in the branches of planted failures (Off's off-cuts)
if grep -q 'No error has been found' "$tmp/CopyEnd.out" && ! grep -qE '^  <[A-Za-z]+ line .*>: 0:0$' "$tmp/CopyEnd.out"; then echo "ok   CopyEnd: invariants, Ends and Listed hold, every action taken"
else echo "FAIL CopyEnd"; cat "$tmp/CopyEnd.out"; fail=1; fi
for c in WitnessUnknownThere WitnessUnknownNotThere WitnessSentAfterCut WitnessOffTooLate WitnessListedWithoutSender; do
	catch CopyEnd "CopyEnd$c"
	if grep -q "Invariant $c is violated" "$tmp/CopyEnd$c.out"; then echo "ok   CopyEnd $c violated (reachable)"; else echo "FAIL CopyEnd $c not violated"; miss; fail=1; fi
done
for m in list-after-close off-cuts refusal-is-all part-is-the-end ten-opens cut-is-failed; do
	catch CopyEnd "CopyEnd-mutant-$m"
	if v=$(grep -E -o 'Invariant [A-Za-z]+ is violated|Temporal propert(y [A-Za-z]+ was|ies were) violated' "$tmp/CopyEnd-mutant-$m.out"); then echo "ok   CopyEnd mutant $m caught ($v)"; else echo "FAIL CopyEnd mutant $m not caught"; miss; fail=1; fi
done
tlc InboxLink InboxLink -coverage 1000
if grep -q 'No error has been found' "$tmp/InboxLink.out" && ! grep -qE '^  <[A-Za-z]+ line .*>: 0:0$' "$tmp/InboxLink.out"; then echo "ok   InboxLink: invariants and EndIsEnd hold, every action taken"
else echo "FAIL InboxLink"; cat "$tmp/InboxLink.out"; fail=1; fi
for c in WitnessServedAgain WitnessListedNoLink WitnessNumberAgain WitnessSaidAfterRestart WitnessGoesOnAfterRestart; do
	catch InboxLink "InboxLink$c"
	if grep -q "Invariant $c is violated" "$tmp/InboxLink$c.out"; then echo "ok   InboxLink $c violated (reachable)"; else echo "FAIL InboxLink $c not violated"; miss; fail=1; fi
done
for m in stale-link links-all serves-ended open-unchecked told-unserved word-unread end-forgets look-claims new-key claim-race claim-late claim-in-memory; do
	catch InboxLink "InboxLink-mutant-$m"
	if v=$(grep -E -o '(Invariant|Action property) [A-Za-z]+ (of the PROPERTIES )?is violated|Temporal propert(y [A-Za-z]+ was|ies were) violated' "$tmp/InboxLink-mutant-$m.out"); then echo "ok   InboxLink mutant $m caught ($v)"; else echo "FAIL InboxLink mutant $m not caught"; miss; fail=1; fi
done
# InboxGrant: three transfers under one grant, then the pairings. Zero
# coverage only in the steps of mutants (Late, Probe); InboxGrant.cfg shows no QR.
# -deadlock: a behaviour ends when its days, restarts and QRs are used up;
# a transfer that could not end is RevokedEnds' to find.
for c in InboxGrant InboxGrantPair; do
	tlc InboxGrant "$c" -deadlock -coverage 1000
	skip='Late|Probe'
	[ "$c" = InboxGrantPair ] || skip="$skip|Show|Answer|Enter|Refuse|Next"
	if grep -q 'No error has been found' "$tmp/$c.out" && ! grep -E '^  <[A-Za-z]+ line .*>: 0:0$' "$tmp/$c.out" | grep -qvE "^  <($skip) "; then echo "ok   $c: invariants and RevokedEnds hold, every action taken"
	else echo "FAIL $c"; cat "$tmp/$c.out"; fail=1; fi
done
for c in WitnessTwoAtOnce WitnessResumedLands WitnessRefusedFull WitnessRevokedUnderWay WitnessPhoneSends WitnessPairedAgain; do
	catch InboxGrant "InboxGrant$c"
	if grep -q "Invariant $c is violated" "$tmp/InboxGrant$c.out"; then echo "ok   InboxGrant $c violated (reachable)"; else echo "FAIL InboxGrant $c not violated"; miss; fail=1; fi
done
for m in no-space-check check-apart note-late count-late resume-unchecked same-files one-folder land-unread revoke-unlocked any-key qr-again no-question look-room look-stale look-holds; do
	catch InboxGrant "InboxGrant-mutant-$m"
	if v=$(grep -E -o 'Invariant [A-Za-z]+ is violated' "$tmp/InboxGrant-mutant-$m.out"); then echo "ok   InboxGrant mutant $m caught ($v)"; else echo "FAIL InboxGrant mutant $m not caught"; miss; fail=1; fi
done
tlc InboxStore InboxStore -coverage 1000
if grep -q 'No error has been found' "$tmp/InboxStore.out" && ! grep -qE '^  <[A-Za-z]+ line .*>: 0:0$' "$tmp/InboxStore.out"; then echo "ok   InboxStore: invariants and Ends hold, every action taken"
else echo "FAIL InboxStore"; cat "$tmp/InboxStore.out"; fail=1; fi
for c in WitnessCompletedUnseen WitnessOrphan WitnessSentAgain WitnessTwiceTold WitnessSwept; do
	catch InboxStore "InboxStore$c"
	if grep -q "Invariant $c is violated" "$tmp/InboxStore$c.out"; then echo "ok   InboxStore $c violated (reachable)"; else echo "FAIL InboxStore $c not violated"; miss; fail=1; fi
done
for m in begin-unnoted note-early lost-ignored list-twice stage-dropped sweep-local; do
	catch InboxStore "InboxStore-mutant-$m"
	if v=$(grep -E -o 'Invariant [A-Za-z]+ is violated' "$tmp/InboxStore-mutant-$m.out"); then echo "ok   InboxStore mutant $m caught ($v)"; else echo "FAIL InboxStore mutant $m not caught"; miss; fail=1; fi
done
# InboxPair: two phones, each an inbox to the other; InboxPairOld, one of them
# an app that knows one direction; InboxPairUp, a phone and a computer paired
# when the computer had no way back. ReadAgain and DoneEarly are mutants' steps,
# and Upgrade's are in InboxPairUp alone.
for c in InboxPair InboxPairOld InboxPairUp; do
	idle='ReadAgain|DoneEarly'
	[ "$c" = InboxPairUp ] || idle="$idle|Offer|Let|LetNot|TurnOn|Make|TurnOff|Tell|HearOff|Say|AskOff"
	tlc InboxPair "$c" -deadlock -coverage 1000
	if grep -q 'No error has been found' "$tmp/$c.out" && ! grep -E '^  <[A-Za-z]+ line .*>: 0:0$' "$tmp/$c.out" | grep -vqE "<($idle) "; then echo "ok   $c: invariants and properties hold, every action taken"
	else echo "FAIL $c"; cat "$tmp/$c.out"; fail=1; fi
done
for c in WitnessBothWays WitnessLearnsLater WitnessAgain WitnessUnsure WitnessOldSends WitnessComputerSends WitnessNoStillSends WitnessOffStillSends WitnessOnAgain WitnessCutSwitch WitnessOffThenRemoved; do
	catch InboxPair "InboxPair$c"
	if grep -q "Invariant $c is violated" "$tmp/InboxPair$c.out"; then echo "ok   InboxPair $c violated (reachable)"; else echo "FAIL InboxPair $c not violated"; miss; fail=1; fi
done
for m in no-question qr-again scan-unasked done-early unsure-kept late-word hears-half hears-not keeps-grant send-goes-on self-grant wrong-key no-is-yes keeps-way off-ignored yes-wins no-settle off-ends-all off-untold off-forgets; do
	catch InboxPair "InboxPair-mutant-$m"
	if v=$(grep -E -o 'Invariant [A-Za-z]+ is violated|Action property [A-Za-z]+ is violated|Temporal propert(y [A-Za-z]+ was|ies were) violated' "$tmp/InboxPair-mutant-$m.out"); then echo "ok   InboxPair mutant $m caught ($v)"; else echo "FAIL InboxPair mutant $m not caught"; miss; fail=1; fi
done
# OwnInbox: a phone sends to a computer with no account. -deadlock: a
# behaviour ends when its cuts and turns are used up.
tlc OwnInbox OwnInbox -deadlock -coverage 1000
if grep -q 'No error has been found' "$tmp/OwnInbox.out" && ! grep -qE '^  <[A-Za-z]+ line .*>: 0:0$' "$tmp/OwnInbox.out"; then echo "ok   OwnInbox: invariants, Ended and UpServes hold, every action taken"
else echo "FAIL OwnInbox"; cat "$tmp/OwnInbox.out"; fail=1; fi
for c in WitnessShareDone WitnessGoesOnByShare WitnessBothPaths WitnessUpGoesOn WitnessLimit WitnessRefused WitnessSameShare WitnessAnotherShare; do
	catch OwnInbox "OwnInbox$c"
	if grep -q "Invariant $c is violated" "$tmp/OwnInbox$c.out"; then echo "ok   OwnInbox $c violated (reachable)"; else echo "FAIL OwnInbox $c not violated"; miss; fail=1; fi
done
for m in no-lock app-keeps new-door dead-end share-unasked revoke-direct share-each message-carries both-open code-again from-the-start; do
	catch OwnInbox "OwnInbox-mutant-$m"
	if v=$(grep -E -o 'Invariant [A-Za-z]+ is violated|Temporal propert(y [A-Za-z]+ was|ies were) violated' "$tmp/OwnInbox-mutant-$m.out"); then echo "ok   OwnInbox mutant $m caught ($v)"; else echo "FAIL OwnInbox mutant $m not caught"; miss; fail=1; fi
done
# PeerMeet: two apps that paired meet again. -deadlock: as OwnInbox.
tlc PeerMeet PeerMeet -deadlock -coverage 1000
if grep -q 'No error has been found' "$tmp/PeerMeet.out" && ! grep -qE '^  <[A-Za-z]+ line .*>: 0:0$' "$tmp/PeerMeet.out"; then echo "ok   PeerMeet: invariants and Meets hold, every action taken"
else echo "FAIL PeerMeet"; cat "$tmp/PeerMeet.out"; fail=1; fi
for c in WitnessMet WitnessMetAgain WitnessSameCode WitnessTwoAsk WitnessForgotten WitnessSessionOutlives; do
	catch PeerMeet "PeerMeet$c"
	if grep -q "Invariant $c is violated" "$tmp/PeerMeet$c.out"; then echo "ok   PeerMeet $c violated (reachable)"; else echo "FAIL PeerMeet $c not violated"; miss; fail=1; fi
done
for m in no-proof serves-on stays-open offer-each dead-code; do
	catch PeerMeet "PeerMeet-mutant-$m"
	if v=$(grep -E -o 'Invariant [A-Za-z]+ is violated|Temporal propert(y [A-Za-z]+ was|ies were) violated' "$tmp/PeerMeet-mutant-$m.out"); then echo "ok   PeerMeet mutant $m caught ($v)"; else echo "FAIL PeerMeet mutant $m not caught"; miss; fail=1; fi
done
# PeerLife: how long a session of two apps lasts, with a pairing, without, and
# with a changed program. Zero coverage only in the steps that a pairing decides.
# -deadlock: as OwnInbox.
for c in PeerLife PeerLifeNoPairing PeerLifeChanged; do
	tlc PeerLife "$c" -deadlock -coverage 1000
	case $c in PeerLifeNoPairing) none='<(Rebox|Full) ' ;; *) none='<NoPairing ' ;; esac
	if grep -q 'No error has been found' "$tmp/$c.out" && ! grep -E '^  <[A-Za-z]+ line .*>: 0:0$' "$tmp/$c.out" | grep -qvE "$none"; then echo "ok   $c: invariants and properties hold, every action taken"
	else echo "FAIL $c"; cat "$tmp/$c.out"; fail=1; fi
done
for c in WitnessPastTheHour WitnessNewBox WitnessOver WitnessFull WitnessNoPairing WitnessGone WitnessRemovedDirect; do
	catch PeerLife "PeerLife$c"
	if grep -q "Invariant $c is violated" "$tmp/PeerLife$c.out"; then echo "ok   PeerLife $c violated (reachable)"; else echo "FAIL PeerLife $c not violated"; miss; fail=1; fi
done
for m in client-counts free-leg box-is-session no-warning removal-waits box-after-removal full-silent no-idle; do
	catch PeerLife "PeerLife-mutant-$m"
	if v=$(grep -E -o '(Invariant|Action property) [A-Za-z]+ is violated|Temporal propert(y [A-Za-z]+ was|ies were) violated' "$tmp/PeerLife-mutant-$m.out"); then echo "ok   PeerLife mutant $m caught ($v)"; else echo "FAIL PeerLife mutant $m not caught"; miss; fail=1; fi
done
# PhoneBuffer: a person's computers keep files for their phone, with no readable
# copy and (PhoneBufferCopies) with one. Zero coverage only in the steps of
# mutants (Ask, Yield, Again, AskOther) and, with no copy, of a copy. -deadlock: a
# behaviour ends when its items and crashes are used up; an item that could not
# end is Ends' to find.
for c in PhoneBuffer PhoneBufferCopies; do
	tlc PhoneBuffer "$c" -deadlock -coverage 1000
	never='Ask|Yield|Again|AskOther'
	[ "$c" = PhoneBufferCopies ] || never="$never|CopySync|Swap"
	if grep -q 'No error has been found' "$tmp/$c.out" && ! grep -E '^  <[A-Za-z]+ line .*>: 0:0$' "$tmp/$c.out" | grep -qvE "^  <($never) "; then echo "ok   $c: invariants and Ends hold, every action taken"
	else echo "FAIL $c"; cat "$tmp/$c.out"; fail=1; fi
done
for c in WitnessCollected WitnessKept WitnessNeverFetched WitnessEndedUnderFetch WitnessTimeBeatsReceipt WitnessCopyAfterCrash WitnessWaitsAfterEnd WitnessRemoved WitnessBothEnd WitnessOneIsOff WitnessDone WitnessDoneOneIsOff WitnessOver; do
	catch PhoneBuffer "PhoneBuffer$c"
	if grep -q "Invariant $c is violated" "$tmp/PhoneBuffer$c.out"; then echo "ok   PhoneBuffer $c violated (reachable)"; else echo "FAIL PhoneBuffer $c not violated"; miss; fail=1; fi
done
for m in any-holder auth-unread land-unread delete-on-sent early-end remove-live sign-part sign-early say-early copy-late copy-untold copy-at-locked twice twice-other other-has-it part-holds done-unsigned one-gone stale-word part-stays receipt-early other-answered; do
	catch PhoneBuffer "PhoneBuffer-mutant-$m"
	if v=$(grep -E -o 'Invariant [A-Za-z]+ is violated|Temporal propert(y [A-Za-z]+ was|ies were) violated' "$tmp/PhoneBuffer-mutant-$m.out"); then echo "ok   PhoneBuffer mutant $m caught ($v)"; else echo "FAIL PhoneBuffer mutant $m not caught"; miss; fail=1; fi
done
}
exec 3>&2
pass=start
checks >/dev/null 2>&1
wait
pass=judge
checks
exit $fail

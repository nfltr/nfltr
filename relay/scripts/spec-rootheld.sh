#!/bin/sh
# Copyright 2026 nfltr
# SPDX-License-Identifier: Apache-2.0
# spec-rootheld.sh ci|check|full|live|mutants|witnesses|coverage: the TLA+ model
# of the root-held member log (spec/rootheld/README.md; its code is
# client/orglog).
#   check     TLC on spec/rootheld/MemberLog.cfg and the rotation (alone and
#             under checkpoints), a revocation signed twice (alone and under
#             checkpoints), one-shot,
#             delegation, checkpoint, cancel and fork configs, and on
#             OneShotUse.tla (the end of an invite or a code) and RoleChange.tla
#             (a role change or a removal over the roster and the log) and
#             RulesFloor.tla (the checkpoint names the version of the rules and
#             members) and RecoveryKeys.tla (who may change the root and the
#             recovery keys, also by a change signed twice) LaterKind.tla (two releases read one log),
#             CopyOrder.tla (which copy of a key's replacement came first),
#             Leave.tla (a person leaves by themselves) and MachineLimit.tla (how many
#             machines a member may have):
#             every invariant.
#   full      the same on MemberLogTwo.cfg, two verifiers, and
#             MemberLogCheckpointFull.cfg and RulesFloorAdminFull.cfg, three
#             ticks, and RecoveryKeysFull.cfg, three changes of a key, and
#             CopyOrderFull.cfg, five entries (nightly: make spec-traces).
#   live      TLC on spec/rootheld/MemberLogLive.cfg: RemovalTakesEffect, and
#             MemberLogCheckpointLive.cfg: RenewedStaysFresh, and
#             RoleChangeLive.cfg: RetryFinishes, and RulesFloorLive.cfg: Recovers, and
#             LeaveLive.cfg: LeaveFinishes.
#   mutants   each line of spec/rootheld/mutants.txt must be caught.
#   witnesses each W_* must be violated (reachable).
#   coverage  check with -coverage 1; fails on an action never taken.
#   traces    client/orglog's tests (TRACE_TESTS) built -tags relaytrace, each
#             log's trace checked against spec/rootheld/TraceMemberLog.tla,
#             and each spec/rootheld/testdata/reject-*.ndjson rejected.
#   ci        check, live, mutants, witnesses, coverage, traces
#             (make spec-rootheld-ci).
# TLC_WORKERS (default 2) caps TLC's threads. Java (its heap capped) and
# tla2tools.jar come from scripts/fetch-tla.sh.
set -eu
cd "$(dirname "$0")/.."
tools=$(scripts/fetch-tla.sh)
java=$(echo "$tools" | sed -n 1p)
jar=$(echo "$tools" | sed -n 2p)
work=$(mktemp -d)
# TLC runs go through scripts/cicache.sh: a pass is kept at once, the rest when this script passes.
cicache=$PWD/scripts/cicache.sh
CICACHE_STAGE=$("$cicache" begin || true)
export CICACHE_STAGE
trap 'st=$?; "$cicache" end "$CICACHE_STAGE" $st || st=1; rm -rf "$work"; exit $st' EXIT
. "$PWD/scripts/pool.sh"
dir=spec/rootheld
spec=MemberLog
temporal="RemovalTakesEffect RenewedStaysFresh RetryFinishes Recovers LeaveFinishes"
actprops="OnlyRemovalRemoves SeenKept AdoptedKept StandsKept RemovalStays"
mfile=mutants.txt
# Restart ends a verifier's sessions and keeps its entries: the
# state is one with no session open, always reached before, so it finds no
# new one; mutant restart-forgets (caught by SeenKept) shows it taken.
# Poison hands a verifier a copy with a broken signature, which it does
# not keep: no variable changes, so it finds no state; mutant copy-unchecked
# (caught by SignedHeld) shows it taken.
# CancelFinish is a Remove of the cancel's throwaway key: the same
# successor, so it finds no state Remove has not; W_CancelFinished shows it
# taken.
# Put, Move and Repair (RulesFloor.tla) are the live config's: no check config
# takes them.
covskip="Restart|Poison|CancelFinish|Put|Move|Repair"
# <witness>[:<cfg>]: a witness and the config it is reached on (MemberLog.cfg by default).
witnesses="W_AdminAdmits W_SessionOpen W_RevokedForkRefused W_ForkSeen W_ForkRefused W_PeerEntryHeld W_IssuerRefused W_RemovedOffChain W_MemberRemovalOffChain:MemberLogMember.cfg W_MemberRemoves:MemberLogMember.cfg W_RemovedPastRefused:MemberLogTwice.cfg W_CpPastRefused:MemberLogTwiceCp.cfg W_RefusedRemovalDenies:MemberLogTwiceCp.cfg W_Joined:MemberLogJoin.cfg W_Rotated:MemberLogRotate.cfg W_OldRootRefused:MemberLogRotate.cfg W_NewRootAdmits:MemberLogRotate.cfg W_RotateWithheld:MemberLogRotate.cfg W_CpLapsed:MemberLogCheckpoint.cfg W_CpRenewedAdmits:MemberLogCheckpoint.cfg W_CpCarriesIssuers:MemberLogCheckpoint.cfg W_CpForgedRefused:MemberLogCheckpoint.cfg W_CpOffChain:MemberLogCheckpoint.cfg W_CancelFinished:MemberLogCancel.cfg W_CancelRaced:MemberLogCancel.cfg W_Used:OneShotUse.cfg W_UsedAfterWrongDate:OneShotUse.cfg W_EvilUse:OneShotUse.cfg W_QuietLog:OneShotUse.cfg W_LateRefused:OneShotUse.cfg W_SecondKeyUsed:OneShotUseTwo.cfg W_Resumed:RoleChange.cfg W_LeftoverTaken:RoleChange.cfg W_Window:RulesFloor.cfg W_CpEnds:RulesFloor.cfg W_Lapsed:RulesFloor.cfg W_FalseHigh:RulesFloor.cfg W_Restored:RulesFloor.cfg W_LaterLower:RulesFloorAdmin.cfg W_DarkSigner:RulesFloorAdminFull.cfg W_TwoKeys:RecoveryKeysTwo.cfg W_Replaced:RecoveryKeys.cfg W_ReplacedBoth:RecoveryKeys.cfg W_OneAlone:RecoveryKeysOld.cfg W_Switched:RecoveryKeysOld.cfg W_BehindMisled:RecoveryKeys.cfg W_ForkRefused:RecoveryKeys.cfg W_Restored:RecoveryKeys.cfg W_Planted:RecoveryKeysHand.cfg W_Twice:RecoveryKeysTwice.cfg W_CopyGoesOn:RecoveryKeysTwiceNext.cfg W_PassedOver:LaterKind.cfg W_BadNote:LaterKind.cfg W_Stopped:LaterKind.cfg W_RemovedAdminsNote:LaterKind.cfg W_Contested:AdminOut.cfg W_AddedBefore:AdminOut.cfg W_Refused:MachineLimit.cfg W_RefusedThenAdded:MachineLimit.cfg W_OverAfterLowering:MachineLimit.cfg W_LapsedMadeRoom:MachineLimit.cfg W_LeftAfterStops:Leave.cfg W_LateJoinRemoved:Leave.cfg W_CodeDied:Leave.cfg W_OwnerCodeStops:Leave.cfg W_KeptOut:CopyOrder.cfg W_InBesideCopies:CopyOrder.cfg"
# The configs check runs, and coverage sums: an action is taken when one of them takes it.
checks="MemberLog.cfg MemberLogTwice.cfg MemberLogTwiceCp.cfg MemberLogMember.cfg MemberLogOwn.cfg MemberLogCode.cfg MemberLogRotate.cfg MemberLogRotateCp.cfg MemberLogJoin.cfg MemberLogDlg.cfg MemberLogCheckpoint.cfg MemberLogCheckpointAhead.cfg MemberLogCancel.cfg MemberLogFork.cfg OneShotUse.cfg OneShotUseTwo.cfg RoleChange.cfg RulesFloor.cfg RulesFloorAdmin.cfg RecoveryKeys.cfg RecoveryKeysOld.cfg RecoveryKeysHand.cfg RecoveryKeysTwice.cfg RecoveryKeysTwiceNext.cfg RecoveryKeysTwiceLog.cfg RecoveryKeysTwiceOld.cfg LaterKind.cfg AdminOut.cfg MachineLimit.cfg Leave.cfg CopyOrder.cfg"
# mod <cfg> (from $dir): the module it configures, told by its constants (a
# mutant's and a witness's config are written from one of $checks).
mod() { if grep -q '^ *Skew =' "$1"; then echo OneShotUse; elif grep -q '^ *Leaver =' "$1"; then echo Leave; elif grep -q '^ *Limits =' "$1"; then echo MachineLimit; elif grep -q '^ *Crashes =' "$1"; then echo RoleChange; elif grep -q '^ *Repairs =' "$1"; then echo RulesFloor; elif grep -q '^ *Joint0 =' "$1"; then echo RecoveryKeys; elif grep -q '^ *MaxLines =' "$1"; then echo LaterKind; elif grep -q '^ *MaxHonest =' "$1"; then echo AdminOut; elif grep -q '^ *MaxSigned =' "$1"; then echo CopyOrder; else echo $spec; fi; }
tlc() {
	cfg_=$1
	shift
	(cd $dir && "$cicache" tlc -- "$java" -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers "${TLC_WORKERS:-2}" \
		-noGenerateSpecTE -deadlock -metadir "$work/states-$(basename "$cfg_")" -config "$cfg_" "$@" "$(mod "$cfg_").tla")
}

run() {
	if ! tlc "$1" >"$work/c-$1.out" 2>&1; then
		tail -40 "$work/c-$1.out"
		echo "$1: FAILED"
		return 1
	fi
	echo "$1: ok ($(grep -m1 'distinct states found, 0 states left' "$work/c-$1.out" | sed 's/.* generated, //; s/, 0 states left.*//'), $(grep -m1 'Finished in' "$work/c-$1.out" | sed 's/ at .*//'))"
}

# consts [cfg]: a config's constants ($spec.cfg's by default), Mutant aside.
consts() { sed -n '/^CONSTANTS/,/^SPECIFICATION/p' $dir/${1:-$spec.cfg} | grep -v -e Mutant -e '^SPECIFICATION'; }

# mutant1 M P WANT ID: one mutant, caught when its TLC output matches WANT (a
# pool check). ID names its files: a mutant on two configs runs beside itself.
mutant1() {
	tlc "$work/X-$4.cfg" >"$work/x-$4.out" 2>&1 || true
	if grep -Eq "$3" "$work/x-$4.out"; then
		echo "$1: caught by $2 ($(grep -c '^State [0-9]*:' "$work/x-$4.out") states deep)"
	else
		echo "$1: NOT caught by $2"
		grep -m3 -E '^Error' "$work/x-$4.out" || true
		return 1
	fi
}

mutants() {
	grep -v '^#' $dir/$mfile >"$work/mlist"
	pool_start "$work/pool"
	while read -r m p c; do
		[ -n "$m" ] || continue
		id=$m-$p-${c:-$spec.cfg}
		case " $temporal " in
		*" $p "*) { consts $c; printf '    Mutant = "%s"\nSPECIFICATION LiveSpec\nPROPERTIES\n    %s\n' "$m" "$p"; } >"$work/X-$id.cfg"
			want="^Error: Temporal propert(y|ies) .*violated" ;;
		*)
			case " $actprops " in
			*" $p "*) { consts $c; printf '    Mutant = "%s"\nSPECIFICATION Spec\nPROPERTIES\n    %s\n' "$m" "$p"; } >"$work/X-$id.cfg"
				want="^Error: Action property $p .*violated" ;;
			*) { consts $c; printf '    Mutant = "%s"\nSPECIFICATION Spec\nINVARIANTS\n    TypeOK\n    %s\n' "$m" "$p"; } >"$work/X-$id.cfg"
				want="^Error: Invariant $p is violated" ;;
			esac ;;
		esac
		pool mutant1 "$m" "$p" "$want" "$id"
	done <"$work/mlist"
	pool_end
}

# witness1 W: the witness W reached (violated; a pool check).
witness1() {
	tlc "$work/W-$1.cfg" >"$work/w-$1.out" 2>&1 || true
	if grep -q "^Error: Invariant $1 is violated" "$work/w-$1.out"; then
		echo "$1: reached"
	else
		echo "$1: NOT reached"
		return 1
	fi
}

witnesses() {
	pool_start "$work/pool"
	for wc in $witnesses; do
		w=${wc%%:*}
		c=; [ "$w" = "$wc" ] || c=${wc#*:}
		{ consts $c; printf '    Mutant = "none"\nSPECIFICATION Spec\nINVARIANTS\n    %s\n' "$w"; } >"$work/W-$w.cfg"
		pool witness1 "$w"
	done
	pool_end
}

# cov1 CFG: CFG with -coverage 1, each action's line (a pool check).
cov1() {
	tlc "$1" -coverage 1 >"$work/cov-$1.out" 2>&1 || { tail -20 "$work/cov-$1.out"; return 1; }
	grep -E '^<[A-Za-z0-9_]+(\(.*\))? line' "$work/cov-$1.out" | sed "s/^/$1 /"
}

# coverage: each config of $checks with -coverage 1; an action (by its
# name) none of them takes fails.
coverage() {
	pool_start "$work/pool"
	for c in $checks; do pool cov1 $c; done
	pool_end >"$work/cov.all" || { cat "$work/cov.all"; return 1; }
	cat "$work/cov.all"
	# each action -> the most distinct states any config's run of it found.
	# TLC names an action by its operator, or a Next disjunct by its
	# location (when its quantifier is empty in a config, or the disjunct
	# is no plain call): such a disjunct takes the name of the action its
	# source line calls (one per line).
	never=$(grep '>: [0-9]' "$work/cov.all" | sed 's/^[^ ]* //' | awk '
		function line(m, n,  f, i, l) {
			f = dir "/" m ".tla"
			if (!(m in read)) { read[m] = 1; while ((getline l < f) > 0) src[m, ++i] = l; close(f) }
			return src[m, n]
		}
		{ k = $0; sub(/ line .*/, "", k); sub(/^</, "", k)
		  if (match($0, /\(([0-9]+) [0-9]+ [0-9]+ [0-9]+\)>/)) {
			l = substr($0, RSTART + 1); sub(/ .*/, "", l)
			t = $0; sub(/.* of module /, "", t); sub(/[^A-Za-z0-9_].*/, "", t); t = line(t, l + 0)
			sub(/\([^()]*\)[^()]*$/, "", t); sub(/.*[^A-Za-z0-9_]/, "", t); k = t }
		  d = $0; sub(/.*>: /, "", d); sub(/:.*/, "", d)
		  if (!(k in m) || d + 0 > m[k]) m[k] = d + 0 }
		END { for (k in m) if (m[k] == 0) print k }' dir="$dir" - | grep -Ev "^(${covskip:-^})$" || true)
	if [ -n "$never" ]; then
		echo "coverage: never taken: $never"
		return 1
	fi
	echo "coverage: every action taken"
}

# The tests whose logs use only what the spec models (no machine signs but a
# code for its person and its removal, no person removals, no entry off its n): their every step is checked.
TRACE_TESTS='^(TestRotate|TestOldRootForkRefused|TestRevokedForkRefused|TestForkChoice|TestIssuerMember|TestVectors|TestUndelegateKeepsTheMachine|TestRemovalFromAnyBranch|TestMemberShutsOutNoLaterMachine|TestRemovalCountsForAnAdditionSignedAgain|TestSecondUseOfAnInviteDropsTheLogAfterIt|TestPeersEntryOnTheHeadIsHeldNotChosen|TestARemovalAfterAnUndelegationSignedTwice)$'
ISSUER_TRACE_TESTS='^(TestMemberLogAppendIsCompareAndSet|TestEnrolByRedeem|TestInviteLeafNamesTheInvitesPowers|TestLogRemovalListsTheLeaf|TestLogMoveRenewsIntoItsGroups|TestRedeemSignedBeforeARemovalIsRefused)$'

# trace1 FILE: TraceMemberLog.tla accepts FILE (TLC reaches its end).
trace1() {
	cfg=$work/$(basename "$1").cfg
	cat >"$cfg" <<CFG
CONSTANTS
    TraceFile = "$1"
    Keys = {}
    Admins = {"a1", "a2", "a3", "a4"}
    Members = {"k1", "k2", "k3", "k4", "k5", "k6"}
    OneShot = {"j1", "j2", "j3", "j4"}
    V = {}
    Names <- CfgNames
    MaxLen = 0
    MaxForge = 0
    ForgeOps = {}
    Rotation = TRUE
    Checkpoints = FALSE
    Life = 0
    MaxTime = 0
    HonestRelay = FALSE
    Mutant = "none"
INIT TraceInit
NEXT TraceNext
INVARIANTS
    TraceUnfinished
CFG
	(cd $dir && "$cicache" tlc -- "$java" -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers 1 -noGenerateSpecTE -deadlock \
		-metadir "$work/states-$(basename "$1")" -config "$cfg" TraceMemberLog.tla) >"$1.out" 2>&1 || true
	grep -q '^Error: Invariant TraceUnfinished is violated' "$1.out"
}

traces() {
	d=$work/traces
	mkdir -p "$d"
	(cd client && ROOTHELDTRACE=$d go test -tags relaytrace -count=1 -run "$TRACE_TESTS" ./orglog/) >"$work/tracetest.out" 2>&1 || {
		cat "$work/tracetest.out"
		return 1
	}
	# The issuer's append path (org/orgpki memberlog.go, the
	# sequencer's compare-and-set through orglog.Log.Append): its copy of
	# the log recorded by the same hook, checked by the same spec.
	(cd org && ROOTHELDTRACE=$d go test -tags relaytrace -count=1 -run "$ISSUER_TRACE_TESTS" ./orgpki/) >>"$work/tracetest.out" 2>&1 || {
		cat "$work/tracetest.out"
		return 1
	}
	n=0
	pool_start "$work/pool"
	for f in "$d"/*.ndjson; do
		[ -s "$f" ] || continue
		n=$((n + 1))
		pool accept1 "$f"
	done
	[ "$n" -gt 0 ] || { echo "traces: none recorded"; return 1; }
	for f in $dir/testdata/reject-*.ndjson; do
		cp "$f" "$work/"
		pool reject1 "$work/$(basename "$f")"
	done
	pool_end
}

# accept1 FILE: a test's trace, accepted (a pool check).
accept1() {
	if trace1 "$1"; then
		echo "trace $(basename "$1"): $(wc -l <"$1" | tr -d ' ') lines: accepted"
	else
		echo "trace $(basename "$1"): REJECTED"
		grep -E 'Error|unknown' "$1.out" | head -5
		return 1
	fi
}

# reject1 FILE: a fixture, rejected: its steps end before its last line
# (TLC completes without reaching TraceUnfinished), not a parse error.
reject1() {
	if trace1 "$1"; then
		echo "fixture $(basename "$1"): ACCEPTED (must be rejected)"
		return 1
	elif grep -q 'No error has been found' "$1.out"; then
		echo "fixture $(basename "$1"): rejected"
	else
		echo "fixture $(basename "$1"): TLC failed"
		grep -E 'Error' "$1.out" | head -5
		return 1
	fi
}

checkall() { pool_start "$work/pool"; for c in $checks; do pool run "$c"; done; pool_end; }

full="MemberLogTwo MemberLogCheckpointFull RulesFloorAdminFull RecoveryKeysFull CopyOrderFull"
case ${1:-} in
check) checkall ;;
full) # full [MODEL...]: these alone (a job each of the long ones)
	shift
	[ "${1:-}" != parts ] || { echo "$full"; exit 0; }
	for c in ${*:-$full}; do run "$c.cfg" || exit 1; done ;;
live) run MemberLogLive.cfg && run MemberLogCheckpointLive.cfg && run RoleChangeLive.cfg && run RulesFloorLive.cfg && run LeaveLive.cfg ;;
mutants) mutants ;;
witnesses) witnesses ;;
coverage) coverage ;;
traces) traces ;;
ci) checkall && run MemberLogLive.cfg && run MemberLogCheckpointLive.cfg && run RoleChangeLive.cfg && run RulesFloorLive.cfg && run LeaveLive.cfg && mutants && witnesses && coverage && traces ;;
*) sed -n '4,24p' "$0" >&2; exit 2 ;;
esac

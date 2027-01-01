#!/bin/sh
# Copyright 2026 nfltr
# SPDX-License-Identifier: Apache-2.0
# spec-codescope.sh ci|check|mutants|witnesses|coverage|full: the TLA+
# model of a join code that names what the machine it enrols may become
# (spec/codescope/README.md; a design).
#   check     TLC on spec/codescope/CodeScope.cfg, CodeScopeTwo.cfg,
#             CodeScopeOwn.cfg, CodeScopeAdd.cfg and CodeScopeOld.cfg:
#             every invariant.
#   mutants   each line of spec/codescope/mutants.txt must be caught.
#   witnesses each Witness* must be violated (reachable).
#   coverage  check with -coverage 1; fails on an action never taken.
#   full      TLC on CodeScopeFull.cfg (approving and administering as
#             two powers, a clock of two ticks) and CodeScopeThree.cfg
#             (three machines, a code of three uses): nightly
#             (make spec-traces).
#   ci        all but full (make spec-codescope-ci).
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
dir=spec/codescope
spec=CodeScope
temporal=""
actprops=""
mfile=mutants.txt
# Restart reads the log again and Retry answers a join again: neither
# changes the state, so neither finds a new one; mutants uses-in-memory
# and count-requests show them taken. CodeScope.cfg admits no machine but
# by a code, so TLC counts AddMachine's step under Next, never taken:
# witnesses WitnessAdded* (CodeScopeAdd.cfg) show it taken.
covskip="Restart|Retry|Next"
witnesses="WitnessJoined WitnessTwoUses WitnessUsedUp WitnessExpiredUnused WitnessCancelledKeepsMachines WitnessMakerGoneListed WitnessRestoreLost WitnessActed WitnessSubCode WitnessOutgrown WitnessOwnersServer WitnessEndedKeepsMachines"
witnesses2="WitnessNewCodeAfterRestore"
witnessesown="WitnessRemovedSibling WitnessLeft"
witnessesadd="WitnessAddedActs WitnessAddedLeft"
witnessesold="WitnessOldBesideNew WitnessOldLeft"
tlc() {
	cfg_=$1
	shift
	(cd $dir && "$cicache" tlc -- "$java" -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers "${TLC_WORKERS:-2}" \
		-noGenerateSpecTE -deadlock -metadir "$work/states-$(basename "$cfg_")" -config "$cfg_" "$@" $spec.tla)
}

run() {
	if ! tlc "$1" >"$work/c.out" 2>&1; then
		tail -40 "$work/c.out"
		echo "$1: FAILED"
		return 1
	fi
	echo "$1: ok ($(grep -m1 'distinct states found, 0 states left' "$work/c.out" | sed 's/.* generated, //; s/, 0 states left.*//'), $(grep -m1 'Finished in' "$work/c.out" | sed 's/ at .*//'))"
}

# consts [cfg]: a config's constants ($spec.cfg's by default), Mutant aside.
consts() { sed -n '/^CONSTANTS/,/^SPECIFICATION/p' $dir/${1:-$spec.cfg} | grep -v -e Mutant -e '^SPECIFICATION'; }

# mutant1 M P WANT: one mutant, caught when its TLC output matches WANT (a pool check).
mutant1() {
	tlc "$work/X-$1-$2.cfg" >"$work/x-$1-$2.out" 2>&1 || true
	if grep -Eq "$3" "$work/x-$1-$2.out"; then
		echo "$1: caught by $2 ($(grep -c '^State [0-9]*:' "$work/x-$1-$2.out") states deep)"
	else
		echo "$1: NOT caught by $2"
		grep -m3 -E '^Error' "$work/x-$1-$2.out" || true
		return 1
	fi
}

mutants() {
	grep -v '^#' $dir/$mfile >"$work/mlist"
	pool_start "$work/pool"
	while read -r m p c; do
		[ -n "$m" ] || continue
		case " $temporal " in
		*" $p "*) { consts $c; printf '    Mutant = "%s"\nSPECIFICATION LiveSpec\nPROPERTIES\n    %s\n' "$m" "$p"; } >"$work/X-$m-$p.cfg"
			want="^Error: Temporal propert(y|ies) .*violated" ;;
		*)
			case " $actprops " in
			*" $p "*) { consts $c; printf '    Mutant = "%s"\nSPECIFICATION Spec\nPROPERTIES\n    %s\n' "$m" "$p"; } >"$work/X-$m-$p.cfg"
				want="^Error: Action property $p .*violated" ;;
			*) { consts $c; printf '    Mutant = "%s"\nSPECIFICATION Spec\nINVARIANTS\n    TypeOK\n    %s\n' "$m" "$p"; } >"$work/X-$m-$p.cfg"
				want="^Error: Invariant $p is violated" ;;
			esac ;;
		esac
		pool mutant1 "$m" "$p" "$want"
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
	for w in $witnesses; do
		{ consts; printf '    Mutant = "none"\nSPECIFICATION Spec\nINVARIANTS\n    %s\n' "$w"; } >"$work/W-$w.cfg"
		pool witness1 "$w"
	done
	for w in $witnesses2; do
		{ consts CodeScopeTwo.cfg; printf '    Mutant = "none"\nSPECIFICATION Spec\nINVARIANTS\n    %s\n' "$w"; } >"$work/W-$w.cfg"
		pool witness1 "$w"
	done
	for w in $witnessesown; do
		{ consts CodeScopeOwn.cfg; printf '    Mutant = "none"\nSPECIFICATION Spec\nINVARIANTS\n    %s\n' "$w"; } >"$work/W-$w.cfg"
		pool witness1 "$w"
	done
	for w in $witnessesadd; do
		{ consts CodeScopeAdd.cfg; printf '    Mutant = "none"\nSPECIFICATION Spec\nINVARIANTS\n    %s\n' "$w"; } >"$work/W-$w.cfg"
		pool witness1 "$w"
	done
	for w in $witnessesold; do
		{ consts CodeScopeOld.cfg; printf '    Mutant = "none"\nSPECIFICATION Spec\nINVARIANTS\n    %s\n' "$w"; } >"$work/W-$w.cfg"
		pool witness1 "$w"
	done
	pool_end
}

coverage() {
	tlc $spec.cfg -coverage 1000 >"$work/cov.out" 2>&1 || { tail -20 "$work/cov.out"; return 1; }
	grep -E '^<[A-Za-z]+(\(.*\))? line' "$work/cov.out"
	if grep -E '^<[A-Za-z]+(\(.*\))? line' "$work/cov.out" | grep -Ev "^<(${covskip:-^})[ (]" | grep -qE ': 0:|: 0$'; then
		echo "coverage: an action is never taken"
		return 1
	fi
	echo "coverage: every action taken"
}

full="CodeScopeFull CodeScopeThree"
case ${1:-} in
check) run CodeScope.cfg && run CodeScopeTwo.cfg && run CodeScopeOwn.cfg && run CodeScopeAdd.cfg && run CodeScopeOld.cfg ;;
mutants) mutants ;;
witnesses) witnesses ;;
coverage) coverage ;;
full) # full [MODEL...]: these alone (a job each of the long ones)
	shift
	[ "${1:-}" != parts ] || { echo "$full"; exit 0; }
	for c in ${*:-$full}; do run "$c.cfg" || exit 1; done ;;
ci) run CodeScope.cfg && run CodeScopeTwo.cfg && run CodeScopeOwn.cfg && run CodeScopeAdd.cfg && run CodeScopeOld.cfg && mutants && witnesses && coverage ;;
*) sed -n '4,19p' "$0" >&2; exit 2 ;;
esac

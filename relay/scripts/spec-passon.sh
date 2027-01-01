#!/bin/sh
# Copyright 2026 nfltr
# SPDX-License-Identifier: Apache-2.0
# spec-passon.sh ci|check|mutants|witnesses|coverage|fixtures|trace F|traces:
# the TLA+ model of access that its holder passes on (spec/passon/README.md).
#   check     TLC on spec/passon/PassOn.cfg, PassOnService.cfg,
#             PassOnRule.cfg, PassOnThree.cfg and PassOnRun.cfg, and on
#             PassRevokes.cfg, PassVendor.cfg, PassVendorClaims.cfg and
#             PassVendorInside.cfg: every invariant.
#   mutants   each line of spec/passon/mutants.txt, revokes_mutants.txt and
#             vendor_mutants.txt must be caught.
#   witnesses each Witness* must be violated (reachable).
#   coverage  check with -coverage 1; fails on an action never taken.
#   fixtures  spec/passon/traces/*.ndjson against TracePassOn.tla:
#             accept-* accepted, <Property>-<mutant> rejected by Property.
#   trace F   one trace file.
#   traces    client/orgid's tests of a pass built -tags enroltrace
#             (PASSTRACE), each trace checked, then the fixtures.
#   ci        all but traces (make spec-passon-ci).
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
dir=spec/passon
spec=PassOn
temporal=""
actprops=""
mfile=mutants.txt
covskip=""
witnesses="WitnessPassedOn WitnessThree@PassOnThree.cfg WitnessRevokeAboveCuts WitnessLossCuts WitnessMiddleLossCuts WitnessSwitchCuts WitnessLapseCuts WitnessRun@PassOnRun.cfg WitnessTimeCuts WitnessBlindCuts WitnessListCuts WitnessStrangersRevokeIdle WitnessWithheldFromIssuer"
# revokes CMD...: CMD on the other model, the giver's mailbox of revokes.
revokes() {
	(
		spec=PassRevokes
		mfile=revokes_mutants.txt
		witnesses="WitnessTwoSaid WitnessKilledThenPublished WitnessBoundReached WitnessGivenAgain"
		"$@"
	)
}
# vendor CMD...: CMD on the model of a pass to another organisation's key.
vendor() {
	(
		spec=PassVendor
		mfile=vendor_mutants.txt
		witnesses="WitnessEngineer WitnessColleague WitnessMemberThenVendor@PassVendorClaims.cfg WitnessListedOverAMember@PassVendorClaims.cfg WitnessNewRoot WitnessRootCuts WitnessVendorLossCuts WitnessEngineerRevokeCuts WitnessUnlisted WitnessWithheldFromIssuer"
		"$@"
	)
}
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
	for wc in $witnesses; do
		w=${wc%@*} c=
		[ "$w" = "$wc" ] || c=${wc#*@}
		{ consts $c; printf '    Mutant = "none"\nSPECIFICATION Spec\nINVARIANTS\n    %s\n' "$w"; } >"$work/W-$w.cfg"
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

# trace F: F against TracePassOn.tla; 0 when accepted.
trace() {
	t=$work/$(basename "$1")
	cat "$1" >"$t"
	[ -s "$t" ] || { echo "$1: no lines"; return 0; }
	printf 'CONSTANTS\n    TraceFile = "%s"\nINIT Init\nNEXT Next\nINVARIANTS\n    Conforms\n    EndHeld\n    ServiceHeld\n    StepsHeld\n    ChainHeld\n    RunHeld\n    RevokedEnds\n    LossEnds\n    BlindEnds\n    OutsideHeld\n    StaysOut\n    RemovedStays\n    OnlyWithSay\n    TraceDone\n' "$t" >"$t.cfg"
	(cd $dir && "$java" -cp "$jar" tlc2.TLC -workers 1 -noGenerateSpecTE -deadlock \
		-metadir "$t.states" -config "$t.cfg" TracePassOn.tla) >"$t.out" 2>&1 || true
	if grep -q '^Error: Invariant TraceDone is violated' "$t.out"; then
		echo "$(basename "$1"): $(wc -l <"$t" | tr -d ' ') lines: accepted"
		return 0
	fi
	grep -m1 '^Error' "$t.out" || tail -20 "$t.out"
	echo "$(basename "$1"): $(wc -l <"$t" | tr -d ' ') lines: REJECTED"
	return 1
}

fixtures() {
	: >"$work/ffails"
	for f in $dir/traces/*.ndjson; do
		want=$(basename "$f" | cut -d- -f1)
		if [ "$want" = accept ]; then
			trace "$f" || echo x >>"$work/ffails"
		elif trace "$f" >"$work/m.out"; then
			echo "$(basename "$f"): NOT rejected"
			echo x >>"$work/ffails"
		elif grep -q "^Error: Invariant $want is violated" "$work/m.out"; then
			echo "$(basename "$f"): rejected by $want"
		else
			echo "$(basename "$f"): rejected, not by $want: $(grep -m1 '^Error' "$work/m.out")"
			echo x >>"$work/ffails"
		fi
	done
	[ ! -s "$work/ffails" ]
}

# traces: client/orgid's tests of a pass, one trace directory
# each; the verdicts seen (no admitted line: a test gap).
traces() {
	: >"$work/fails"
	(cd client && go test -tags enroltrace -c -o "$work/orgid.test" ./orgid/)
	"$work/orgid.test" -test.list '^TestPass' >"$work/tests"
	while read -r name; do
		mkdir -p "$work/unit/$name"
		(cd client/orgid && PASSTRACE=$work/unit/$name "$work/orgid.test" -test.run "^$name\$" -test.count 1 -test.timeout 10m >"$work/unit/$name.out" 2>&1) ||
			{ echo "$name: test failed"; tail -20 "$work/unit/$name.out"; echo x >>"$work/fails"; }
	done <"$work/tests"
	n=0
	pool_start "$work/pool"
	for f in "$work"/unit/*/*.ndjson; do
		[ -f "$f" ] || continue
		n=$((n + 1))
		pool check1 "$work/fails" trace "$f"
	done
	pool_end
	cat "$work"/unit/*/*.ndjson 2>/dev/null | grep -q '"ok":true' || { echo "traces: no admission recorded"; echo x >>"$work/fails"; }
	echo "verdicts: $(cat "$work"/unit/*/*.ndjson 2>/dev/null | sed -E 's/.*"ok":(true|false).*/\1/' | sort | uniq -c | tr -s ' ' | tr '\n' ' ')"
	echo "$n traces, $(wc -l <"$work/fails" | tr -d ' ') failed"
	fixtures || echo x >>"$work/fails"
	[ ! -s "$work/fails" ]
}

all() { run PassOn.cfg && run PassOnService.cfg && run PassOnRule.cfg && run PassOnThree.cfg && run PassOnRun.cfg && revokes run PassRevokes.cfg && vendor run PassVendor.cfg && vendor run PassVendorClaims.cfg && vendor run PassVendorInside.cfg; }

case ${1:-} in
check) all ;;
mutants) mutants && revokes mutants && vendor mutants ;;
witnesses) witnesses && revokes witnesses && vendor witnesses ;;
coverage) coverage && revokes coverage && vendor coverage ;;
fixtures) fixtures ;;
trace) trace "$2" ;;
traces) traces ;;
ci) all && for part in "" revokes vendor; do $part mutants && $part witnesses && $part coverage || exit 1; done && fixtures ;;
*) sed -n "4,20p" "$0" >&2; exit 2 ;;
esac

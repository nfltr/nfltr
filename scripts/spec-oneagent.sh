#!/bin/sh
# spec-oneagent.sh ci|check|coverage|live|mutants|witnesses: the TLA+ model of
# one nfltr agent per machine (spec/oneagent/README.md).
#   coverage  TLC -coverage 1 on OneAgent.cfg (lifecycle: crash, upgrade,
#             revoke) and OneAgentPool.cfg (pool: relay loss, direct paths,
#             2 bytes for ordering), every invariant; fails on an action
#             neither takes.
#   live      OneAgentLive.cfg: the liveness properties.
#   check     coverage and live.
#   mutants   each line of spec/oneagent/mutants.txt must be caught on its
#             config (an optional fourth field Name=Value sets a constant).
#   witnesses each Witness* must be violated (reachable) on its config.
#   ci        coverage, live, mutants, witnesses (make spec-oneagent-ci).
# No trace recorder yet: the agent has no code (design only); the first
# code change adds TraceOneAgent.tla and its recorder (README "Traces").
# TLC_WORKERS (default 2) caps TLC's threads. Java and tla2tools.jar come
# from scripts/fetch-tla.sh.
set -eu
cd "$(dirname "$0")/.."
tools=$(scripts/fetch-tla.sh)
java=$(echo "$tools" | sed -n 1p)
jar=$(echo "$tools" | sed -n 2p)
work=$(mktemp -d)
cicache=$PWD/scripts/cicache.sh
CICACHE_STAGE=$("$cicache" begin || true)
export CICACHE_STAGE
trap 'st=$?; "$cicache" end "$CICACHE_STAGE" $st || st=1; rm -rf "$work"; exit $st' EXIT
dir=spec/oneagent
props="NoStarvation AppExitReaps RevokeEnds"
# Witness<name> <config> it is reached on
wits="MovedClean OneAgentPool
DrainedClean OneAgent
CrashTold OneAgent
RevokedCut OneAgent
BulkBesideInt OneAgentPool
Reattached OneAgent
QuotaFull OneAgentPool"
tlc() {
	cfg_=$1
	shift
	(cd $dir && "$cicache" tlc -- "$java" -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers "${TLC_WORKERS:-2}" \
		-noGenerateSpecTE -deadlock -metadir "$work/states-$(basename "$cfg_")" -config "$cfg_" "$@" OneAgent.tla)
}
consts() { sed -n '/^CONSTANTS/,/^SPECIFICATION/p' "$dir/$1.cfg" | grep -v -e Mutant -e '^SPECIFICATION'; }
states() { grep 'distinct states found, 0 states left' "$1" | sed -n 1p | sed 's/.* generated, //; s/, 0 states left.*//'; }
coverage() {
	: >"$work/cov.all"
	for c in OneAgent OneAgentPool; do
		if ! tlc $c.cfg -coverage 1 >"$work/cov-$c.out" 2>&1; then
			tail -40 "$work/cov-$c.out"
			echo "$c.cfg: FAILED"
			return 1
		fi
		echo "$c.cfg: ok ($(states "$work/cov-$c.out"))"
		grep -E '^<[A-Za-z]+(\(.*\))? line' "$work/cov-$c.out" >>"$work/cov.all" || true
	done
	# an action is covered when either config takes it
	never=$(awk '{ n = $1; sub(/^</, "", n); sub(/\(.*/, "", n)
		# "<Action ...>: distinct:generated": taken when it generated a state
		# (Refuse only ever leads back to states already found)
		if ($0 ~ /:0$|: 0$/) z[n] = 1; else t[n] = 1 }
		END { for (k in z) if (!(k in t)) print k }' "$work/cov.all")
	if [ -n "$never" ]; then
		echo "coverage: never taken in either config: $never"
		return 1
	fi
}
live() {
	if ! tlc OneAgentLive.cfg >"$work/live.out" 2>&1; then
		sed -n '/^Error/,$p' "$work/live.out" | grep -v -e '^Progress' -e '^Implied' | sed -n 1,1500p
		echo "OneAgentLive.cfg: FAILED"
		return 1
	fi
	echo "OneAgentLive.cfg: ok ($(states "$work/live.out"))"
}
mutants() {
	: >"$work/fails"
	grep -v '^#' $dir/mutants.txt | while read -r m p c o; do
		[ -n "$m" ] || continue
		# symmetry only for invariants (TLC: unsound with liveness)
		case " $props " in *" $p "*) kind=PROPERTIES want="Temporal propert(y $p was|ies were) violated" sym="" ;; *) kind=INVARIANTS want="Invariant $p is violated" sym="SYMMETRY Symm
" ;; esac
		{ if [ -n "$o" ]; then consts "$c" | sed "s/^    ${o%%=*} = .*/    ${o%%=*} = ${o#*=}/"; else consts "$c"; fi; printf '    Mutant = "%s"\nSPECIFICATION Spec\n%s%s\n    %s\n' "$m" "$sym" "$kind" "$p"; } >"$work/X-$m-$p.cfg"
		tlc "$work/X-$m-$p.cfg" >"$work/x.out" 2>&1 || true
		if grep -E "^Error: $want" "$work/x.out" >/dev/null; then
			echo "$m: caught by $p on $c ($(grep -c '^State [0-9]*:' "$work/x.out") states deep)"
		else
			echo "$m: NOT caught by $p on $c"
			grep -E '^Error' "$work/x.out" | sed -n 1,3p || true
			echo x >>"$work/fails"
		fi
	done
	[ ! -s "$work/fails" ]
}
witnesses() {
	: >"$work/fails"
	echo "$wits" | while read -r p c; do
		{ consts "$c"; printf '    Mutant = "none"\nSPECIFICATION Spec\nSYMMETRY Symm\nINVARIANTS\n    Witness%s\n' "$p"; } >"$work/W-$p.cfg"
		tlc "$work/W-$p.cfg" >"$work/w.out" 2>&1 || true
		if grep "^Error: Invariant Witness$p is violated" "$work/w.out" >/dev/null; then
			echo "Witness$p: reached on $c"
		else
			echo "Witness$p: NOT reached on $c"
			grep -E '^Error' "$work/w.out" | sed -n 1,3p || true
			echo x >>"$work/fails"
		fi
	done
	[ ! -s "$work/fails" ]
}
case "${1:-ci}" in
check) coverage && live ;;
coverage) coverage ;;
live) live ;;
mutants) mutants ;;
witnesses) witnesses ;;
ci) coverage && live && mutants && witnesses ;;
*) echo "usage: $0 ci|check|coverage|live|mutants|witnesses" >&2; exit 2 ;;
esac

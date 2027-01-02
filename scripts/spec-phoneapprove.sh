#!/bin/sh
# spec-phoneapprove.sh ci|coverage|mutants|witnesses: the TLA+ model of
# approving grants from a phone (spec/phoneapprove/README.md).
#   coverage  TLC on each config (PhoneApprove: member path, removal, the
#             race; Issuer: a hostile issuer; Vendor: CheckCrossGrant and
#             groups; Swap: two open requests, enrolment; Qr: connect by QR)
#             with -coverage 1:
#             every invariant; fails on an action no config takes.
#   mutants   each line of spec/phoneapprove/mutants.txt must be caught.
#   witnesses each Witness* must be violated (reachable) in the config
#             spec/phoneapprove/witnesses.txt names.
#   ci        all three (make spec-phoneapprove-ci).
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
dir=spec/phoneapprove

tlc() {
	cfg_=$1
	shift
	(cd $dir && "$cicache" tlc -- "$java" -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers "${TLC_WORKERS:-2}" \
		-noGenerateSpecTE -deadlock -metadir "$work/states-$(basename "$cfg_")" -config "$cfg_" "$@" PhoneApprove.tla)
}

cfgs='PhoneApprove Issuer Vendor Swap Qr'

# consts <cfg>: that config's constants but Mutant.
consts() { sed -n '/^CONSTANTS/,/^SPECIFICATION/p' "$dir/$1.cfg" | grep -v -e Mutant -e '^SPECIFICATION'; }

coverage() {
	: >"$work/acts"
	for c in $cfgs; do
		if ! tlc "$c.cfg" -coverage 1 >"$work/cov-$c.out" 2>&1; then
			tail -40 "$work/cov-$c.out"
			echo "$c.cfg: FAILED"
			return 1
		fi
		echo "$c.cfg: ok ($(grep -m1 'distinct states found, 0 states left' "$work/cov-$c.out" | sed 's/.* generated, //; s/, 0 states left.*//'))"
		grep -E '^<[A-Za-z]+(\(.*\))? line.*>: [0-9]+(:[0-9]+)?$' "$work/cov-$c.out" | sed -E 's/>: ([0-9]+).*/>|\1/' >>"$work/acts"
	done
	never=$(awk -F'|' '{ n[$1] += $2 } END { for (a in n) if (n[a] == 0) print a }' "$work/acts")
	if [ -n "$never" ]; then
		echo "coverage: no config takes $never"
		return 1
	fi
}

mutants() {
	: >"$work/fails"
	grep -v '^#' $dir/mutants.txt | while read -r m p c; do
		[ -n "$m" ] || continue
		{ consts "$c"; printf '    Mutant = "%s"\nSPECIFICATION Spec\nINVARIANTS\n    TypeOK\n    %s\n' "$m" "$p"; } >"$work/X-$m-$p.cfg"
		tlc "$work/X-$m-$p.cfg" >"$work/x.out" 2>&1 || true
		if grep -q "^Error: Invariant $p is violated" "$work/x.out"; then
			echo "$m: caught by $p in $c ($(grep -c '^State [0-9]*:' "$work/x.out") states deep)"
		else
			echo "$m: NOT caught by $p in $c"
			grep -m3 -E '^Error' "$work/x.out" || true
			echo x >>"$work/fails"
		fi
	done
	[ ! -s "$work/fails" ]
}

witnesses() {
	: >"$work/fails"
	for p in $(sed -n 's/^\(Witness[A-Za-z]*\) ==.*/\1/p' $dir/PhoneApprove.tla); do
		c=$(awk -v w="$p" '$1 == w { print $2 }' $dir/witnesses.txt)
		if [ -z "$c" ]; then
			echo "$p: no config in witnesses.txt"
			echo x >>"$work/fails"
			continue
		fi
		{ consts "$c"; printf '    Mutant = "none"\nSPECIFICATION Spec\nINVARIANTS\n    %s\n' "$p"; } >"$work/W-$p.cfg"
		tlc "$work/W-$p.cfg" >"$work/w.out" 2>&1 || true
		if grep -q "^Error: Invariant $p is violated" "$work/w.out"; then
			echo "$p: reached in $c"
		else
			echo "$p: NOT reached in $c"
			grep -m3 -E '^Error' "$work/w.out" || true
			echo x >>"$work/fails"
		fi
	done
	[ ! -s "$work/fails" ]
}

case "${1:-ci}" in
coverage) coverage ;;
mutants) mutants ;;
witnesses) witnesses ;;
ci) coverage && mutants && witnesses ;;
*) echo "usage: $0 ci|coverage|mutants|witnesses" >&2; exit 2 ;;
esac

#!/bin/sh
# spec-identity.sh ci|check|mutants|witnesses|coverage: the TLA+ misuse model
# of the nfltr identity/config lifecycle (spec/identity/README.md).
#   check     TLC on spec/identity/Identity.cfg: every invariant.
#   coverage  check with -coverage 1; fails on an action never taken.
#   mutants   each line of spec/identity/mutants.txt must be caught (an
#             optional third field Name=Value sets that constant for it).
#   witnesses each Witness<Invariant> must be violated (reachable).
#   fixtures  each spec/identity/traces/<Invariant>-*.ndjson is rejected by
#             <Invariant> of TraceIdentity.tla.
#   keep      Keep.tla (the installed service keeps every credential):
#             Keep.cfg with -coverage 1, KeepLive.cfg (liveness), each line
#             of spec/identity/keep-mutants.txt caught, each Witness* of
#             Keep.tla violated.
#   signout   SignOut.tla (the organisation's own computer signs out and in
#             again): the same of SignOut.cfg, SignOutLive.cfg,
#             signout-mutants.txt and its witnesses.
#   ci        coverage, mutants, witnesses, fixtures, keep, signout (make spec-identity-ci).
#   traces    the machinecli, statuscli, config and fleetcli tests built -tags
#             identitytrace, every trace checked by TraceIdentity.tla, then
#             the fixtures (make spec-identity-traces).
#   trace F   one recorded trace file.
# TLC_WORKERS (default 2) caps TLC's threads. Java and tla2tools.jar come
# from scripts/fetch-tla.sh.
set -eu
cd "$(dirname "$0")/.."
tools=$(scripts/fetch-tla.sh)
java=$(echo "$tools" | sed -n 1p)
jar=$(echo "$tools" | sed -n 2p)
cm=$(echo "$tools" | sed -n 3p)
work=$(mktemp -d)
cicache=$PWD/scripts/cicache.sh
CICACHE_STAGE=$("$cicache" begin || true)
export CICACHE_STAGE
trap 'st=$?; "$cicache" end "$CICACHE_STAGE" $st || st=1; rm -rf "$work"; exit $st' EXIT
dir=spec/identity
invs="OkIsTheConfigsIdentity RefusalNamesTheFix ConfigChangesOnlyByTheUser OperatorRemains ReplaceIsAnnounced CopyIsNoticed LogoutLeavesTheOriginal"

tlc() {
	cfg_=$1
	shift
	(cd $dir && "$cicache" tlc -- "$java" -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers "${TLC_WORKERS:-2}" \
		-noGenerateSpecTE -deadlock -metadir "$work/states-$(basename "$cfg_")" -config "$cfg_" "$@" "${SPEC_MODULE:-Identity}.tla")
}

consts() { sed -n '/^CONSTANTS/,/^SPECIFICATION/p' $dir/Identity.cfg | grep -v -e Mutant -e '^SPECIFICATION'; }

coverage() {
	if ! tlc Identity.cfg -coverage 1000 >"$work/cov.out" 2>&1; then
		tail -40 "$work/cov.out"
		echo "Identity.cfg: FAILED"
		return 1
	fi
	echo "Identity.cfg: ok ($(grep -m1 'distinct states found, 0 states left' "$work/cov.out" | sed 's/.* generated, //; s/, 0 states left.*//'))"
	if grep -E '^<[A-Za-z]+(\(.*\))? line' "$work/cov.out" | grep -qE ': 0:|: 0$'; then
		grep -E '^<[A-Za-z]+(\(.*\))? line' "$work/cov.out"
		echo "coverage: an action is never taken"
		return 1
	fi
}

mutants() {
	: >"$work/fails"
	grep -v '^#' $dir/mutants.txt | while read -r m p o; do
		[ -n "$m" ] || continue
		# o (optional) Name=Value replaces that constant: a mutant that needs a larger model.
		{ if [ -n "$o" ]; then consts | sed "s/^    ${o%%=*} = .*/    ${o%%=*} = ${o#*=}/"; else consts; fi; printf '    Mutant = "%s"\nSPECIFICATION Spec\nINVARIANTS\n    TypeOK\n    %s\n' "$m" "$p"; } >"$work/X-$m-$p.cfg"
		tlc "$work/X-$m-$p.cfg" >"$work/x.out" 2>&1 || true
		if grep -q "^Error: Invariant $p is violated" "$work/x.out"; then
			echo "$m: caught by $p ($(grep -c '^State [0-9]*:' "$work/x.out") states deep)"
		else
			echo "$m: NOT caught by $p"
			grep -m3 -E '^Error' "$work/x.out" || true
			echo x >>"$work/fails"
		fi
	done
	[ ! -s "$work/fails" ]
}

witnesses() {
	: >"$work/fails"
	for p in $invs RevokedProcess Logout LogoutLastOperator; do
		{ consts; printf '    Mutant = "none"\nSPECIFICATION Spec\nINVARIANTS\n    Witness%s\n' "$p"; } >"$work/W-$p.cfg"
		tlc "$work/W-$p.cfg" >"$work/w.out" 2>&1 || true
		if grep -q "^Error: Invariant Witness$p is violated" "$work/w.out"; then
			echo "Witness$p: reached"
		else
			echo "Witness$p: NOT reached"
			grep -m3 -E '^Error' "$work/w.out" || true
			echo x >>"$work/fails"
		fi
	done
	[ ! -s "$work/fails" ]
}

# trace F: accepted when every line was read with no violation.
trace() {
	t=$work/$(basename "$1")
	cat "$1" >"$t"
	[ -s "$t" ] || { echo "$1: no lines"; return 0; }
	printf 'CONSTANTS\n    TraceFile = "%s"\nINIT Init\nNEXT Next\nINVARIANTS\n    OkIsTheConfigsIdentity\n    CopyIsNoticed\n    RefusalNamesTheFix\n    LogoutLeavesTheOriginal\n    Conforms\n    TraceDone\n' "$t" >"$t.cfg"
	(cd $dir && "$java" -cp "$jar:$cm" tlc2.TLC -workers 1 -noGenerateSpecTE -deadlock \
		-metadir "$t.states" -config "$t.cfg" TraceIdentity.tla) >"$t.out" 2>&1 || true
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
		if trace "$f" >"$work/m.out"; then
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

traces() {
	: >"$work/fails"
	for pkg in machinecli statuscli config fleetcli; do
		mkdir -p "$work/unit/$pkg"
		IDENTITYTRACE=$work/unit/$pkg go test -mod vendor -tags identitytrace -count 1 ./cmd/nfltr/internal/$pkg/ >"$work/unit/$pkg.out" 2>&1 ||
			{ echo "$pkg: tests failed"; tail -20 "$work/unit/$pkg.out"; echo x >>"$work/fails"; }
	done
	n=0
	for f in "$work"/unit/*/*.ndjson; do
		[ -f "$f" ] || continue
		n=$((n + 1))
		trace "$f" >"$work/t.out" || { cat "$work/t.out"; echo x >>"$work/fails"; }
	done
	evs=$(cat "$work"/unit/*/*.ndjson 2>/dev/null | sed -E 's/.*"ev":"([a-z]+)".*/\1/' | sort | uniq -c | tr -s ' ' | tr '\n' ' ')
	echo "events: $evs"
	for ev in enrol logout refuse replace verdict; do
		echo "$evs" | grep -q " $ev" || { echo "coverage: no test takes $ev"; echo x >>"$work/fails"; }
	done
	echo "$n traces, $(wc -l <"$work/fails" | tr -d ' ') failed"
	fixtures || echo x >>"$work/fails"
	[ ! -s "$work/fails" ]
}

# keep: Keep.tla's coverage, liveness, mutants and witnesses.
keep() {
	export SPEC_MODULE=Keep
	: >"$work/kfails"
	if tlc Keep.cfg -coverage 1000 >"$work/k.out" 2>&1 && ! grep -E '^<[A-Za-z]+(\(.*\))? line' "$work/k.out" | grep -qE ': 0:|: 0$'; then
		echo "Keep.cfg: ok ($(grep -m1 'distinct states found, 0 states left' "$work/k.out" | sed 's/.* generated, //; s/, 0 states left.*//'))"
	else
		tail -40 "$work/k.out"
		echo "Keep.cfg: FAILED (or an action is never taken)"
		echo x >>"$work/kfails"
	fi
	if tlc KeepLive.cfg >"$work/kl.out" 2>&1; then echo "KeepLive.cfg: ok"; else tail -30 "$work/kl.out"; echo "KeepLive.cfg: FAILED"; echo x >>"$work/kfails"; fi
	kconsts() { sed -n '/^CONSTANTS/,/^SPECIFICATION/p' $dir/Keep.cfg | grep -v -e Mutant -e '^SPECIFICATION'; }
	grep -v '^#' $dir/keep-mutants.txt | while read -r m p; do
		[ -n "$m" ] || continue
		case $p in
		Renews | ServiceReturns) sec="SPECIFICATION LiveSpec\nPROPERTIES" what="Temporal property $p was violated" ;;
		*) sec="SPECIFICATION Spec\nINVARIANTS\n    TypeOK" what="Invariant $p is violated" ;;
		esac
		{ kconsts; printf '    Mutant = "%s"\n'"$sec"'\n    %s\n' "$m" "$p"; } >"$work/K-$m-$p.cfg"
		tlc "$work/K-$m-$p.cfg" >"$work/kx.out" 2>&1 || true
		if grep -q "^Error: $what" "$work/kx.out"; then
			echo "$m: caught by $p"
		else
			echo "$m: NOT caught by $p"
			grep -m3 -E '^Error' "$work/kx.out" || true
			echo x >>"$work/kfails"
		fi
	done
	for p in Kept Retried IssuerBack Updated Uninstalled; do
		{ kconsts; printf '    Mutant = "none"\nSPECIFICATION Spec\nINVARIANTS\n    Witness%s\n' "$p"; } >"$work/KW-$p.cfg"
		tlc "$work/KW-$p.cfg" >"$work/kw.out" 2>&1 || true
		if grep -q "^Error: Invariant Witness$p is violated" "$work/kw.out"; then echo "Witness$p: reached"; else echo "Witness$p: NOT reached"; echo x >>"$work/kfails"; fi
	done
	unset SPEC_MODULE
	[ ! -s "$work/kfails" ]
}

# signout: SignOut.tla's coverage, liveness, mutants and witnesses. Make is a
# mutant's action: no coverage of it is asked.
signout() {
	export SPEC_MODULE=SignOut
	: >"$work/sfails"
	if tlc SignOut.cfg -coverage 1000 >"$work/s.out" 2>&1 && ! grep -E '^<[A-Za-z]+(\(.*\))? line' "$work/s.out" | grep -v '^<Make' | grep -q ': 0:0$'; then
		echo "SignOut.cfg: ok ($(grep -m1 'distinct states found, 0 states left' "$work/s.out" | sed 's/.* generated, //; s/, 0 states left.*//'))"
	else
		tail -60 "$work/s.out"
		echo "SignOut.cfg: FAILED (or an action is never taken)"
		echo x >>"$work/sfails"
	fi
	if tlc SignOutLive.cfg >"$work/sl.out" 2>&1; then echo "SignOutLive.cfg: ok"; else tail -60 "$work/sl.out"; echo "SignOutLive.cfg: FAILED"; echo x >>"$work/sfails"; fi
	grep -v '^#' $dir/signout-mutants.txt | while read -r m p; do
		cfg=SignOut what="Invariant $p is violated"
		[ "$p" != GetsInAgain ] || { cfg=SignOutLive; what="Temporal propert.* violated"; }
		sed "s/Mutant = .*/Mutant = \"$m\"/" "$dir/$cfg.cfg" | sed "/^INVARIANTS/,\$d" >"$work/S-$m.cfg"
		[ $cfg = SignOutLive ] || printf 'INVARIANTS\n    TypeOK\n    %s\n' "$p" >>"$work/S-$m.cfg"
		tlc "$work/S-$m.cfg" >"$work/sx.out" 2>&1 || true
		if grep -q "^Error: $what" "$work/sx.out"; then
			echo "$m: caught by $p"
		else
			echo "$m: NOT caught by $p"
			grep -m3 -E '^Error' "$work/sx.out" || true
			echo x >>"$work/sfails"
		fi
	done
	for p in Silent Resumed CutLogout SomebodyElse; do
		{ sed '/^INVARIANTS/,$d' $dir/SignOut.cfg; printf 'INVARIANTS\n    Witness%s\n' "$p"; } >"$work/SW-$p.cfg"
		tlc "$work/SW-$p.cfg" >"$work/sw.out" 2>&1 || true
		if grep -q "^Error: Invariant Witness$p is violated" "$work/sw.out"; then echo "Witness$p: reached"; else echo "Witness$p: NOT reached"; echo x >>"$work/sfails"; fi
	done
	unset SPEC_MODULE
	[ ! -s "$work/sfails" ]
}

case ${1:-} in
check) tlc Identity.cfg ;;
coverage) coverage ;;
mutants) mutants ;;
witnesses) witnesses ;;
ci) coverage && mutants && witnesses && fixtures && keep && signout ;;
keep) keep ;;
signout) signout ;;
fixtures) fixtures ;;
traces) traces ;;
trace) trace "$2" ;;
*) sed -n '2,15p' "$0" >&2; exit 2 ;;
esac

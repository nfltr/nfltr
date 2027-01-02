#!/bin/sh
# traces.sh: the xfer tests under -tags sendtrace write their receivers'
# steps (xfer/trace_on.go); each trace is checked against its model with
# TLC (TraceCommit.tla, TraceResume.tla, TraceStripe.tla: accepted when a behaviour takes
# every line), the actions no accepted trace takes are listed (test gaps),
# and every fixture in spec/traces/ named mutant-* must be rejected
# (spec/README.md "Traces"). java and tla2tools.jar from $TLA_JAVA and
# $TLA_JAR (make spec-traces fetches them). A TLC run over TRACE_LIMIT
# seconds (120) is stopped and fails, named: no trace takes 20.
set -eu
cd "$(dirname "$0")"
java=${TLA_JAVA:-java} jar=${TLA_JAR:?set TLA_JAR to tla2tools.jar (1.8.0)} limit=${TRACE_LIMIT:-120}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/t"
(cd ../xfer && SENDTRACE=$tmp/t go test -tags sendtrace -count=1 .) >"$tmp/test.out" 2>&1 || { cat "$tmp/test.out"; exit 1; }
# The computer that keeps files for a phone, and the phone's side of it, are
# nfltr's (cmd/nfltr/internal/inboxd, -tags buffertrace; TracePhoneBuffer.tla).
inboxd=../../cmd/nfltr/internal/inboxd
if [ -d "$inboxd" ]; then
	(cd "$inboxd" && BUFFERTRACE=$tmp/t go test -tags buffertrace -count=1 .) >"$tmp/test.out" 2>&1 || { cat "$tmp/test.out"; exit 1; }
fi

# check FILE: TLC on FILE with the model its name says; FILE.out.
check() {
	case $1 in *-commit.ndjson) m=TraceCommit ;; *-stripe.ndjson | *-s[0-9]*.ndjson) m=TraceStripe ;; *-phonebuffer.ndjson) m=TracePhoneBuffer ;; *) m=TraceResume ;; esac
	d=$tmp/w/$(basename "$1")
	mkdir -p "$d"
	sed "1s|^|CONSTANT TraceFile = \"$1\"\n|" "$m.cfg" >"$d/t.cfg"
	rc=0
	# The first compiler tier alone: these runs end before the second pays (60 % less CPU).
	# perl: macOS has no timeout(1)
	perl -e 'alarm shift; exec @ARGV' "$limit" "$java" -XX:+UseSerialGC -XX:TieredStopAtLevel=1 -Xss4m -cp "$jar" tlc2.TLC -workers 1 -cleanup -noGenerateSpecTE -metadir "$d" -coverage 1 -config "$d/t.cfg" "$m.tla" >"$1.out" 2>&1 || rc=$?
	if [ $rc -eq 142 ]; then # SIGALRM
		echo "Error: TLC was still running after $limit s (TRACE_LIMIT)" >>"$1.out"
		return 1
	fi
	grep -q 'Invariant TraceNotDone is violated' "$1.out"
}

# TRACE_JOBS (4) checks at once: each takes a token from fd 9 and puts it
# back when it ends, so the next starts when any one ends.
mkfifo "$tmp/tokens"
exec 9<>"$tmp/tokens"
i=0
while [ $i -lt "${TRACE_JOBS:-4}" ]; do echo >&9; i=$((i + 1)); done

fail=0 n=0
for f in "$tmp"/t/*.ndjson; do
	n=$((n + 1))
	read -r _ <&9
	(if check "$f"; then touch "$f.ok"; fi; echo >&9) &
done
wait
for f in "$tmp"/t/*.ndjson; do
	if [ -f "$f.ok" ]; then cat "$f.out" >>"$tmp/cov"; else
		echo "REJECTED $(basename "$f")"; grep -E '^Error|^/\\ l = ' "$f.out" | tail -3
		[ -z "${TRACE_KEEP:-}" ] || cp "$f" "$f.out" "$TRACE_KEEP/"
		fail=1
	fi
done
echo "$n traces checked"
# Spec actions no accepted trace takes: the behaviour TLC prints for an
# accepted trace (TraceNotDone violated) is the one that took every line.
for a in TOpen TSend TBad TFinish TCut TServed HRot HCrash HChange TraceCommit:TOpen TBusy TTaken TWrite TVerify \
	TraceCommit:TCut TBegin TBeginRefused TRename TGone TRenameRefused TStop TraceCommit:TFinish TSettle TTake TExpire HForeign HReplace HTake \
	TraceStripe:TStart TRestart TraceStripe:TOpen TSplit TraceStripe:TSend TraceStripe:TBad TraceStripe:TCut TClose TraceStripe:TFinish HDial HCorrupt HDie TraceStripe:HCrash \
	TracePhoneBuffer:TPut TracePhoneBuffer:TSync TracePhoneBuffer:TDrop TracePhoneBuffer:TSay TracePhoneBuffer:TEnd TracePhoneBuffer:TExpire TracePhoneBuffer:TRemove \
	TracePhoneBuffer:TFetch TracePhoneBuffer:TWhole TracePhoneBuffer:TLand TracePhoneBuffer:TForget TracePhoneBuffer:TSign \
	TracePhoneBuffer:TConfirm TracePhoneBuffer:TCopyLost TracePhoneBuffer:TCopySync TracePhoneBuffer:TSwap \
	TracePhoneBuffer:TAnswerWaits TracePhoneBuffer:TAnswerFetched TracePhoneBuffer:TAnswerGone TracePhoneBuffer:TDone TracePhoneBuffer:TOver TracePhoneBuffer:TShed; do
	case $a in TraceCommit:*) mod=TraceCommit a=${a#*:} ;; TraceStripe:*) mod=TraceStripe a=${a#*:} ;; TracePhoneBuffer:*) mod=TracePhoneBuffer a=${a#*:} ;; TStart | TRestart | TSplit | TClose | HDial | HCorrupt | HDie) mod=TraceStripe ;; TBusy | TTaken | TWrite | TVerify | TBegin* | TRename* | TGone | TStop | TSettle | TTake | TExpire | HForeign | HReplace | HTake) mod=TraceCommit ;; *) mod=TraceResume ;; esac

	grep -qE "^State [0-9]+: <$a line .* of module $mod>" "$tmp/cov" || echo "test gap: no trace takes $mod $a"
	[ -z "${TRACE_WHO:-}" ] || grep -lE "^State [0-9]+: <$a line .* of module $mod>" "$tmp"/t/*.out | sed "s|^|  $mod $a: |"
done
# A fixture is rejected when TLC finished without a behaviour taking every
# line (or one broke an invariant), never by an error of TLC's own.
n=0
for f in traces/mutant-*.ndjson; do
	n=$((n + 1))
	read -r _ <&9
	(check "$PWD/$f" || touch "$tmp/$(basename "$f").no"; echo >&9) &
done
wait
for f in traces/mutant-*.ndjson; do
	if [ -f "$tmp/$(basename "$f").no" ] && grep -E -q 'No error has been found|Invariant [A-Za-z]+ is violated' "$f.out"; then
		echo "ok   $f rejected ($(grep -E -o 'No error has been found|Invariant [A-Za-z]+ is violated' "$f.out" | head -1))"
	else echo "FAIL $f accepted or not checked"; cat "$f.out"; fail=1; fi
	rm -f "$f.out"
done
exit $fail

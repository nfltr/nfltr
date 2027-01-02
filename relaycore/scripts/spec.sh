#!/bin/sh
# Copyright 2026 nfltr
# SPDX-License-Identifier: Apache-2.0

# spec.sh actions|check|nightly|liveness|mutants|simulate|traces|dptraces|repeat|walks|trace F: the TLA+ models of
# spec/ (spec/README.md).
#   actions   every model step in spec/README.md's action tables (and every
#             row a step), every event a trace module takes recorded by Go.
#   check     actions, then TLC on spec/AgentLink.cfg (Refines left out),
#             AgentLinkIface.cfg (Refines on fewer bytes), spec/Handoff.cfg,
#             spec/Move.cfg, spec/Presence.cfg, spec/Directory.cfg and
#             DirectoryHeal.cfg, spec/NF1Claim.cfg, spec/NF1Anon.cfg, spec/ParkedAddr.cfg, spec/NF1Cap.cfg, spec/PlusPass.cfg, PlusPassIssue.cfg, PlusPassLease.cfg, PlusPassCarry.cfg, PlusLend.cfg, PlusLedger.cfg, spec/WireVersion.cfg, spec/RelayBudget.cfg, spec/AppPool.cfg, spec/AppPoolOff.cfg, spec/RelayList.cfg, spec/RelayPlans.cfg, spec/Knock.cfg, spec/ReplacedDrain.cfg, spec/CodeJoin.cfg (and CodeJoinLive.cfg: liveness), spec/ClaimCarrier.cfg, spec/Failover.cfg and FailoverShare.cfg, spec/Takeover.cfg, spec/AgentReplace.cfg, spec/HTTPPool.cfg, spec/SharePark.cfg, ShareParkCut.cfg, ShareParkCap.cfg, ShareParkRelay.cfg, ShareParkOpen.cfg, ShareParkOpenCut.cfg, ShareParkOpenCap.cfg, ShareParkOpenTwice.cfg (and ShareParkLive.cfg: liveness), spec/AnonChain/*.cfg: invariants; spec/AgentLinkWrite.cfg:
#             WriteReturns (CI); the data path's liveness: spec/TakeoverLive.cfg,
#             AnonShareLive.cfg, CarrierDrainLive.cfg, CarrierResumeLive.cfg and
#             WireVersionLive.cfg; the TLC bounds table (scripts/spec-bounds.sh check).
#   nightly   TLC on spec/AgentLink.cfg with Refines and AgentLinkLarge.cfg:
#             AgentLink's invariants at larger sizes; spec/PresenceLarge.cfg:
#             Presence's with a crash; spec/NF1AnonLarge.cfg and NF1CapLarge.cfg: two sessions; spec/ParkedAddrHome.cfg: two addresses a network;
#             spec/ShareParkTwice.cfg, ShareParkLarge.cfg, ShareParkOpenRelay.cfg, ShareParkRelayLive.cfg
#             (nightly, weekly).
#   mutants   each Mutant must be caught, and each documented race found
#             (spec/README.md "Findings") (CI).
#   liveness  TLC on spec/AgentLinkLive.cfg, AgentLinkBreak.cfg,
#             HandoffLive.cfg, MoveLive.cfg, PresenceLive.cfg and
#             FailoverLive.cfg, NF1AnonLive.cfg, NF1CapLive.cfg, TakeoverLive.cfg and
#             AgentReplaceLive.cfg (weekly).
#   simulate  random walks on two sessions with larger sizes (weekly).
#   traces    the core/session tests in TRACE_TESTS run with -tags
#             relaytrace; each stream's trace checked against spec/Trace.tla,
#             each move's (move-*.ndjson) against spec/TraceMove.tla, each
#             agent's agent-link handoff (handoff-*.ndjson) against
#             spec/TraceHandoff.tla, the agent's side of it
#             (hagent-*.ndjson, relay client/agent's recorder, also from
#             relay client/agent's own tests in CLIENT_TESTS) against
#             spec/TraceHandoffAgent.tla, each deployment's presence
#             (presence-*.ndjson) against spec/TracePresence.tla, each
#             agent ID's ConnectHTTP takeovers (takeover-*.ndjson,
#             TAKEOVER_TESTS and every other ConnectHTTP of the run)
#             against spec/TraceTakeover.tla, each
#             agent-to-agent call's credit (callcredit-*.ndjson, relay
#             client/rpcclient's recorder, TestInternalAgentRouting_*)
#             against relay's spec/TraceCallCredit.tla (../relay), each
#             call's lifecycle (calllifecycle-*.ndjson, the same recorder)
#             against relay's spec/TraceCallLifecycle.tla; with
#             COVERAGE=1 the steps no trace took (weekly).
#   cjtraces  the core/anonshare code-placement tests run with -tags
#             relaytrace, each relay's opens and joins (codejoin-*.ndjson)
#             against spec/TraceCodeJoin.tla, every
#             spec/testdata/reject-codejoin-*.ndjson rejected, and Go mutant
#             spend-on-mismatch's traces rejected (CI).
#   dptraces  the datapath tests of traces (TRACE_TESTS) once, each frame
#             stream's trace against spec/Trace.tla, and every AgentLink
#             spec/testdata/reject-*.ndjson rejected (CI).
#   repeat    the datapath tests of traces (TRACE_TESTS) COUNT (10) times,
#             each frame stream's trace against spec/Trace.tla, a rejected
#             one printed whole (make spec-traces-repeat COUNT=n).
#   walks     random walks of spec/Directory.cfg into
#             spec/testdata/directory-walks.ndjson (core/directory
#             TestDirectoryModelWalks replays them against the store).
#   trace F   one recorded trace (its kind by its name).
# TLC_WORKERS (default 4) caps TLC's threads; COVERAGE=1 adds -coverage 1;
# MUTANTS=<regex> narrows mutants to those whose "CFG NAME" it matches;
# MUTANTS_PART=i/n runs every n-th of them from the i-th (CI's jobs).
# Java and tla2tools.jar come from scripts/fetch-tla.sh.
set -eu
cd "$(dirname "$0")/.."
# The frame streams' datapath tests whose traces spec/Trace.tla checks (traces, repeat).
datapath_tests='^(TestTCPTunnelConcurrentSessionsIntact|TestTCPTunnelHalfClose|TestTCPTunnelCloseAfterDataDeliversEverything|TestTCPTunnelStreamLossCutsSessions|TestTCPTunnelStuckTargetDoesNotStallOtherSessions|TestAgentMoves.*|TestAgentThatDoesNotMoveIsLetGo|TestDrainBoundEndsOnceRoutingStopped|TestMoveAskedAtDrainStart|TestRebalance.*|TestConnectWhileTheMovedSessionStillEndsIsUnavailable|TestConnectTCPOfAMovingAgentStaysWhileDraining|TestMovedAgentsTCPStreamTakesNoNewSessions|TestTCPTunnelClientResetResetsTargetEndToEnd|TestTraceWriteAfterFinishIsLeftOut|TestTraceGiveUpOfMuteAgent)$'
tools=$(scripts/fetch-tla.sh)
java=$(echo "$tools" | sed -n 1p)
jar=$(echo "$tools" | sed -n 2p)
work=$(mktemp -d)
# TLC runs go through scripts/cicache.sh: a pass is kept at once, the rest when this script passes.
cicache=$PWD/scripts/cicache.sh
[ -x "$cicache" ] || { echo "spec.sh: $cicache missing or not executable" >&2; exit 2; }
CICACHE_STAGE=$("$cicache" begin || true)
export CICACHE_STAGE
trap 'st=$?; "$cicache" end "$CICACHE_STAGE" $st || st=1; rm -rf "$work"; exit $st' EXIT

# tlc CFG MODULE [args]: TLC in spec/, its state files in $META (default $work/states).
tlc() {
	c=$1 mod=$2
	shift 2
	cov=
	[ -z "${COVERAGE:-}" ] || cov="-coverage 1"
	(cd spec && "$cicache" tlc -- "$java" -XX:+UseParallelGC -DTLA-Library="$linkspec" -cp "$jar" tlc2.TLC -workers "${TLC_WORKERS:-4}" $cov \
		-deadlock -noGenerateSpecTE -metadir "${META:-$work/states}" -config "$c" "$@" "$mod")
}

# run CFG MODULE [args]: TLC must pass. CHECK_PART=i/n runs every n-th
# configuration, from the i-th: n jobs, one for each i, run them all.
ran=0 check_i=1 check_n=1
case ${CHECK_PART:-1/1} in
[1-9]/[1-9]) check_i=${CHECK_PART:-1/1} check_n=${check_i#*/} check_i=${check_i%/*} ;;
*) check_i=9 check_n=0 ;;
esac
[ "$check_i" -le "$check_n" ] || { echo "spec.sh: CHECK_PART=$CHECK_PART: want i/n, 1 <= i <= n <= 9" >&2; exit 2; }
run() {
	ran=$((ran + 1))
	[ $((ran % check_n)) -eq $((check_i % check_n)) ] || return 0
	echo "== $1"
	st=0
	tlc "$@" >"$work/check.out" 2>&1 || st=$?
	grep -E '^[0-9]+ states generated|depth of|Finished in|Error|violated' "$work/check.out" || true
	[ -z "${COVERAGE:-}" ] || grep -E '^<[A-Za-z]+.*>: 0:0$' "$work/check.out" | sed 's/^/never taken: /' || true
	if [ $st != 0 ]; then
		tail -60 "$work/check.out"
		exit $st
	fi
}

# expect CFG MODULE NAME SED...: TLC on CFG edited by the sed expressions
# must report an invariant or property violation.
fail=0
part_i=1 part_n=1 mutant=0
case ${MUTANTS_PART:-1/1} in
[1-9]/[1-9]) part_i=${MUTANTS_PART:-1/1} part_n=${part_i#*/} part_i=${part_i%/*} ;;
*) part_i=9 part_n=0 ;;
esac
[ "$part_i" -le "$part_n" ] || { echo "spec.sh: MUTANTS_PART=$MUTANTS_PART: want i/n, 1 <= i <= n <= 9" >&2; exit 2; }
# mine: the next mutant, in list order, is this part's.
mine() {
	mutant=$((mutant + 1))
	[ $((mutant % part_n)) -eq $((part_i % part_n)) ]
}
expect() {
	c=$1 mod=$2 name=$3
	shift 3
	# MUTANTS=<regex> runs only the mutants whose "CFG NAME" it matches.
	[ -z "${MUTANTS:-}" ] || echo "$c $name" | grep -qE "$MUTANTS" || return 0
	mine || return 0
	# A mutant's own invariant must catch it: Refines only for interface:*.
	case $name in
	interface:*) sed "$@" "spec/$c" >"$work/Mutant.cfg" ;;
	*) sed "$@" "spec/$c" | sed '/^PROPERTY Refines/d' >"$work/Mutant.cfg" ;;
	esac
	if tlc "$work/Mutant.cfg" "$mod" >"$work/m.out" 2>&1; then
		echo "$name: not caught"
		fail=1
	elif grep -qE '^Error: (Invariant .* is violated|Temporal propert.* (was|were) violated|Action property .* is violated)' "$work/m.out"; then
		echo "$name: caught: $(grep -m1 -E '^Error: (Invariant|Temporal|Action)' "$work/m.out" | sed 's/^Error: //') ($(grep -c '^State [0-9]*:' "$work/m.out") states deep, $(grep -E '^[0-9]+ states generated' "$work/m.out" | cut -d' ' -f1) states)"
	else
		echo "$name: TLC failed:"
		tail -20 "$work/m.out"
		fail=1
	fi
}

# trace FILE: TLC on one recorded trace (spec/Trace.tla); 0 when accepted.
# Every stream acks half closes and reports ends delivered (the relay
# refuses one that does not ask for both): EndAck and EndDone always.
trace() {
	cfg=$work/$(basename "$1").cfg
	cat >"$cfg" <<CFG
CONSTANTS
    TraceFile = "$1"
    Sess <- TraceSess
    Win <- TraceWin
    Chunk = 0
    MaxBytes = 2000000000
    Credit = TRUE
    InProc = {}
    CanBreak = TRUE
    Fair = ""
    Aborts = TRUE
    EndAck = TRUE
    EndDone = TRUE
    OutCap = 1000000
    RelayAbort = TRUE
    Silent = {}
    AckWait = TRUE
    AckCap = 1024
    Mutant = "none"
INIT TraceInit
NEXT TraceNext
INVARIANTS
    NoProtocolError
    CreditBounds
    BufferBound
    Conservation
    NoHOL
    TypedEnd
    TraceNotDone
CFG
	META=$work/states-$(basename "$1") tlc "$cfg" Trace.tla >"$1.out" 2>&1 || true
	grep -q '^Error: Invariant TraceNotDone is violated' "$1.out"
}

# LinkSession.tla is link's (spec/README.md "The link session interface"):
# TLC reads it from the required link module, so a link spec change never
# leaves a stale copy here. go list -m names no Dir for a module not yet
# downloaded (a fresh CI machine), so download it first.
go mod download github.com/nfltr/link # relay/client is in the tree (stack)
linkspec=$(go list -m -f '{{.Dir}}' github.com/nfltr/link)/spec
[ -f "$linkspec/LinkSession.tla" ] || { echo "spec.sh: no LinkSession.tla in $linkspec (link >= v0.12.2 required)" >&2; exit 1; }

# htrace FILE: TLC on one recorded Handoff trace (spec/TraceHandoff.tla); 0 when accepted.
htrace() {
	cfg=$work/$(basename "$1").cfg
	cat >"$cfg" <<CFG
CONSTANTS
    TraceFile = "$1"
    Sess <- TraceSess
    MaxGen <- TraceMaxGen
    Mutant = "none"
    NetMoves = 0
INIT TraceInit
NEXT TraceNext
INVARIANTS
    PlacedOnLive
    NoOrphanLink
    ResumeNotCut
    CarriesExact
    SilenceOnDeadPath
    TraceNotDone
CFG
	META=$work/states-$(basename "$1") tlc "$cfg" TraceHandoff.tla >"$1.out" 2>&1 || true
	grep -q '^Error: Invariant TraceNotDone is violated' "$1.out"
}

# atrace FILE: TLC on one agent-side Handoff trace (spec/TraceHandoffAgent.tla); 0 when accepted.
atrace() {
	cfg=$work/$(basename "$1").cfg
	cat >"$cfg" <<CFG
CONSTANTS
    TraceFile = "$1"
    Sess <- TraceSess
    MaxGen <- TraceMaxGen
    Mutant = "${AMUTANT:-none}"
    NetMoves = 0
INIT TraceInit
NEXT TraceNext
INVARIANTS
    PlacedOnLive
    NoOrphanLink
    CarriesExact
    SilenceOnDeadPath
    LinkOpensAnswered
    ParkOffered
    TraceNotDone
CFG
	META=$work/states-$(basename "$1") tlc "$cfg" TraceHandoffAgent.tla >"$1.out" 2>&1 || true
	grep -q '^Error: Invariant TraceNotDone is violated' "$1.out"
}

# trace_move FILE: TLC on one recorded move (spec/TraceMove.tla); 0 when accepted.
trace_move() {
	cfg=$work/$(basename "$1").cfg
	cat >"$cfg" <<CFG
CONSTANTS
    TraceFile = "$1"
    Req <- TraceReq
    TSess <- TraceTSess
    Lease = TRUE
    Drain = TRUE
    FailBOn = FALSE
    Mutant = "none"
INIT TraceInit
NEXT TraceNext
INVARIANT TraceNotDone
CFG
	META=$work/states-$(basename "$1") tlc "$cfg" TraceMove.tla >"$1.out" 2>&1 || true
	grep -q '^Error: Invariant TraceNotDone is violated' "$1.out"
}

# ptrace FILE: TLC on one recorded presence trace (spec/TracePresence.tla); 0 when accepted.
ptrace() {
	cfg=$work/$(basename "$1").cfg
	cat >"$cfg" <<CFG
CONSTANTS
    TraceFile = "$1"
    R <- TraceR
    W <- TraceW
    MaxSeq <- TraceMaxSeq
    MaxUpd <- TraceMaxUpd
    MaxResync <- TraceMaxResync
    MaxFail <- TraceMaxFail
    Crash = FALSE
    InFlight = FALSE
    Mutant = "none"
INIT TraceInit
NEXT TraceNext
INVARIANTS
    TypeOK
    NoSilentStale
    SupersededByNewer
    TraceNotDone
CFG
	META=$work/states-$(basename "$1") tlc "$cfg" TracePresence.tla >"$1.out" 2>&1 || true
	grep -q '^Error: Invariant TraceNotDone is violated' "$1.out"
}

# ttrace FILE: TLC on one recorded takeover trace (spec/TraceTakeover.tla); 0 when accepted.
ttrace() {
	cfg=$work/$(basename "$1").cfg
	cat >"$cfg" <<CFG
CONSTANTS
    TraceFile = "$1"
    Procs <- TraceProcs
    Cred <- TraceCred
    Mach <- TraceMach
    Mutant = "none"
INIT TraceInit
NEXT TraceNext
INVARIANTS
    TypeOK
    NoSilentReplace
    DuplicateRefused
    NoFalseRefusal
    LockLive
    TraceNotDone
CFG
	META=$work/states-$(basename "$1") tlc "$cfg" TraceTakeover.tla >"$1.out" 2>&1 || true
	grep -q '^Error: Invariant TraceNotDone is violated' "$1.out"
}

# check_trace FILE: the checker for FILE's kind.
# natrace FILE: one source's anonymous nf1 registrations and legs
# (nf1anon-*.ndjson, core/nf1anon's recorder) against spec/TraceNF1Anon.tla.
natrace() {
	cfg=$work/$(basename "$1").cfg
	cat >"$cfg" <<CFG
CONSTANTS
    TraceFile = "$1"
    Sess <- TraceSess
    LegBudget <- TraceLegBudget
    AddrBudget <- TraceAddrBudget
    MaxUnits <- TraceUnits
    Lifetime = 1
    MaxRegs <- TraceRegs
    Mutant = "none"
INIT TraceInit
NEXT TraceNext
INVARIANTS
    TypeOK
    LegBounded
    AddrBounded
    NoCutOnAccount
    TypedFailure
    RegBounded
    TraceNotDone
CFG
	META=$work/states-$(basename "$1") tlc "$cfg" TraceNF1Anon.tla >"$1.out" 2>&1 || true
	grep -q '^Error: Invariant TraceNotDone is violated' "$1.out"
}

# nctrace FILE: one address's counted legs against its daily cap
# (nf1cap-*.ndjson, core/nf1cap's recorder) against spec/TraceNF1Cap.tla.
nctrace() {
	cfg=$work/$(basename "$1").cfg
	cat >"$cfg" <<CFG
CONSTANTS
    TraceFile = "$1"
    Sess <- TraceSess
    Caps <- TraceCaps
    MaxUnits <- TraceUnits
    MaxSets <- TraceSets
    MaxDays <- TraceDays
    MaxConns = 0
    Mutant = "none"
INIT TraceInit
NEXT TraceNext
INVARIANTS
    TypeOK
    CountedOnce
    CapBounded
    BoundSound
    NoCapOnOwner
    TypedFailure
    TraceNotDone
CFG
	META=$work/states-$(basename "$1") tlc "$cfg" TraceNF1Cap.tla >"$1.out" 2>&1 || true
	grep -q '^Error: Invariant TraceNotDone is violated' "$1.out"
}

# cjtrace FILE: one relay's opens and joins naming a code placement
# (codejoin-*.ndjson, core/anonshare's recorder) against spec/TraceCodeJoin.tla.
cjtrace() {
	cfg=$work/$(basename "$1").cfg
	cat >"$cfg" <<CFG
CONSTANTS
    TraceFile = "$1"
    Listed <- TraceListed
    Digits <- TraceDigits
    Channels <- TraceChannels
    MaxShares <- TraceShares
    Mutant = "none"
INIT TraceInit
NEXT TraceNext
INVARIANTS
    TypeOK
    OnlyMatchingSpends
    TraceNotDone
CFG
	META=$work/states-$(basename "$1") tlc "$cfg" TraceCodeJoin.tla >"$1.out" 2>&1 || true
	grep -q '^Error: Invariant TraceNotDone is violated' "$1.out"
}

# katrace FILE: one key file's lines, codes and certificates
# (keyaccount-*.ndjson, keyfile's recorder) against spec/TraceKeyAccount.tla.
katrace() {
	cfg=$work/$(basename "$1").cfg
	cat >"$cfg" <<CFG
CONSTANTS
    TraceFile = "$1"
    Ids <- TraceIds
    Names <- TraceNames
    Codes <- TraceCodes
    Keys <- TraceKeys
    None = None
    Mutant = "none"
INIT TraceInit
NEXT TraceNext
INVARIANTS
    TypeOK
    AccountStable
    AccountRooted
    NamesUnique
    SameAccountReaches
    ResolveOwnAccount
    EnrolCodeSingleUse
    CertBoundToLine
    EnrolledAsCoded
    ReloadRevokesNoEnrolled
    TraceNotDone
CFG
	META=$work/states-$(basename "$1") tlc "$cfg" TraceKeyAccount.tla >"$1.out" 2>&1 || true
	grep -q '^Error: Invariant TraceNotDone is violated' "$1.out"
}

check_trace() {
	case $(basename "$1") in
	keyaccount-* | reject-keyaccount-*) katrace "$1" ;;
	nf1anon-* | reject-nf1anon-*) natrace "$1" ;;
	codejoin-* | reject-codejoin-*) cjtrace "$1" ;;
	nf1cap-* | reject-nf1cap-*) nctrace "$1" ;;
	presence-* | reject-presence-*) ptrace "$1" ;;
	takeover-* | reject-takeover-*) ttrace "$1" ;;
	move-* | reject-move-*) trace_move "$1" ;;
	handoff-* | reject-handoff-*) htrace "$1" ;;
	hagent-* | reject-hagent-*) atrace "$1" ;;
	*) trace "$1" ;;
	esac
}

# cltrace FILE: each agent's call in one recorded CallLifecycle trace
# (calllifecycle-*.ndjson, relay client/rpcclient's recorder) checked
# against relay's spec/TraceCallLifecycle.tla ($rs, ../relay); 0 when all
# are accepted. The config is relay scripts/spec.sh's cltrace (which takes
# no trace files from elsewhere: relay's cltraces mode records its own).
cltrace() {
	: >"$1.out"
	for ac in $(sed -E 's/.*"a":"([^"]+)","c":"([^"]+)".*/\1:\2/' "$1" | sort -u); do
		ag=${ac%%:*} call=${ac#*:} m=none
		grep "\"a\":\"$ag\",\"c\":\"$call\"" "$1" | grep -q '"cont":true' || m=old-caller
		cat >"$1.$ag.$call.cfg" <<CFG
CONSTANTS
    TraceFile = "$1"
    Agent = "$ag"
    Call = "$call"
    Txns <- TraceTxns
    N <- TraceLen
    Retries <- TraceRetries
    Mutant = "$m"
INIT TraceInit
NEXT TraceNext
INVARIANTS
    TypeOK
    AtMostOneCall
    NoEndedEntry
    TraceNotDone
CFG
		META=$work/states-$(basename "$1").$ag.$call tlc "$1.$ag.$call.cfg" "$rs/spec/TraceCallLifecycle.tla" >>"$1.out" 2>&1 || true
		grep -q '^Error: Invariant TraceNotDone is violated' "$1.out" || return 1
		: >"$1.out"
	done
}

# checktraces DIR CHECKER: check each DIR/*.ndjson; fails on a rejected one or none.
checktraces() {
	n=0 bad=0
	for t in "$1"/*.ndjson; do
		[ -e "$t" ] || continue
		n=$((n + 1))
		if TLC_WORKERS=1 "$2" "$t"; then
			echo "trace $(basename "$t"): $(wc -l <"$t" | tr -d ' ') lines: accepted"
		else
			bad=$((bad + 1))
			echo "trace $(basename "$t"): $(wc -l <"$t" | tr -d ' ') lines: REJECTED"
			grep -E 'Error|unknown event' "$t.out" | head -5
			refused "$t" "$2"
			echo "-- $(basename "$t") (the trace TLC could not take whole; its last lines):"
			if [ -n "${TRACE_WHOLE:-}" ]; then cat "$t"; else tail -40 "$t"; fi
			[ -z "${TRACE_KEEP:-}" ] || cp "$t" "$TRACE_KEEP/"
		fi
		[ -z "${COVERAGE:-}" ] || grep -E '^<[A-Za-z]+ line .*>: [0-9]+:[0-9]+$' "$t.out" >>"$1/coverage"
	done
	echo "$n traces, $bad rejected"
	# COVERAGE=1: the trace module's actions no trace takes (test gaps).
	[ ! -s "$1/coverage" ] || sed -E 's/^<([A-Za-z]+) line.*:([0-9]+)$/\1 \2/' "$1/coverage" |
		awk '{n[$1] += $2} END {for (a in n) if (n[a] == 0) print "  never taken: " a}' | sort
	[ "$n" -gt 0 ] && [ "$bad" = 0 ]
}

# pchecktraces DIR CHECKER: checktraces with TRACE_JOBS (CI_JOB_CPUS, else
# 4) checks at once, each TLC on one worker.
pchecktraces() {
	j=${TRACE_JOBS:-${CI_JOB_CPUS:-4}} i=0
	for t in "$1"/*.ndjson; do
		[ -e "$t" ] || continue
		(if TLC_WORKERS=1 "$2" "$t"; then : >"$t.ok"; fi) &
		i=$((i + 1))
		[ $((i % j)) -ne 0 ] || wait
	done
	wait
	n=0 bad=0
	for t in "$1"/*.ndjson; do
		[ -e "$t" ] || continue
		n=$((n + 1))
		if [ -e "$t.ok" ]; then
			echo "trace $(basename "$t"): $(wc -l <"$t" | tr -d ' ') lines: accepted"
		else
			bad=$((bad + 1))
			echo "trace $(basename "$t"): $(wc -l <"$t" | tr -d ' ') lines: REJECTED"
			grep -E 'Error|unknown event' "$t.out" | head -5
			refused "$t" "$2"
			echo "-- $(basename "$t") (whole):"
			cat "$t"
		fi
	done
	echo "$n traces, $bad rejected"
	[ "$n" -gt 0 ] && [ "$bad" = 0 ]
}

# refused TRACE CHECKER: the line no behaviour takes. A rejected trace
# names no step (TLC ends without an error: no state reaches its end), so
# the longest accepted prefix is found by halving (the first line, Up,
# alone is accepted) and the line after it printed.
refused() {
	lo=1 hi=$(wc -l <"$1" | tr -d ' ') p=$work/prefix-$(basename "$1")
	while [ $((hi - lo)) -gt 1 ]; do
		m=$(((lo + hi) / 2))
		head -n "$m" "$1" >"$p"
		if TLC_WORKERS=1 "$2" "$p"; then lo=$m; else hi=$m; fi
	done
	echo "refused: line $hi (lines 1-$lo accepted): $(sed -n "${hi}p" "$1")"
}

# actions_check: each model's steps against its README action table (both
# ways) and each trace module's event names against the recorder's Go.
actions_check() {
	ok=0
	for m in AgentLink Handoff Move Presence Directory NF1Claim NF1Anon ParkedAddr NF1Cap KeyAccount AccountLimit Failover Takeover AgentReplace HTTPPool AnonShare AnonCarrier CarrierDrain CarrierNet CarrierResume CarrierWindow QUICBudget SharePort PlusPass PlusLend PlusLedger WireVersion PairQr ShareAddr LocalClaim ShareGone SharePark ShareDuplex CodeJoin ClaimCarrier RelayBudget AppPool RelayList RelayPlans Knock ReplacedDrain; do
		# A step: a definition whose body primes or keeps a variable (not a temporal formula).
		acts=$(awk '
			function flush() { if (name != "" && act && !tmp) print name; name = "" }
			/^[A-Z][A-Za-z0-9_]*(\(.*\))? ==/ { flush(); name = $1; sub(/\(.*/, "", name); act = 0; tmp = 0; next }
			/^(=+$|-+ MODULE)/ { flush() }
			name != "" && /UNCHANGED|'"'"' *(=|\\in)/ { act = 1 }
			name != "" && /\[\]\[|~>/ { tmp = 1 }
			END { flush() }' "spec/$m.tla" | sort -u)
		tab=$(awk -v m="## $m.tla" '
			index($0, m) == 1 { in_s = 1; next }
			/^## / { in_s = 0 }
			in_s && /^\| action \| Go \|/ { in_t = 1; next }
			in_s && in_t && !/^\|/ { in_t = 0 }
			in_s && in_t && /^\| `/ { split($0, c, "|"); s = c[2]
				while (match(s, /`[A-Z][A-Za-z0-9_]*/)) { print substr(s, RSTART + 1, RLENGTH - 1); s = substr(s, RSTART + RLENGTH) } }' spec/README.md | sort -u)
		for a in $acts; do
			echo "$tab" | grep -qx "$a" || { echo "$m.tla: step $a is not in spec/README.md's action table"; ok=1; }
		done
		for a in $tab; do
			grep -qE "^$a(\(.*\))? ==" "spec/$m.tla" || { echo "spec/README.md: $m's action $a is not defined in $m.tla"; ok=1; }
		done
	done
	go=$(cat core/session/*.go | grep -v '^//' | grep -ohE '"[A-Za-z0-9]+"' | sort -u)
	for t in Trace TraceHandoff TraceMove TraceMoveLog TracePresence TraceTakeover; do
		for e in $(grep -E '\bev\b' "spec/$t.tla" | grep -ohE '"[A-Z][A-Za-z0-9]*"' | sort -u); do
			echo "$go" | grep -qx "$e" || { echo "spec/$t.tla: event $e is recorded by no Go in core/session"; ok=1; }
		done
	done
	# The agent's side (TraceHandoffAgent.tla) is recorded in relay client/agent.
	ago=$(grep -v '^//' "$(go list -f '{{.Dir}}' github.com/nfltr/nfltr/relay/client/agent)/trace_handoff_on.go" | grep -ohE '"[A-Za-z0-9]+"' | sort -u)
	for e in $(grep -E '\bev\b' spec/TraceHandoffAgent.tla | grep -ohE '"[A-Z][A-Za-z0-9]*"' | sort -u); do
		echo "$ago" | grep -qx "$e" || { echo "spec/TraceHandoffAgent.tla: event $e is recorded by no Go in relay client/agent"; ok=1; }
	done
	return $ok
}

case ${1:-} in
actions)
	actions_check && echo "every step mapped, every traced event recorded"
	;;
check)
	actions_check || exit 1
	scripts/spec-bounds.sh check || exit 1
	# AgentLink.cfg's Refines is the nightly's (it triples the run); in CI
	# AgentLinkIface.cfg checks it on fewer bytes.
	sed '/^PROPERTY Refines/d' spec/AgentLink.cfg >"$work/AgentLink.cfg"
	run "$work/AgentLink.cfg" MCAgentLink.tla
	run AgentLinkIface.cfg MCAgentLink.tla
	run AgentLinkAbort.cfg MCAgentLink.tla
	run AgentLinkWrite.cfg MCAgentLink.tla
	run AgentLinkDone.cfg MCAgentLink.tla
	run AgentLinkDoneLive.cfg MCAgentLink.tla
	run AgentLinkAckLive.cfg MCAgentLink.tla
	run AgentLinkAckCap.cfg MCAgentLink.tla
	run Handoff.cfg Handoff.tla
	run HandoffNat.cfg Handoff.tla
	run Move.cfg Move.tla
	run Presence.cfg Presence.tla
	run Directory.cfg Directory.tla
	run KeyAccount.cfg KeyAccount.tla
	run KeyAccountCert.cfg KeyAccount.tla
	run KeyAccountSignIn.cfg KeyAccount.tla
	run AccountLimit.cfg AccountLimit.tla
	run AccountLimitBurst.cfg AccountLimit.tla
	run Failover.cfg Failover.tla
	run FailoverShare.cfg Failover.tla
	run DirectoryHeal.cfg Directory.tla
	run NF1Claim.cfg NF1Claim.tla
	run NF1Anon.cfg NF1Anon.tla
	run ParkedAddr.cfg ParkedAddr.tla
	run NF1Cap.cfg NF1Cap.tla
	run Takeover.cfg Takeover.tla
	run TakeoverLive.cfg Takeover.tla
	run AgentReplace.cfg AgentReplace.tla
	run HTTPPool.cfg HTTPPool.tla
	run AnonShare.cfg AnonShare.tla
	run AnonShareRelay.cfg AnonShare.tla
	run AnonShareLive.cfg AnonShare.tla
	run AnonGuess.cfg AnonGuess.tla
	run AnonCarrier.cfg AnonCarrier.tla
	run AnonCarrierSelect.cfg AnonCarrier.tla
	run CarrierDrain.cfg CarrierDrain.tla
	run CarrierDrainLive.cfg CarrierDrain.tla
	run CarrierNet.cfg CarrierNet.tla
	run CarrierResume.cfg CarrierResume.tla
	run CarrierResumeSmall.cfg CarrierResume.tla
	run CarrierResumeLive.cfg CarrierResume.tla
	run CarrierWindow.cfg CarrierWindow.tla
	run CarrierWindowLive.cfg CarrierWindow.tla
	run QUICBudget.cfg QUICBudget.tla
	run SharePort.cfg SharePort.tla
	run SharePortTwo.cfg SharePort.tla
	run PlusPass.cfg PlusPass.tla
	run PlusPassIssue.cfg PlusPass.tla
	run PlusPassLease.cfg PlusPass.tla
	run PlusPassCarry.cfg PlusPass.tla
	run PlusLend.cfg PlusLend.tla
	run PlusLedger.cfg PlusLedger.tla
	run RelayBudget.cfg RelayBudget.tla
	run AppPool.cfg AppPool.tla
	run AppPoolOff.cfg AppPool.tla
	run RelayList.cfg RelayList.tla
	run Knock.cfg Knock.tla
	run ReplacedDrain.cfg ReplacedDrain.tla
	run RelayPlans.cfg RelayPlans.tla
	run CodeJoin.cfg CodeJoin.tla
	run CodeJoinLive.cfg CodeJoin.tla
	run ClaimCarrier.cfg ClaimCarrier.tla
	run WireVersion.cfg WireVersion.tla
	run WireVersionLive.cfg WireVersion.tla
	run ShareAddr.cfg ShareAddr.tla
	run ShareAddrLive.cfg ShareAddr.tla
	run ShareAddrLocal.cfg ShareAddr.tla
	run ShareAddrLocalLive.cfg ShareAddr.tla
	run LocalClaim.cfg LocalClaim.tla
	run LocalClaimLive.cfg LocalClaim.tla
	run ShareGone.cfg ShareGone.tla
	run SharePark.cfg SharePark.tla
	run ShareParkCut.cfg SharePark.tla
	run ShareParkCap.cfg SharePark.tla
	run ShareParkRelay.cfg SharePark.tla
	run ShareParkOpen.cfg SharePark.tla
	run ShareParkOpenCut.cfg SharePark.tla
	run ShareParkOpenCap.cfg SharePark.tla
	run ShareParkOpenTwice.cfg SharePark.tla
	run ShareParkLive.cfg SharePark.tla
	run ShareDuplex.cfg ShareDuplex.tla
	run ShareDuplexStall.cfg ShareDuplex.tla
	run ShareDuplexLive.cfg ShareDuplex.tla
	run PairQr.cfg PairQr.tla
	run PairQrRelay.cfg PairQr.tla
	run PairQrPhones.cfg PairQr.tla
	run AnonChain/AnonChain.cfg AnonChain/AnonChain.tla
	run AnonChain/AnonChainHops.cfg AnonChain/AnonChain.tla
	run AnonChain/AnonChainLive.cfg AnonChain/AnonChain.tla
	run AnonChain/AnonChainPool.cfg AnonChain/AnonChain.tla
	run AnonChain/AnonChainSwitch.cfg AnonChain/AnonChain.tla
	run AnonChain/AnonChainSwitchLive.cfg AnonChain/AnonChain.tla
	run AnonChain/AnonChainEndAck.cfg AnonChain/AnonChain.tla
	run AnonChain/AnonChainPark.cfg AnonChain/AnonChain.tla
	run AnonChain/ChainClaim.cfg AnonChain/ChainClaim.tla
	run AnonChain/ChainClaimOlder.cfg AnonChain/ChainClaim.tla
	;;
nightly)
	run AgentLink.cfg MCAgentLink.tla
	run AgentLinkLarge.cfg MCAgentLink.tla
	run HandoffNatLarge.cfg Handoff.tla
	run PresenceLarge.cfg Presence.tla
	run NF1AnonLarge.cfg NF1Anon.tla
	run ParkedAddrHome.cfg ParkedAddr.tla
	run NF1CapLarge.cfg NF1Cap.tla
	run ShareParkTwice.cfg SharePark.tla
	run ShareParkLarge.cfg SharePark.tla
	run ShareParkOpenRelay.cfg SharePark.tla
	run ShareParkRelayLive.cfg SharePark.tla
	;;
liveness)
	run AgentLinkLive.cfg MCAgentLink.tla
	run AgentLinkBreak.cfg MCAgentLink.tla
	run HandoffLive.cfg Handoff.tla
	run MoveLive.cfg Move.tla
	run PresenceLive.cfg Presence.tla
	run AccountLimitLive.cfg AccountLimit.tla
	run FailoverLive.cfg Failover.tla
	run NF1AnonLive.cfg NF1Anon.tla
	run NF1CapLive.cfg NF1Cap.tla
	run TakeoverLive.cfg Takeover.tla
	run AgentReplaceLive.cfg AgentReplace.tla
	run AnonShareLive.cfg AnonShare.tla
	run AnonCarrierLive.cfg AnonCarrier.tla
	run AnonCarrierSelectLive.cfg AnonCarrier.tla
	run CarrierDrainLive.cfg CarrierDrain.tla
	run CarrierResumeLive.cfg CarrierResume.tla
	;;
mutants)
	m='s/Mutant = "none"/Mutant = "'
	# A bug put back per invariant.
	# KeyAccount.tla: the key file's accounts.
	for b in revoke-reassigns reload-account owner-own-id resolve-global code-dup-name requested-name-unchecked reload-outside-lock; do
		expect KeyAccount.cfg KeyAccount.tla "$b" -e "$m$b\"/"
	done
	for w in OutlivesFirst NameReused NameInTwoAccounts CodeJoins RevokedDuringReload; do
		expect KeyAccount.cfg KeyAccount.tla "witness:$w" -e "s/^    ResolveOwnAccount$/    Witness$w/"
	done
	# The data dir's machine CA: code enrolment and certificates.
	for b in code-reuse cert-after-revoke cert-any-key code-join-outside; do
		expect KeyAccountCert.cfg KeyAccount.tla "cert:$b" -e "$m$b\"/"
	done
	for w in RotatedAway CertOfRevoked; do
		expect KeyAccountCert.cfg KeyAccount.tla "witness:$w" -e "s/^    EnrolledAsCoded$/    Witness$w/"
	done
	# The admin's sign-in.
	for b in signin-other-relay signin-no-key signin-grants-org; do
		expect KeyAccountSignIn.cfg KeyAccount.tla "signin:$b" -e "$m$b\"/"
	done
	# A replay is EnrolCodeSingleUse's too: without it, SignInOnce catches it.
	expect KeyAccountSignIn.cfg KeyAccount.tla "signin:signin-replay" -e "${m}signin-replay\"/" -e '/^    EnrolCodeSingleUse$/d'
	for w in SignedIn SignedInRotated; do
		expect KeyAccountSignIn.cfg KeyAccount.tla "witness:$w" -e "s/^    SignInOnce$/    Witness$w/"
	done
	# AccountLimit.tla: an account's own connection limits.
	for b in count-by-ip-only cache-stale-plan release-twice control-takes-last; do
		expect AccountLimit.cfg AccountLimit.tla "$b" -e "$m$b\"/"
	done
	# At a burst of 2, one token is half of it: the larger bursts tell them apart.
	expect AccountLimitBurst.cfg AccountLimit.tla control-leaves-one -e "${m}control-leaves-one\"/"
	for w in Refused Lowered Shared Control; do
		expect AccountLimit.cfg AccountLimit.tla "witness:$w" -e "s/^    CountsMatch$/    Witness$w/"
	done
	# Failover.tla: several relays (design): each failure the
	# design prevents put back; witnesses.
	for b in parallel-connect claim-before-dedupe renew-overwrites share-everywhere; do
		expect FailoverShare.cfg Failover.tla "failover:$b" -e "$m$b\"/"
	done
	for b in retry-ambiguous first-only; do
		expect Failover.cfg Failover.tla "failover:$b" -e "$m$b\"/"
	done
	expect FailoverLive.cfg Failover.tla failover:stale-alt -e "$m"'stale-alt"/' -e 's/Sess = {"s1"}/Sess = {}/' -e '/^    Settles$/d'
	expect FailoverShare.cfg Failover.tla witness:failover-refused -e 's/^    OneLinkPerCluster$/    WitnessRefused/'
	expect FailoverShare.cfg Failover.tla witness:failover-handover -e 's/^    RecordFollowsAgent$/    WitnessHandover/'
	expect FailoverShare.cfg Failover.tla witness:failover-return -e 's/^    RecordFollowsAgent$/    WitnessReturn/'
	expect FailoverShare.cfg Failover.tla witness:failover-revoked -e 's/^    RevokedNotServed$/    WitnessRevoked/'
	for w in Walk Ambiguous Stale NotFound; do
		expect Failover.cfg Failover.tla "witness:failover-$w" -e "s/^    RunOnce$/    Witness$w/"
	done
	expect AgentLink.cfg MCAgentLink.tla fin-overtakes -e "$m"'fin-overtakes"/'
	expect AgentLink.cfg MCAgentLink.tla grant-early -e "$m"'grant-early"/'
	expect AgentLink.cfg MCAgentLink.tla no-credit -e 's/Credit = TRUE/Credit = FALSE/' -e 's/MaxBytes = 2/MaxBytes = 3/' # a byte past the window
	expect AgentLink.cfg MCAgentLink.tla lose-as-eof -e "$m"'lose-as-eof"/'
	expect AgentLink.cfg MCAgentLink.tla lose-unacked-clean -e "$m"'lose-unacked-clean"/'
	expect AgentLink.cfg MCAgentLink.tla no-hold -e "$m"'no-hold"/'
	expect AgentLink.cfg MCAgentLink.tla abort-as-eof -e "$m"'abort-as-eof"/'
	expect AgentLink.cfg MCAgentLink.tla unflagged-close-resets -e "$m"'unflagged-close-resets"/'
	expect AgentLinkAbort.cfg MCAgentLink.tla relay-abort-as-eof -e "$m"'relay-abort-as-eof"/'
	expect AgentLinkAbort.cfg MCAgentLink.tla interface:relay-abort-as-eof -e "$m"'relay-abort-as-eof"/' -e '/^INVARIANTS/,$d'
	expect AgentLinkAbort.cfg MCAgentLink.tla witness:relay-abort -e 's/    AbortTyped/    WitnessRelayAbort/'
	# Witnesses: the states the invariants above guard are reached.
	# The same bugs break link's session interface alone (Refines, every
	# invariant of AgentLink left out).
	for b in fin-overtakes grant-early lose-as-eof abort-as-eof unflagged-close-resets inproc-closewrite; do
		expect AgentLink.cfg MCAgentLink.tla "interface:$b" -e "$m$b\"/" -e '/^INVARIANTS/,$d'
	done
	expect AgentLinkIface.cfg MCAgentLink.tla interface:abort-unended -e "$m"'abort-unended"/' -e '/^INVARIANTS/,$d'
	expect AgentLink.cfg MCAgentLink.tla witness:abort -e 's/    AbortTyped/    WitnessAbort/'
	expect AgentLink.cfg MCAgentLink.tla witness:clean-end -e 's/    CleanEnd/    WitnessCleanEnd/'
	expect AgentLink.cfg MCAgentLink.tla witness:held-eof -e 's/    NoSilentLoss/    WitnessHeldEof/'
	# The end's delivery on the gRPC streams.
	expect AgentLinkDone.cfg MCAgentLink.tla done-on-receipt -e "$m"'done-on-receipt"/'
	expect AgentLinkDoneLive.cfg MCAgentLink.tla hold-on-done -e "$m"'hold-on-done"/'
	expect AgentLinkDone.cfg MCAgentLink.tla witness:done -e 's/    DoneTruth/    WitnessDone/'
	# A visitor's end: delivered only once its kernel acknowledged the FIN.
	expect AgentLinkDone.cfg MCAgentLink.tla report-on-write -e "$m"'report-on-write"/'
	expect AgentLinkDoneLive.cfg MCAgentLink.tla silent-unknown -e "$m"'silent-unknown"/'
	expect AgentLinkDone.cfg MCAgentLink.tla witness:visitor-abort -e 's/    DoneTruth/    WitnessVisitorAbort/'
	# One end per session: a second abort; an inProcConn
	# forgotten at Close before its half close's ack.
	expect AgentLinkAbort.cfg MCAgentLink.tla double-abort -e "$m"'double-abort"/'
	expect AgentLink.cfg MCAgentLink.tla close-before-ack -e "$m"'close-before-ack"/'
	# A connected agent that acks no end: the wait for the ack is bounded
	# (its idle bound, the stream's cap) and ends never clean.
	expect AgentLinkAckLive.cfg MCAgentLink.tla ack-forever -e "$m"'ack-forever"/'
	expect AgentLinkAckCap.cfg MCAgentLink.tla no-ack-cap -e "$m"'no-ack-cap"/'
	expect AgentLinkAbort.cfg MCAgentLink.tla forget-at-deadline -e "$m"'forget-at-deadline"/'
	expect AgentLinkAbort.cfg MCAgentLink.tla witness:one-end -e 's/    OneEnd/    WitnessOneEnd/'
	expect Handoff.cfg Handoff.tla attach-ended -e "$m"'attach-ended"/'
	expect Handoff.cfg Handoff.tla keep-conns -e "$m"'keep-conns"/'
	expect HandoffLive.cfg Handoff.tla wait-forever -e "$m"'wait-forever"/'
	# Handoff.tla: carriesSessions (HO-3), QUIC silence (HO-2), a parked link's
	# answers (finding 42); witnesses.
	for b in count-per-primary carries-newest quic-silent-ends park-primary-ctx end-async; do
		expect Handoff.cfg Handoff.tla "$b" -e "$m$b\"/"
	done
	# G7: the resume grace (close-at-end: the code before, finding 5).
	for b in close-at-end carries-no-grace; do
		expect Handoff.cfg Handoff.tla "$b" -e "$m$b\"/"
	done
	# A resume after the agent's address went retires the dead
	# TCP connections (keep-dead: the code before), and only those (drop-all).
	for b in keep-dead drop-all; do
		expect HandoffNat.cfg Handoff.tla "$b" -e "$m$b\"/"
	done
	expect HandoffNat.cfg Handoff.tla witness:dead-open -e 's/^    DeadRetired$/    WitnessDeadOpen/'
	expect HandoffNat.cfg Handoff.tla witness:drop-kept-live -e 's/^    ResumeKeepsLive$/    WitnessDropKeptLive/'
	expect Handoff.cfg Handoff.tla witness:grace-resumed -e 's/^    ResumeNotCut$/    WitnessGraceResumed/'
	expect Handoff.cfg Handoff.tla witness:link-open -e 's/^    PlacedOnLive$/    WitnessLinkOpen/'
	expect Handoff.cfg Handoff.tla witness:fallback -e 's/^    PlacedOnLive$/    WitnessFallback/'
	expect Handoff.cfg Handoff.tla witness:resumed -e 's/^    NoOrphanLink$/    WitnessResumed/'
	expect Handoff.cfg Handoff.tla witness:carry-old -e 's/^    CarriesExact$/    WitnessCarryOld/'
	expect Handoff.cfg Handoff.tla witness:silent -e 's/^    SilenceOnDeadPath$/    WitnessSilent/'
	expect Handoff.cfg Handoff.tla witness:parked-open -e 's/^    LinkOpensAnswered$/    WitnessParkedOpen/'
	expect Handoff.cfg Handoff.tla witness:end-unparked -e 's/^    ParkOffered$/    WitnessEndUnparked/'
	# HTTPPool.tla: the HTTP keep-alive pool across a replaced primary or
	# QUIC connection; witnesses.
	for b in pool-by-agent no-retire no-single-use retire-any; do
		expect HTTPPool.cfg HTTPPool.tla "httppool:$b" -e "$m$b\"/"
	done
	for w in Reuse Replaced Race; do
		expect HTTPPool.cfg HTTPPool.tla "witness:httppool-$w" -e "s/^    NoStaleDispatch$/    Witness$w/"
	done
	expect HTTPPool.cfg HTTPPool.tla witness:httppool-Growth -e 's/^    NoLiveCut$/    WitnessGrowth/'
	# A trace whose last step breaks an invariant is rejected: every trace
	# cfg lists TraceNotDone last, since TLC reports the first violated
	# invariant in listed order (spec/README.md "Trace validation"). The
	# fixture ends at the open park-primary-ctx refuses on the parked link.
	t=$work/hagent-mutant-last.ndjson
	cp spec/testdata/mutant-hagent-park-primary-ctx-last.ndjson "$t"
	if { [ -z "${MUTANTS:-}" ] || echo "trace park-primary-ctx-last" | grep -qE "$MUTANTS"; } && mine; then
		if AMUTANT=park-primary-ctx atrace "$t"; then
			echo "trace:park-primary-ctx-last: accepted, want rejected"
			fail=1
		else
			echo "trace:park-primary-ctx-last: caught: $(grep -m1 '^Error: Invariant' "$t.out" | sed 's/^Error: //')"
		fi
	fi
	# The code's races (spec/README.md "Findings").
	expect AgentLink.cfg MCAgentLink.tla inproc-closewrite -e "$m"'inproc-closewrite"/'
	expect AgentLinkWrite.cfg MCAgentLink.tla inproc-enqueue-blocks -e "$m"'inproc-enqueue-blocks"/'
	# A stream without the end acknowledgement (finding 2: an older agent or relay).
	expect AgentLink.cfg MCAgentLink.tla race:clean-tail-lost -e 's/EndAck = TRUE/EndAck = FALSE/' -e 's/EndDone = TRUE/EndDone = FALSE/'
	# Move.tla: the move's bugs, and the code's races before the design (findings 6, 7).
	expect Move.cfg Move.tla done-ignores-leases -e "$m"'done-ignores-leases"/'
	expect Move.cfg Move.tla done-overtakes -e "$m"'done-overtakes"/'
	expect Move.cfg Move.tla close-early -e "$m"'close-early"/'
	expect Move.cfg Move.tla race:settle-timer -e 's/Lease = TRUE/Lease = FALSE/'
	expect Move.cfg Move.tla race:supersede-ends -e "$m"'supersede-ends"/'
	# Findings MV-1 (peer forwards), MV-2 (the drain's bound), MV-4 (TCP rotation), 45 (arrival), 46 (onward); witnesses.
	# The record expiring while A routes (the move stopped renewing it; a re-announce left unrenewed).
	for b in peer-no-lease drain-bound-after-stop tcp-stays-in-rotation no-arrival-wait peer-refuses-moved move-stops-renewal reannounce-no-refresh; do
		expect Move.cfg Move.tla "$b" -e "$m$b\"/"
	done
	expect Move.cfg Move.tla witness:held -e 's/^    NoLoss$/    WitnessHeld/'
	expect Move.cfg Move.tla witness:let-go -e 's/^    NoLoss$/    WitnessLetGo/'
	expect Move.cfg Move.tla witness:remote -e 's/^    RunOnce$/    WitnessRemote/'
	expect Move.cfg Move.tla witness:owner -e 's/^    OneOwner$/    WitnessOwner/'
	expect Move.cfg Move.tla witness:tcp -e 's/^    NoTCPAfterMove$/    WitnessTCP/'
	expect Move.cfg Move.tla witness:b-gone -e 's/^    OneOwner$/    WitnessBGone/'
	expect Move.cfg Move.tla witness:arriving -e 's/^    OwnerServes$/    WitnessArriving/'
	expect Move.cfg Move.tla witness:reannounced -e 's/^    RecordLives$/    WitnessReannounced/'
	# Finding 50: a move whose tries all land on A (a
	# load balancer that still hands new connections to A) only delays it.
	for b in ask-once agent-ignores-reask move-dials-old-connection; do
		expect MoveLive.cfg Move.tla "live:$b" -e "$m$b\"/"
	done
	expect Move.cfg Move.tla witness:reask -e 's/^    OneOwner$/    WitnessReask/'
	# Presence.tla: the bugs the design prevents (findings 8-13, 24-29, 34; release-by-agent: 2a1cf33).
	for b in unfenced-label-write partial-list partial-my-agents renew-race drop-no-resync renew-resurrects publish-before-write resync-early resync-ignored publish-drop silent-rewrite no-late-down shared-counter release-by-agent update-after-end; do
		expect Presence.cfg Presence.tla "$b" -e "$m$b\"/"
	done
	expect Presence.cfg Presence.tla witness:stale -e 's/^    NoSilentStale$/    WitnessStale/'
	expect Presence.cfg Presence.tla witness:remote-update -e 's/^    NoSilentStale$/    WitnessRemoteUpdate/'
	expect Presence.cfg Presence.tla witness:superseded -e 's/^    SupersededByNewer$/    WitnessSuperseded/'
	# Finding 14: an update received on a replaced connection.
	expect Presence.cfg Presence.tla update-by-agent -e "$m"'update-by-agent"/'
	expect Presence.cfg Presence.tla witness:update-replaced -e 's/^    OwnUpdate$/    WitnessUpdateReplaced/'
	expect Presence.cfg Presence.tla witness:replaced -e 's/^SPECIFICATION Spec$/SPECIFICATION Spec PROPERTY WitnessReplaced/'
	# The wake is paid only if the feed's steps go on (finding 26); no
	# failed writes, to keep these quick.
	for b in subscriber-stops outbox-stops publish-drop; do
		expect PresenceLive.cfg Presence.tla "live:$b" -e "$m$b\"/" -e 's/MaxFail = 1/MaxFail = 0/' -e 's/Crash = TRUE/Crash = FALSE/'
	done
	# Takeover.tla: a second registration of an agent ID.
	# route-to-newest and after: a re-attach of a replaced holder's stream.
	for b in silent-replace no-lock relay-refuses notice-ignored route-to-newest close-idle \
		redial-takes-name newest-dial-wins redial-unnamed gone-stalls gone-final accept-unknown; do
		expect Takeover.cfg Takeover.tla "takeover:$b" -e "$m$b\"/"
	done
	# a replaced process that ignores the notice serves forever (ReplacedExits).
	# newest-dial-wins: one that never heard the notice takes the name back.
	expect TakeoverLive.cfg Takeover.tla takeover-live:notice-ignored -e "$m"'notice-ignored"/'
	expect TakeoverLive.cfg Takeover.tla takeover-live:newest-dial-wins -e "$m"'newest-dial-wins"/'
	expect Takeover.cfg Takeover.tla witness:takeover-refused -e 's/^    LockLive$/    WitnessRefused/'
	expect Takeover.cfg Takeover.tla witness:takeover-replaced -e 's/^    LockLive$/    WitnessReplaced/'
	expect Takeover.cfg Takeover.tla witness:takeover-other-cred -e 's/^    LockLive$/    WitnessOtherCred/'
	expect Takeover.cfg Takeover.tla witness:takeover-stale -e 's/^    LockLive$/    WitnessStaleTakeover/'
	expect Takeover.cfg Takeover.tla witness:takeover-missed -e 's/^    LockLive$/    WitnessMissed/'
	expect Takeover.cfg Takeover.tla witness:takeover-reattach-older -e 's/^    LockLive$/    WitnessReattachOlder/'
	expect Takeover.cfg Takeover.tla witness:takeover-redialled -e 's/^    LockLive$/    WitnessRedialled/'
	expect Takeover.cfg Takeover.tla witness:takeover-gone -e 's/^    LockLive$/    WitnessGone/'
	expect Takeover.cfg Takeover.tla witness:takeover-misrouted -e 's/^    LockLive$/    WitnessMisrouted/'
	# AgentReplace.tla: which stream a new session takes while a new
	# connection replaces the agent's: the code before
	# (route-by-id), the window as offline, a newer connection's early
	# stream yielded; a replaced primary never ended (no yield; its late
	# ConnectTCP kept); witnesses.
	for b in route-by-id no-wait yield-all; do
		expect AgentReplace.cfg AgentReplace.tla "agentreplace:$b" -e "$m$b\"/"
	done
	for b in no-yield late-old-kept; do
		expect AgentReplaceLive.cfg AgentReplace.tla "agentreplace-live:$b" -e "$m$b\"/"
	done
	for w in Window Early LateRefused Offline ServedAfterReplace Cleared; do
		expect AgentReplace.cfg AgentReplace.tla "witness:agentreplace-$w" -e "s/^    UpIsCurrent$/    Witness$w/"
	done
	# Directory.tla: the session records' bugs (findings 13, 34, 35, 37, R7); witnesses.
	for b in renew-resurrects shared-counter seq-only seq-tie delete-any seqless-by-pod seqless-masks-counter prune-get-srem renew-yields; do
		expect Directory.cfg Directory.tla "dir:$b" -e "$m$b\"/"
	done
	expect Directory.cfg Directory.tla witness:dir-superseded -e 's/^    SupersededByNewer$/    WitnessSuperseded/'
	expect Directory.cfg Directory.tla witness:dir-resurrect -e 's/^    NoResurrect$/    WitnessResurrectSetup/'
	expect Directory.cfg Directory.tla witness:dir-renew-keeps -e 's/^    NoResurrect$/    WitnessRenewKeeps/'
	expect Directory.cfg Directory.tla witness:dir-end-keeps -e 's/^    DeleteOwn$/    WitnessEndKeeps/'
	expect Directory.cfg Directory.tla witness:dir-tie -e 's/^    NoPingPong$/    WitnessTie/'
	expect Directory.cfg Directory.tla witness:dir-stale-member -e 's/^    IndexComplete$/    WitnessStaleMember/'
	# PutSession's renew as a GET, then a SET (finding 38, the relay server
	# finding 3) and DeleteSession as a GET, then a DEL (finding 47): the
	# code before each became one store step. No store loss: the race alone.
	for b in renew-get-set delete-get-del; do
		expect Directory.cfg Directory.tla "dir:$b" -e "$m$b\"/" -e 's/Loss = TRUE/Loss = FALSE/' -e 's/^PROPERTY Heals$//'
	done
	# NF1Claim.tla: which agent an nf1 address reaches (design):
	# the code before it (no-proof, exactly-one), the dial without a
	# fallback, the rejected rule (refuse-second); witnesses.
	# The agent's leg's link refusal passed on. An open
	# routed by agent id onto a replaced connection's stream, and the
	# replacement window taken as a failed dial.
	for b in no-proof exactly-one no-fallback refuse-second lost-answer route-by-id no-wait; do
		expect NF1Claim.cfg NF1Claim.tla "nf1:$b" -e "$m$b\"/"
	done
	expect NF1Claim.cfg NF1Claim.tla witness:nf1-two-serving -e 's/^    RouteSound$/    WitnessTwoServing/'
	expect NF1Claim.cfg NF1Claim.tla witness:nf1-routed-among-two -e 's/^    RouteSound$/    WitnessRoutedAmongTwo/'
	expect NF1Claim.cfg NF1Claim.tla witness:nf1-fallback -e 's/^    NoFalseNotServed$/    WitnessFallback/'
	expect NF1Claim.cfg NF1Claim.tla witness:nf1-refused -e 's/^    NoHolderRefused$/    WitnessRefused/'
	expect NF1Claim.cfg NF1Claim.tla witness:nf1-not-served -e 's/^    NoFalseNotServed$/    WitnessNotServed/'
	expect NF1Claim.cfg NF1Claim.tla witness:nf1-lost-answer -e 's/^    OneAnswer$/    WitnessLostAnswer/'
	expect NF1Claim.cfg NF1Claim.tla witness:nf1-window -e 's/^    RouteSound$/    WitnessWindow/'
	# NF1Anon.tla: an nf1 address served with no account (design):
	# the relay's budget, its scope and the registration's lifetime put back
	# wrong; witnesses.
	for b in no-budget reattach-unbudgeted cut-account untyped-cut no-expiry keyed-route join-clean-end; do
		expect NF1Anon.cfg NF1Anon.tla "anon:$b" -e "$m$b\"/"
	done
	expect NF1AnonLive.cfg NF1Anon.tla anon:no-time-limit -e "$m"'no-time-limit"/'
	for w in DirectDone Cut AccountRelayed ReattachCut; do
		expect NF1Anon.cfg NF1Anon.tla "witness:anon-$w" -e "s/^    LegBounded\$/    Witness$w/"
	done
	for w in Renewed DirectOutlivesReg; do
		expect NF1Anon.cfg NF1Anon.tla "witness:anon-$w" -e "s/^    RegBounded\$/    Witness$w/"
	done
	# ParkedAddr.tla: an address with no account that stays (own-inbox.md):
	# its class's places, a key's bytes and its end put back wrong; witnesses.
	for b in no-source-max shared-class ghost-counts report-forgotten report-later new-key-free refill uncounted idle-stays off-keeps; do
		expect ParkedAddr.cfg ParkedAddr.tla "parked:$b" -e "$m$b\"/"
	done
	for w in SourceFull Cut Idle TakesOver BothFull Moved; do
		expect ParkedAddr.cfg ParkedAddr.tla "witness:parked-$w" -e "s/^    ClassBounded\$/    Witness$w/"
	done
	# NF1Cap.tla: the owner's daily cap on an nf1 address's relayed bytes
	# (design): the count, its scope and a lowered cap put back
	# wrong; witnesses.
	for b in no-cap count-owner uncounted-reattach stale-cap untyped-cut double-count reset-on-reconnect; do
		expect NF1Cap.cfg NF1Cap.tla "cap:$b" -e "$m$b\"/"
	done
	expect NF1CapLive.cfg NF1Cap.tla cap:no-learn -e "$m"'no-learn"/'
	for w in Cut Refused DirectPastCap OwnerPastCap LoweredCut NextDay; do
		expect NF1Cap.cfg NF1Cap.tla "witness:cap-$w" -e "s/^    CapBounded\$/    Witness$w/"
	done
	# AnonShare.tla: an anonymous share's claim, burn and expiry
	# (design): one claim, one guess, the burn and the timers put back wrong.
	# The flat mailbox (window, abandon, handshake deadline, a close
	# frees the queue and the channel) put back wrong.
	for b in two-claims no-burn skip-pake late-deliver no-expiry no-window keep-queue keep-channel no-abandon no-hs-deadline no-quarantine close-is-end no-progress evict-flowing hard-life refresh-always no-cap; do
		expect AnonShare.cfg AnonShare.tla "share:$b" -e "$m$b\"/"
	done
	expect AnonShareRelay.cfg AnonShare.tla share:sender-rearm -e "$m"'sender-rearm"/'
	expect AnonShareRelay.cfg AnonShare.tla share:receiver-retry -e "$m"'receiver-retry"/'
	expect AnonShareLive.cfg AnonShare.tla share:live-no-expiry -e "$m"'no-expiry"/'
	# a stalled session held, never freed (LiveEnds).
	expect AnonShareLive.cfg AnonShare.tla share:live-stall-holds -e "$m"'stall-holds"/'
	for w in Delivered Burned ExpiredUnclaimed ExpiredClaimed WindowFull Abandoned Stalled Evicted CloseFrees Reused Acked Incomplete NoProgress PastJoinLife QuietEnd; do
		expect AnonShare.cfg AnonShare.tla "witness:share-$w" -e "s/^    OneReceiver\$/    Witness$w/"
	done
	expect AnonShareRelay.cfg AnonShare.tla witness:share-SecondClaim -e 's/^    OneReceiver$/    WitnessSecondClaim/'
	expect AnonShareRelay.cfg AnonShare.tla witness:share-TwoGuesses -e 's/^    OneReceiver$/    WitnessTwoGuesses/'
	# AnonGuess.tla: guesses per code and outsider burns:
	# the code today breaks RelayGuesses and BurnRate; each mutant breaks its invariant.
	one='/^    [A-Z][A-Za-z]*$/d'
	for i in RelayGuesses BurnRate; do
		expect AnonGuessToday.cfg AnonGuess.tla "guess:today-$i" -e "$one" -e "s/^INVARIANTS$/INVARIANT $i/"
	done
	for b in no-memo:RelayGuesses sender-rearm:RelayGuesses no-prefix:BurnRate half-full:PoolSparse no-grow:PoolSparse second-claim:OutsiderGuesses; do
		expect AnonGuess.cfg AnonGuess.tla "guess:${b%%:*}" -e "$one" -e "s/^INVARIANTS$/INVARIANT ${b##*:}/" -e "$m${b%%:*}\"/"
	done
	for w in RelayMax BurnMax OutsiderGuess PoolGrows; do
		expect AnonGuess.cfg AnonGuess.tla "witness:guess-$w" -e "s/^    RelayGuesses\$/    Witness$w/"
	done
	# AnonCarrier.tla: the carrier to the relay switching between QUIC and
	# TCP: each race, relay and pn rule put back wrong.
	for b in pn-order-only pn-reset loser-open drain-drops switch-dup retry-blocks; do
		expect AnonCarrier.cfg AnonCarrier.tla "carrier:$b" -e "$m$b\"/"
	done
	for b in both-win switch-no-rewind; do
		expect AnonCarrierLive.cfg AnonCarrier.tla "carrier:$b" -e "$m$b\"/"
	done
	expect AnonCarrierSpare.cfg AnonCarrier.tla "carrier:spare-leak" -e "${m}spare-leak\"/"
	for w in Switched BlockedDone QuicDone Resent TakenOver Retried DrainedInFlight; do
		expect AnonCarrier.cfg AnonCarrier.tla "witness:carrier-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# Select: start on TCP, migrate once to QUIC when the
	# path is measured bad; the takeover's rules again under Select.
	for b in remigrate back fail-drops drain-drops switch-dup; do
		expect AnonCarrierSelect.cfg AnonCarrier.tla "carrier-select:$b" -e "$m$b\"/"
	done
	for w in SelectClean SelectMigrated SelectFailStays; do
		expect AnonCarrierSelect.cfg AnonCarrier.tla "witness:carrier-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# CarrierDrain.tla: a QUIC takeover of the TCP carrier drains it first.
	for b in kill no-wait drop-backlog drain-first; do
		expect CarrierDrain.cfg CarrierDrain.tla "drain:$b" -e "$m$b\"/"
	done
	for b in backlog-first close-lost backlog-blocks; do
		expect CarrierDrainLive.cfg CarrierDrain.tla "drain:$b" -e "$m$b\"/"
	done
	for w in DrainedInFlight NoTakeover EndedWithBacklog AnswerLate BrokeWithBacklog CloseResent Resumed RedrainedWithBacklog; do
		expect CarrierDrain.cfg CarrierDrain.tla "witness:drain-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# CarrierNet.tla: a carrier while its device changes networks.
	for b in deaf keeps-dial keeps-spare cut-always; do
		expect CarrierNet.cfg CarrierNet.tla "carrier-net:$b" -e "$m$b\"/"
	done
	for w in HeardAndBack UntoldWaited KeptAcrossJoin; do
		expect CarrierNet.cfg CarrierNet.tla "witness:carrier-net-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# CarrierResume.tla: a cut carrier's frames resent after FROM (the hop's resume).
	for b in no-resend no-skip trim-on-write count-at-read resume-everywhere silent-gap; do
		expect CarrierResume.cfg CarrierResume.tla "resume:$b" -e "$m$b\"/"
	done
	expect CarrierResumeLive.cfg CarrierResume.tla "resume:count-at-read-live" -e "${m}count-at-read\"/"
	for w in Resent HeldAcrossCut SilenceResumed UnresumedGap; do
		expect CarrierResume.cfg CarrierResume.tla "witness:resume-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	expect CarrierResumeSmall.cfg CarrierResume.tla "witness:resume-Gap" -e "s/^    TypeOK\$/    WitnessGap/"
	# CarrierWindow.tla: both directions under the relay's bounded keep (the two-way wait and its relief).
	for b in no-relief no-lead-ack relief-cuts; do
		expect CarrierWindowLive.cfg CarrierWindow.tla "window:$b" -e "$m$b\"/"
	done
	for w in Relief Jam Cut; do
		expect CarrierWindow.cfg CarrierWindow.tla "witness:window-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# QUICBudget.tla: the share relay's one QUIC receive budget.
	for b in admit-over grow-over stalled-grows leak notice-no-room keep-unbudgeted tcp-keep-uncharged share-tcp-base pool-uncapped pool-over pool-uncharged; do
		expect QUICBudget.cfg QUICBudget.tla "budget:$b" -e "$m$b\"/"
	done
	# tcp-cost: a QUIC leg charged a TCP share's cost: WithinBox alone
	# (the count is of charges: Accounted and TypeOK, a close giving back
	# more than it was charged, would catch it first).
	expect QUICBudget.cfg QUICBudget.tla "budget:tcp-cost" -e "${m}tcp-cost\"/" -e '/^    Accounted$/d' -e '/^    TypeOK$/d'
	for w in Full Refused Grown StalledHeld Told NoRoom Kept KeepHeld TKept TFree Joined PoolFull; do
		expect QUICBudget.cfg QUICBudget.tla "witness:budget-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# SharePort.tla: a share sender's agent link on the share relay's one UDP port.
	for b in loser-carries hello-first unknown-served forged-bound admit-over leak drain-node cut-as-whole stale-leg old-word no-tcp-fallback; do
		expect SharePort.cfg SharePort.tla "shareport:$b" -e "$m$b\"/"
	done
	for w in QUIC Fallback DiedOnQUIC PoolFull Error Refused; do
		expect SharePort.cfg SharePort.tla "witness:shareport-$w" -e "s/^    TypeOK\$/    W_$w/"
	done
	# PlusPass.tla: the anonymous Plus pass (the
	# issuer's one spent set; its holder lease): the issuer's
	# checks, its records (idempotent for the share's chain, fsynced before
	# the ok, read back after a crash), the holder lease (another relay
	# accepted while it is live, a takeover that joins the chain, a relay
	# carrying past its lease, a release after bytes were served), the
	# relay's fail-closed open and accepted tiers, the caps, put back wrong.
	for b in no-verify expired-ok no-nullifier non-idempotent fail-open spend-before-fsync lose-on-restart drop-early never-drop any-tier not-here-spends cap-max no-cap; do
		expect PlusPass.cfg PlusPass.tla "pass:$b" -e "$m$b\"/"
	done
	for w in PaidPastFree Refused NotHere Down SpentAfterTick Dropped CrashKept VanishRetry; do
		expect PlusPass.cfg PlusPass.tla "witness:pass-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# The holder lease (PlusPassLease.cfg).
	for b in accept-other takeover-adds keep-serving release-after-served spend-before-fsync lose-on-restart; do
		expect PlusPassLease.cfg PlusPass.tla "lease:$b" -e "$m$b\"/"
	done
	for w in Held Replace Released Ended Lapse Again Peer; do
		expect PlusPassLease.cfg PlusPass.tla "witness:lease-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# The units carried (PlusPassCarry.cfg): a dead relay's booking, an
	# end's units, the bound or the booking forgotten; a failure that ends
	# the pass.
	for b in lost-tenure-free end-uncounted carry-unbooked no-bound failure-ends same-tenure; do
		expect PlusPassCarry.cfg PlusPass.tla "carried:$b" -e "$m$b\"/"
	done
	for w in UsedUp TriedAgain; do
		expect PlusPassCarry.cfg PlusPass.tla "witness:carried-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# The issuance: the budget, the one-off window, the free cap.
	for b in over-budget oneoff-late free-plus; do
		expect PlusPassIssue.cfg PlusPass.tla "pass:$b" -e "$m$b\"/"
	done
	# PlusLend.tla: a pass lent to a paired device: a second one lent, one
	# lost with the app or a cut, a stranger's transfer or a phone's fetch
	# paid for by the receiver, or one fetch paid for twice.
	for b in lend-first another-pass forgets-which direct-counts cut-counts counts-again gives-away lent-in-memory own-first stranger-pays computer-pays settles-again; do
		expect PlusLend.cfg PlusLend.tla "lend:$b" -e "$m$b\"/"
	done
	for w in Lent Own Back Resumed Stolen LostAnswer SentAgain Fetched SettledLate; do
		expect PlusLend.cfg PlusLend.tla "witness:lend-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# PlusLedger.tla: the issuer's grants and what a restore from a copy
	# does: a retry counted again, old keys or an older file taken back.
	for b in over-budget no-replay keys-kept unmarked empty-ledger; do
		expect PlusLedger.cfg PlusLedger.tla "ledger:$b" -e "$m$b\"/"
	done
	for w in Replay Budget RefusedStart Lost AfterRestore; do
		expect PlusLedger.cfg PlusLedger.tla "witness:ledger-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# RelayBudget.tla: the month's relayed bytes forgotten (a restart, a
	# clock stepped back, a byte past the file), a share admitted past it, or a
	# pause of the free relay that lets one through or stops more than it.
	for b in no-budget apply-first fail-open restart-zero roll-back stale-apply no-pause pause-plus signal-unbounded; do
		expect RelayBudget.cfg RelayBudget.tla "budget:$b" -e "$m$b\"/"
	done
	for w in Refused RestartKept RolledAfterFull FailCut ClockBack ForwardDuringWrite TurnedDuringWrite FlowsPastBudget Paused PlusWhilePaused FlowsPastFree Signalled Reopened PausedAfterRestart; do
		expect RelayBudget.cfg RelayBudget.tla "witness:budget-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# AppPool.tla: the boxes apps open past their part of the relay or their
	# bytes a day, or at the cost of the other shares.
	for b in no-part claim-frees never-given-back check-after open-past-total stay-open plain-in-pool counts-plain roll-back meeting-free; do
		expect AppPool.cfg AppPool.tla "apps:$b" -e "$m$b\"/"
	done
	expect AppPoolOff.cfg AppPool.tla "apps:zero-is-none" -e "${m}zero-is-none\"/"
	for w in PartFull PlainBesideFull DayFull Cut NewDay ClockBack PlainOnClosedDay Meeting; do
		expect AppPool.cfg AppPool.tla "witness:apps-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	expect AppPoolOff.cfg AppPool.tla "witness:apps-NoTotal" -e "s/^    TypeOK\$/    WitnessNoTotal/"
	# RelayList.tla: the signed relay list's client cache: a forged
	# or rolled-back list taken, an expired one replacing the held one, an
	# unpinned relay reached.
	for b in wrong-root epoch-unbound expired-replaces lower-seq unpinned; do
		expect RelayList.cfg RelayList.tla "list:$b" -e "$m$b\"/"
	done
	for w in ExpiredUsed Rotated Rekeyed Refused StolenCut; do
		expect RelayList.cfg RelayList.tla "witness:list-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# Knock.tla: receive later: a request outliving its TTL, bytes
	# or a contact kept, a duplicate or past-cap request, an answer to
	# another receiver or past the TTL, a revoked share's request.
	for b in no-expiry ttl-long store-name push-contact dup-adds no-cap answer-any answer-late revoke-keeps knock-revoked; do
		expect Knock.cfg Knock.tla "knock:$b" -e "$m$b\"/"
	done
	for w in Answered Dropped Expired Dup Busy Refused Pushed; do
		expect Knock.cfg Knock.tla "witness:knock-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# ReplacedDrain.tla: a replaced agent's stated drain: the relay's 30 s
	# whatever it stated, no bound of the relay's own, a cut the agent did
	# not say.
	for b in fixed-wait trust-word short-unsaid; do
		expect ReplacedDrain.cfg ReplacedDrain.tla "replaced:$b" -e "$m$b\"/"
	done
	for w in LongDrain PastCap OldRelay; do
		expect ReplacedDrain.cfg ReplacedDrain.tla "witness:replaced-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# RelayPlans.tla: the signed plans file beside the list: an
	# out-of-bounds file used, an expired one used, a rollback taken.
	for b in out-of-bounds expired-used rollback; do
		expect RelayPlans.cfg RelayPlans.tla "plans:$b" -e "$m$b\"/"
	done
	for w in Defaults Signed RefusedBounds; do
		expect RelayPlans.cfg RelayPlans.tla "witness:plans-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# CodeJoin.tla: a join split the wrong way (a digits change, a receiver
	# pointed at one relay) spends no share's single attempt.
	for b in spend-on-mismatch no-digits no-relay; do
		expect CodeJoin.cfg CodeJoin.tla "join:$b" -e "$m$b\"/"
	done
	# a relay matching only the current length never joins a share
	# opened during a digits change (OpenEndsSpent; no invariant sees it).
	expect CodeJoinLive.cfg CodeJoin.tla join:current-only -e "$m"'current-only"/'
	for w in Spend MissedLive LabSpend; do
		expect CodeJoin.cfg CodeJoin.tla "witness:join-$w" -e "s/^    OnlyMatchingSpends\$/    Witness$w/"
	done
	# ClaimCarrier.tla: the claim is the first message on the claimer's box
	# connection; a claim whose answer was lost is asked again with its id.
	for b in claim-then-open any-id no-id claim-again late-takes says-used gives-up-quiet old-own-state old-ids-match; do
		expect ClaimCarrier.cfg ClaimCarrier.tla "claimcarrier:$b" -e "$m$b\"/"
	done
	for w in W_AskedAgainAndGot W_LostAfterClaim W_OtherRefused W_LateTookTheEnd W_OldRefusedByNew W_NewRefusedByOld W_ClosedUnread; do
		expect ClaimCarrier.cfg ClaimCarrier.tla "witness:claimcarrier-$w" -e "s/^    TypeOK\$/    $w/"
	done
	# WireVersion.tla: the share wire's version range.
	for b in pick-max pick-low no-min no-relay-check claim-first wrong-side; do
		expect WireVersion.cfg WireVersion.tla "wire:$b" -e "$m$b\"/"
	done
	# a mismatched claim dropped unanswered (Negotiates).
	expect WireVersionLive.cfg WireVersion.tla wire:silent-refuse -e "$m"'silent-refuse"/'
	for w in Agreed Mixed ClaimerOld OpenerOld RelayMin Retried; do
		expect WireVersion.cfg WireVersion.tla "witness:wire-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# ShareAddr.tla: the share code exchanged for a one-transfer nf1 address.
	for b in cap-clear seal-routing-id no-proof reuse no-pin box-data no-burn-on-end no-burn-on-abandon fin-says-incomplete fail-says-done end-says-sent linger-removes bind-outlives-box close-overtakes again-claims again-asks; do
		expect ShareAddr.cfg ShareAddr.tla "shareaddr:$b" -e "$m$b\"/"
	done
	for b in no-burn-on-end no-burn-on-abandon; do
		expect ShareAddrLive.cfg ShareAddr.tla "shareaddr-live:$b" -e "$m$b\"/"
	done
	for w in Sent Unconfirmed KeptNoWord Refused ClosedNoEnd Again GuessBurns AbandonBurns; do
		expect ShareAddr.cfg ShareAddr.tla "witness:shareaddr-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# The same with no relay (Local): the rules that hold without a box to bind to.
	for b in cap-clear no-proof reuse no-pin box-data no-burn-on-end no-burn-on-abandon end-says-sent linger-removes close-overtakes; do
		expect ShareAddrLocal.cfg ShareAddr.tla "shareaddr-local:$b" -e "$m$b\"/"
	done
	for w in Sent Unconfirmed GuessBurns AbandonBurns; do
		expect ShareAddrLocal.cfg ShareAddr.tla "witness:shareaddr-local-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# LocalClaim.tla: who may claim a code between two devices with no relay.
	for b in two-claims pake-to-all any-connection junk-spends keeps-listening; do
		expect LocalClaim.cfg LocalClaim.tla "localclaim:$b" -e "$m$b\"/"
	done
	for w in Paired PairedBesideJunk StrangerBurns WrongHost Told; do
		expect LocalClaim.cfg LocalClaim.tla "witness:localclaim-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# ShareGone.tla: the peer leaves mid-transfer (the relay tells detach/attach, this side's N, AckWait the backstop).
	for b in no-cancel coalesce no-fallback never-attached; do
		expect ShareGone.cfg ShareGone.tla "sharegone:$b" -e "$m$b\"/"
	done
	for w in Left ReattachDone Backstop LateFirstDone; do
		expect ShareGone.cfg ShareGone.tla "witness:sharegone-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# SharePark.tla: an end its phone pauses, and who may say so.
	for b in park-extends-life relay-no-bound abandon-parked held-word-ends vanish-parks end-forgotten left-while-paused late-on-return window-holds-back old-session-lives resume-at-written pause-completes; do
		expect SharePark.cfg SharePark.tla "sharepark:$b" -e "$m$b\"/"
	done
	expect SharePark.cfg SharePark.tla sharepark:resume-at-sent -e "$m"'resume-at-sent"/' -e 's/Units = 1/Units = 2/' # a lost unit shows only when another follows it
	expect ShareParkTwice.cfg SharePark.tla sharepark:frozen-clock -e "$m"'frozen-clock"/'                             # one park leaves the N of Return
	expect ShareParkCut.cfg SharePark.tla sharepark:blind-back -e "$m"'blind-back"/'
	for b in cap-unchecked cap-leak; do
		expect ShareParkCap.cfg SharePark.tla "sharepark:$b" -e "$m$b\"/"
	done
	for b in park-by-notice back-by-notice any-number no-own-bound grace-each-wake; do
		expect ShareParkRelay.cfg SharePark.tla "sharepark:$b" -e "$m$b\"/"
	done
	expect ShareParkRelayLive.cfg SharePark.tla sharepark:no-own-bound-live -e "$m"'no-own-bound"/'
	# Before the pairing.
	for b in park-extends-life end-forgotten pairing-runs-on claimer-not-told free-while-paused judged-while-away late-claim left-carrier-takes; do
		expect ShareParkOpenCut.cfg SharePark.tla "sharepark-open:$b" -e "$m$b\"/"
	done
	expect ShareParkOpen.cfg SharePark.tla sharepark-open:own-wait-runs-on -e "$m"'own-wait-runs-on"/'
	expect ShareParkOpenCap.cfg SharePark.tla sharepark-open:drops-claimed -e "$m"'drops-claimed"/'
	for b in told-again no-own-bound; do
		expect ShareParkOpenRelay.cfg SharePark.tla "sharepark-open:$b" -e "$m$b\"/"
	done
	# A witness reads what the VIEW leaves out.
	for w in Waited CodeOver WaitOver CancelWaits GuessWaited; do
		expect ShareParkOpenCut.cfg SharePark.tla "witness:sharepark-$w" -e '/^VIEW/d' -e "s/^    TypeOK\$/    Witness$w/"
	done
	expect ShareParkOpen.cfg SharePark.tla witness:sharepark-BothWaited -e '/^VIEW/d' -e 's/^    TypeOK$/    WitnessBothWaited/'
	expect ShareParkOpenCap.cfg SharePark.tla witness:sharepark-Dropped -e '/^VIEW/d' -e 's/^    TypeOK$/    WitnessDropped/'
	expect ShareParkOpenTwice.cfg SharePark.tla witness:sharepark-PausedAfter -e '/^VIEW/d' -e 's/^    TypeOK$/    WitnessPausedAfter/'
	for w in Resumed RecvResumed BothParked CancelRead PauseOver ExpiredParked KeptBefore; do
		expect SharePark.cfg SharePark.tla "witness:sharepark-$w" -e '/^VIEW/d' -e "s/^    TypeOK\$/    Witness$w/"
	done
	expect ShareParkCap.cfg SharePark.tla witness:sharepark-Refused -e '/^VIEW/d' -e 's/^    TypeOK$/    WitnessRefused/'
	expect ShareParkCut.cfg SharePark.tla witness:sharepark-Resent -e '/^VIEW/d' -e 's/^    TypeOK$/    WitnessResent/'
	# ShareDuplex.tla: both directions over one ordered carrier each way (acks behind data, AckWait, silence, notices, Abandon).
	for b in no-cancel notice-before-attach complete-no-final-ack; do
		expect ShareDuplex.cfg ShareDuplex.tla "shareduplex:$b" -e "$m$b\"/"
	done
	for b in ack-any-record keep-any; do
		expect ShareDuplexStall.cfg ShareDuplex.tla "shareduplex:$b" -e "$m$b\"/"
	done
	expect ShareDuplexLive.cfg ShareDuplex.tla shareduplex:progress-ack-only -e "$m"'progress-ack-only"/'
	# The code's own rules where they differ from the model (spec/README.md ShareDuplex findings): each must fail.
	expect ShareDuplexLive.cfg ShareDuplex.tla shareduplex:code-break-resend -e 's/^    MaxBreaks = 0$/    MaxBreaks = 1/' -e 's/^    D = 2$/    D = 1/'
	expect ShareDuplexLive.cfg ShareDuplex.tla shareduplex:code-crawl -e 's/^    RU = 2$/    RU = 4/'
	expect ShareDuplexLive.cfg ShareDuplex.tla witness:shareduplex-AckBehind -e "s/^    TypeOK\$/    WitnessAckBehind/"
	for w in Killed BreakComplete; do
		expect ShareDuplex.cfg ShareDuplex.tla "witness:shareduplex-$w" -e "s/^    TypeOK\$/    Witness$w/"
	done
	# AnonChain/AnonChain.tla: relay chaining of an anonymous share
	# (spec/AnonChain/README.md): each invariant's bug put back; witnesses.
	for b in rearm count-forward count-conn no-cap charge-hops half-stripe join-other cap-per-stripe lost-on-death no-ack loop pool-unlisted no-edge-limit no-holder-limit lost-as-ended lost-as-refused; do
		expect AnonChain/AnonChain.cfg AnonChain/AnonChain.tla "chain:$b" -e "$m$b\"/"
	done
	expect AnonChain/AnonChainHops.cfg AnonChain/AnonChain.tla chain:no-hop-limit -e "$m"'no-hop-limit"/'
	for b in keep-half keep-stripe home-keeps-share stripe-ends-session queue-second; do
		expect AnonChain/AnonChainLive.cfg AnonChain/AnonChain.tla "chain:$b" -e "$m$b\"/"
	done
	for w in Chained Busy Refused Parallel Survived Refetched RestartTorn EdgeLimited HolderLimited Lost; do
		expect AnonChain/AnonChain.cfg AnonChain/AnonChain.tla "witness:chain-$w" -e "s/^    PairOnce\$/    Witness$w/"
	done
	# The pool of relay-to-relay connections (AnonChainPool.cfg).
	for b in pool-death-pair pool-death-spares reuse-stream limit-per-conn; do
		expect AnonChain/AnonChainPool.cfg AnonChain/AnonChain.tla "chain:$b" -e "$m$b\"/"
	done
	for w in Shared PoolSurvived; do
		expect AnonChain/AnonChainPool.cfg AnonChain/AnonChain.tla "witness:chain-$w" -e "s/^    PairOnce\$/    Witness$w/"
	done
	# The chain to single switch (AnonChainSwitch.cfg, AnonChainSwitchLive.cfg).
	for b in no-takeover no-dedup no-gap-check stall-resend lost-committed chain-spends spend-per-relay; do
		expect AnonChain/AnonChainSwitch.cfg AnonChain/AnonChain.tla "chain:$b" -e "$m$b\"/"
	done
	for b in keep-direct keep-stripe; do
		expect AnonChain/AnonChainSwitchLive.cfg AnonChain/AnonChain.tla "chain-switch:$b" -e "$m$b\"/"
	done
	for w in Switched EntryDied Resent GapResent Takeover RedialDirect HomeDied Respent; do
		expect AnonChain/AnonChainSwitch.cfg AnonChain/AnonChain.tla "witness:chain-$w" -e "s/^    PairOnce\$/    Witness$w/"
	done
	# A sender that is away (AnonChainPark.cfg).
	expect AnonChain/AnonChainPark.cfg AnonChain/AnonChain.tla chain:park-rearm -e "$m"'park-rearm"/'
	expect AnonChain/AnonChainPark.cfg AnonChain/AnonChain.tla witness:chain-Parked -e 's/^    PairOnce$/    WitnessParked/'
	# The hop end-ack (AnonChainEndAck.cfg).
	for b in sync-before-ack hop-acks-early; do
		expect AnonChain/AnonChainEndAck.cfg AnonChain/AnonChain.tla "chain:$b" -e "$m$b\"/"
	done
	expect AnonChain/AnonChainEndAck.cfg AnonChain/AnonChain.tla witness:chain-EndAcked -e 's/^    PairOnce$/    WitnessEndAcked/'
	# AnonChain/ChainClaim.tla: the start of a share whose receiver is cut.
	for b in chain-unresumed entry-drops-ask home-silent no-skip any-id rearm; do
		expect AnonChain/ChainClaim.cfg AnonChain/ChainClaim.tla "chainclaim:$b" -e "$m$b\"/"
	done
	expect AnonChain/ChainClaimOlder.cfg AnonChain/ChainClaim.tla chainclaim:no-bound -e "$m"'no-bound"/'
	for w in CutAndStarted AskedAgain LateLeg OtherRefused; do
		expect AnonChain/ChainClaim.cfg AnonChain/ChainClaim.tla "witness:chainclaim-$w" -e "s/^    TypeOK\$/    W_$w/"
	done
	expect AnonChain/ChainClaimOlder.cfg AnonChain/ChainClaim.tla witness:chainclaim-Lost -e 's/^    TypeOK$/    W_Lost/'
	# PairQr.tla: pair a computer to a person by scanning a QR
	# (design): each rule of the member log, the phone and the serving
	# machine put back wrong; witnesses: the states the rules guard.
	for b in any-key removed-key person-from-act no-expiry replay rejoin claim-admits sponsor-ignored no-confirm default-groups; do
		expect PairQr.cfg PairQr.tla "pair:$b" -e "$m$b\"/"
	done
	expect PairQrRelay.cfg PairQr.tla pair:no-fp -e "$m"'no-fp"/'
	# The nonce out before the root
	# commit, a second commit taken, the nonce taken unsigned; each lets the
	# attacker in the middle grind the words: JoinConfirmed.
	for b in reveal-first recommit unsigned-reveal; do
		expect PairQrRelay.cfg PairQr.tla "pair:$b" -e "$m$b\"/"
	done
	# A key replaced before the re-sign; a
	# removed key's re-sign taken.
	for b in replace-early resign-removed; do
		expect PairQrPhones.cfg PairQr.tla "pair:$b" -e "$m$b\"/"
	done
	for w in Paired LeakedClaim StolenPairs LateTap RevokedLingers Baited; do
		expect PairQr.cfg PairQr.tla "witness:pair-$w" -e "s/^    RevokeEnds\$/    Witness$w/"
	done
	expect PairQrRelay.cfg PairQr.tla witness:pair-AttackerOffers -e 's/^    RevokeEnds$/    WitnessAttackerOffers/'
	expect PairQrRelay.cfg PairQr.tla witness:pair-MiddleCommit -e 's/^    RevokeEnds$/    WitnessMiddleCommit/'
	for w in Replaced Reapproved; do
		expect PairQrPhones.cfg PairQr.tla "witness:pair-$w" -e "s/^    RevokeEnds\$/    Witness$w/"
	done
	expect Presence.cfg Presence.tla no-crash-resync -e "$m"'no-crash-resync"/' -e 's/Crash = FALSE/Crash = TRUE/'
	exit $fail
	;;
simulate)
	# Random walks on two sessions, window 2, 3 bytes each way (weekly).
	sed -e 's/Sess = {1}/Sess = {1, 2}/' spec/AgentLinkLarge.cfg >"$work/Sim.cfg"
	echo "== AgentLinkLarge.cfg, two sessions, -simulate num=${SIM_NUM:-100000} -depth ${SIM_DEPTH:-80}"
	st=0
	tlc "$work/Sim.cfg" MCAgentLink.tla -simulate num="${SIM_NUM:-100000}" -depth "${SIM_DEPTH:-80}" >"$work/sim.out" 2>&1 || st=$?
	grep -E 'states generated|traces generated|Finished in|Error|violated' "$work/sim.out" || true
	[ $st = 0 ] || { tail -60 "$work/sim.out"; exit $st; }
	;;
repeat)
	# The frame streams' datapath tests (TRACE_TESTS) COUNT times, each
	# stream's trace checked against spec/Trace.tla; a rejected one printed
	# whole: a trace rejected once in several runs reproduced.
	mkdir -p "$work/rep"
	RELAYTRACE=$work/rep go test -tags relaytrace -count="${COUNT:-10}" -run "${TRACE_TESTS:-$datapath_tests}" ./core/session/ >"$work/test.out" 2>&1 || {
		cat "$work/test.out"
		exit 1
	}
	find "$work/rep" -type f ! -name 'datapath-*' -exec rm {} +
	TRACE_WHOLE=1 checktraces "$work/rep" trace
	;;
dptraces)
	# The frame streams' datapath tests (TRACE_TESTS) once, each stream's
	# trace against spec/Trace.tla, after the AgentLink reject-* fixtures
	# (the other kinds' are checked by their own modes) are rejected (CI).
	for r in spec/testdata/reject-*.ndjson; do
		case $(basename "$r") in
		reject-keyaccount-* | reject-nf1anon-* | reject-codejoin-* | reject-nf1cap-* | reject-presence-* | reject-takeover-* | reject-move-* | reject-handoff-* | reject-hagent-*) continue ;;
		esac
		cp "$r" "$work/$(basename "$r")"
		if trace "$work/$(basename "$r")"; then
			echo "$r: accepted, want rejected"
			exit 1
		fi
		echo "$r: rejected"
	done
	mkdir -p "$work/dp"
	RELAYTRACE=$work/dp go test -tags relaytrace -count=1 -run "${TRACE_TESTS:-$datapath_tests}" ./core/session/ >"$work/test.out" 2>&1 || {
		cat "$work/test.out"
		exit 1
	}
	find "$work/dp" -type f ! -name 'datapath-*' -exec rm {} +
	pchecktraces "$work/dp" trace
	;;
cjtraces)
	# A code split the wrong way spends no share's attempt (spec/README.md
	# "CodeJoin traces"): the placement tests' relays against
	# spec/TraceCodeJoin.tla, the reject-codejoin-* fixtures, and Go mutant
	# spend-on-mismatch (core/anonshare/testdata/anonshare-mutants.txt)
	# planted by an -overlay: its test fails, and its trace must be rejected
	# too (the recorder logs what the relay spent, not what it should have).
	cjtests=${CODEJOIN_TESTS:-'^(TestWrongSplitJoinLeavesShareClaimable|TestOlderAppClaimSpendsNothing)$'}
	mkdir -p "$work/cjtraces"
	RELAYTRACE=$work/cjtraces go test -tags relaytrace -count=1 -run "$cjtests" ./core/anonshare/ >"$work/test.out" 2>&1 || {
		cat "$work/test.out"
		exit 1
	}
	find "$work/cjtraces" -type f ! -name 'codejoin-*' -exec rm {} + # the other recorders' steps of the same run
	for r in spec/testdata/reject-codejoin-*.ndjson; do
		cp "$r" "$work/$(basename "$r")"
		if cjtrace "$work/$(basename "$r")"; then
			echo "$r: accepted, want rejected"
			exit 1
		fi
		echo "$r: rejected"
	done
	checktraces "$work/cjtraces" cjtrace
	d=$work/mut-spend-on-mismatch
	mkdir -p "$d/traces"
	cp core/anonshare/rendezvous.go "$d/rendezvous.go"
	line=$(grep '^spend-on-mismatch |' core/anonshare/testdata/anonshare-mutants.txt)
	MUT_OLD=$(echo "$line" | awk -F' [|] ' '{print $3}') MUT_NEW=$(echo "$line" | awk -F' [|] ' '{print $4}') \
		perl -i -pe 'BEGIN { $o = $ENV{MUT_OLD}; $n = $ENV{MUT_NEW} } $_ = "$n\n" if $_ eq "$o\n"' "$d/rendezvous.go"
	if cmp -s core/anonshare/rendezvous.go "$d/rendezvous.go"; then
		echo "mutant spend-on-mismatch: its line is not in rendezvous.go"
		exit 1
	fi
	printf '{"Replace":{"%s":"%s"}}' "$PWD/core/anonshare/rendezvous.go" "$d/rendezvous.go" >"$d/overlay.json"
	RELAYTRACE=$d/traces go test -overlay "$d/overlay.json" -tags relaytrace -count=1 -run '^TestWrongSplitJoinLeavesShareClaimable$' ./core/anonshare/ >"$d/test.out" 2>&1 || true
	find "$d/traces" -type f ! -name 'codejoin-*' -exec rm {} +
	checktraces "$d/traces" cjtrace >"$d/check.out" 2>&1 || true
	if ! grep -q ': REJECTED$' "$d/check.out"; then
		echo "mutant spend-on-mismatch: no trace rejected: NOT CAUGHT"
		cat "$d/check.out"
		exit 1
	fi
	echo "mutant spend-on-mismatch: a trace rejected: caught"
	;;
katraces)
	# The key file's traces alone (seconds): the keyfile tests' recorded
	# steps and the reject-keyaccount-* fixtures (make spec-traces runs them too).
	mkdir -p "$work/katraces"
	RELAYTRACE=$work/katraces go test -tags relaytrace -count=1 -run "${KEYACCOUNT_TESTS:-.}" ./keyfile/ >"$work/test.out" 2>&1 || {
		cat "$work/test.out"
		exit 1
	}
	for r in spec/testdata/reject-keyaccount-*.ndjson; do
		cp "$r" "$work/$(basename "$r")"
		if katrace "$work/$(basename "$r")"; then
			echo "$r: accepted, want rejected"
			exit 1
		fi
		echo "$r: rejected"
	done
	checktraces "$work/katraces" katrace
	;;
traces)
	tests=${TRACE_TESTS:-$datapath_tests}
	htests=${HANDOFF_TESTS:-'^(TestAgentLinkTCPSessions|TestAgentLinkCutResetsVisitor|TestAgentLinkSilentEndsPrimary|TestAgentLinkUpForThePrimarysLife|TestAgentLinkDialUnanswered|TestAgentLinkEndsWithItsPort|TestHeartbeatThresholdRestartsWhenTheLinkGoesDown|TestAgentLinkResumedByTheNextPrimary|TestAgentLinkCarriesSessions)$'}
	ptests=${PRESENCE_TESTS:-'^(TestPresenceAcrossReplicas|TestPresenceAcrossReplicasFailedWrites)$'}
	cctests=${CALLCREDIT_TESTS:-'^TestInternalAgentRouting_.*$'}
	ttests=${TAKEOVER_TESTS:-'^TestConnectHTTPTakeover$'}
	# The agent's own Handoff tests (relay client/agent, fake relays): the
	# steps the real relay pair leaves to chance (an open on the parked link,
	# a refused adoption, a dial that gives up).
	ctests=${CLIENT_TESTS:-'^(TestLazyAgentLink|TestLazyAgentLinkGivesUp|TestAgentLinkUpOnlyWhileBound|TestTCPTunnelReturnsAfterTheLinkIsParked|TestTCPTunnelAdoptRefusedWhileDialling)$'}
	mkdir -p "$work/all" "$work/traces" "$work/mtraces" "$work/htraces" "$work/atraces" "$work/ptraces" "$work/cctraces" "$work/cltraces" "$work/ftraces" "$work/ttraces"
	RELAYTRACE=$work/all go test -tags relaytrace -count=1 -run "$tests|$htests|$ptests|$cctests|$ttests" ./core/session/ >"$work/test.out" 2>&1 || {
		cat "$work/test.out"
		exit 1
	}
	# Anonymous nf1 addresses (spec/TraceNF1Anon.tla): the relay end to end.
	mkdir -p "$work/natraces"
	RELAYTRACE=$work/natraces go test -tags relaytrace -count=1 -run "${NF1ANON_TESTS:-^TestNF1Anon}" ./relaycoretest/ >>"$work/test.out" 2>&1 || {
		cat "$work/test.out"
		exit 1
	}
	find "$work/natraces" -type f ! -name 'nf1anon-*' -exec rm {} + # the other recorders' steps of the same run
	# The owner's daily cap on an address's relayed bytes (spec/TraceNF1Cap.tla).
	mkdir -p "$work/nctraces"
	RELAYTRACE=$work/nctraces go test -tags relaytrace -count=1 ./core/nf1cap/ >>"$work/test.out" 2>&1 &&
		RELAYTRACE=$work/nctraces go test -tags relaytrace -count=1 -run "${NF1CAP_TESTS:-^TestNF1RelayCap}" ./relaycoretest/ >>"$work/test.out" 2>&1 || {
		cat "$work/test.out"
		exit 1
	}
	find "$work/nctraces" -type f ! -name 'nf1cap-*' -exec rm {} +
	# The key file's accounts, codes and certificates (spec/TraceKeyAccount.tla).
	mkdir -p "$work/katraces"
	RELAYTRACE=$work/katraces go test -tags relaytrace -count=1 -run "${KEYACCOUNT_TESTS:-.}" ./keyfile/ >>"$work/test.out" 2>&1 || {
		cat "$work/test.out"
		exit 1
	}
	mkdir -p "$work/client"
	RELAYTRACE=$work/client go test -tags relaytrace -count=1 -run "$ctests" github.com/nfltr/nfltr/relay/client/agent >>"$work/test.out" 2>&1 || {
		cat "$work/test.out"
		exit 1
	}
	for t in "$work"/client/*.ndjson; do
		[ ! -e "$t" ] || mv "$t" "$work/atraces/hagent-client-$(basename "$t" | sed 's/^hagent-//')"
	done
	for t in "$work"/all/*.ndjson; do
		case $(basename "$t") in
		move-*) mv "$t" "$work/mtraces/" ;;
		handoff-*) mv "$t" "$work/htraces/" ;;
		hagent-*) mv "$t" "$work/atraces/" ;;
		presence-*) mv "$t" "$work/ptraces/" ;;
		callcredit-*) mv "$t" "$work/cctraces/" ;;
		calllifecycle-*) mv "$t" "$work/cltraces/" ;;
		failover-*) mv "$t" "$work/ftraces/" ;;
		takeover-*) mv "$t" "$work/ttraces/" ;;
		*) mv "$t" "$work/traces/" ;;
		esac
	done
	# The checker must reject a trace that is no behaviour.
	for r in spec/testdata/reject-*.ndjson; do
		cp "$r" "$work/$(basename "$r")"
		if check_trace "$work/$(basename "$r")"; then
			echo "$r: accepted, want rejected"
			exit 1
		fi
		echo "$r: rejected"
	done
	st=0
	echo "== NF1Anon (spec/TraceNF1Anon.tla)"
	checktraces "$work/natraces" natrace || st=1
	echo "== NF1Cap (spec/TraceNF1Cap.tla)"
	checktraces "$work/nctraces" nctrace || st=1
	echo "== KeyAccount (spec/TraceKeyAccount.tla)"
	checktraces "$work/katraces" katrace || st=1
	echo "== AgentLink (spec/Trace.tla)"
	checktraces "$work/traces" trace || st=1
	echo "== Move (spec/TraceMove.tla)"
	checktraces "$work/mtraces" trace_move || st=1
	if [ -n "${COVERAGE:-}" ]; then
		# The replica-side steps of Move.tla no move trace took: test gaps.
		cat "$work"/mtraces/move-*.ndjson 2>/dev/null |
			sed -E 's/^\{"ev":"([A-Za-z]+)","r":"[^"]*","m":"([^"]*)","ok":(true|false)\}$/\1 \2 \3/' |
			awk '{ if (NF == 3 && $2 != "CONNECTED" && $2 != "EOF") $2 = "TXN"; if (NF == 2) { $3 = $2; $2 = "" } print $1 " " $2 " " $3 }' |
			sort -u >"$work/taken"
		for a in 'Pick  true' 'Pick  false' 'Publish  true' 'Publish  false' 'Release  false' 'Forward  false' 'Ask  false' \
			'GiveUp  false' 'StopRouting  false' 'Refresh  false' 'Done  false' 'StartDrain  false' 'DrainBound  false' \
			'RecvA CONNECTED false' 'RecvA TXN false' 'RecvA EOF false' 'TCPSupersede  true' 'PlaceTCP  true' 'ArriveA  true' 'ArriveA  false'; do
			grep -qxF "$a" "$work/taken" || echo "move step never taken: $a"
		done
		echo "(PlaceTCP false is not logged: a session placed elsewhere is not A's step)"
	fi
	echo "== Handoff (spec/TraceHandoff.tla)"
	checktraces "$work/htraces" htrace || st=1
	echo "== Handoff, the agent's side (spec/TraceHandoffAgent.tla)"
	checktraces "$work/atraces" atrace || st=1
	echo "== Presence (spec/TracePresence.tla)"
	checktraces "$work/ptraces" ptrace || st=1
	echo "== Takeover (spec/TraceTakeover.tla)"
	checktraces "$work/ttraces" ttrace || st=1
	echo "== CallCredit, agent-to-agent calls (relay spec/TraceCallCredit.tla)"
	rs=$(cd ../relay && pwd)
	ls "$work"/cctraces/*.ndjson >/dev/null 2>&1 || { echo "no CallCredit trace"; st=1; }
	"$rs/scripts/spec.sh" cctraces "$work"/cctraces/*.ndjson || st=1
	echo "== CallLifecycle, agent-to-agent calls (relay spec/TraceCallLifecycle.tla)"
	checktraces "$work/cltraces" cltrace || st=1
	# The accept/refuse recorder (trace_failover_on.go) has no checker yet:
	# spec/TraceFailover.tla is not written yet. Its traces are not AgentLink's.
	echo "== Failover: $(ls "$work"/ftraces | wc -l | tr -d ' ') traces recorded, not checked (no spec/TraceFailover.tla yet)"
	if [ -n "${COVERAGE:-}" ]; then
		# Presence.tla's steps no presence trace took: test gaps.
		cat "$work"/ptraces/presence-*.ndjson 2>/dev/null |
			sed -E 's/^\{"ev":"([A-Za-z]+)","r":"[^"]*","ok":(true|false).*$/\1 \2/' | sort -u >"$work/ptaken"
		for a in Connect Publish Deliver Renew Superseded 'Update true' 'Update false' 'End true' 'End false' LateDown Resync Wake Cursor Snap; do
			grep -q "^$a" "$work/ptaken" || echo "presence step never taken: $a"
		done
	fi
	exit $st
	;;
walks)
	# Random walks of spec/Directory.cfg (-simulate) into
	# spec/testdata/directory-walks.ndjson, one state a line, each walk from
	# its Init line; core/directory TestDirectoryModelWalks replays them
	# against the real store. Fixed seed: the same walks until the spec changes.
	mkdir -p "$work/walks"
	sed -e "s/WalkDepth = 0/WalkDepth = ${WALK_DEPTH:-12}/" -e "s#WalkDir = \"\"#WalkDir = \"$work/walks\"#" \
		-e 's/^    NoPingPong$/    NoPingPong\n    WalkDump/' spec/Directory.cfg >"$work/Walk.cfg"
	TLC_WORKERS=1 tlc "$work/Walk.cfg" Directory.tla -simulate num="${WALK_NUM:-60}" -depth "${WALK_DEPTH:-12}" -seed "${WALK_SEED:-1}" >"$work/walk.out" 2>&1 || {
		tail -40 "$work/walk.out"
		exit 1
	}
	# Drop TLC's _action and the model's w, lost and pr (empty: no mutant): the replay reads act, rec, idx, ctr and sess.
	for n in $(ls "$work/walks" | sort -n); do cat "$work/walks/$n"; done |
		sed -E -e 's/^\{"_action":\{"name":"[A-Za-z]+","location":\{[^}]*\}(,"context":\{[^}]*\},"parameters":\[[^]]*\])?\},/{/' \
			-e 's/,"w":\{[^}]*\}//' -e 's/,"lost":(true|false)//' -e 's/,"pr":\[\]//' -e 's/"pr":\[\],//' >spec/testdata/directory-walks.ndjson
	echo "$(ls "$work/walks" | wc -l | tr -d ' ') walks, $(wc -l <spec/testdata/directory-walks.ndjson | tr -d ' ') states: spec/testdata/directory-walks.ndjson"
	;;
trace)
	check_trace "$2" && echo accepted || { grep -E 'Error|unknown event' "$2.out" | head -5; echo rejected; exit 1; }
	;;
*)
	echo "usage: spec.sh actions|check|nightly|liveness|mutants|simulate|traces|dptraces|repeat|walks|trace FILE" >&2
	exit 2
	;;
esac

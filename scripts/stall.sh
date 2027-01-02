#!/usr/bin/env bash
# stall.sh: run a command on a machine that stalls: freeze its whole process
# tree (SIGSTOP, later SIGCONT) again and again while the clocks go on, as
# a CI machine does whose host is busy. A test that goes red here waits a
# fixed time for what a stalled machine does later, or shows a session the
# product loses when a laptop sleeps for some seconds.
#
#   scripts/stall.sh <secs>/<every> <seed> <command> [args...]
#
# Each freeze lasts <secs> (1, 3 and 10 are what CI machines showed); the
# time between two is random, from half to one and a half times <every>.
# The same seed gives the same times. Each freeze is one line on STALL_LOG
# (default: stderr) with its start and end, to set beside a test's log.
# The tree is every descendant and, on Linux, every process that inherited
# this run's mark in its environment, so also one whose parent has ended.
# Nothing else is touched: not a process that a test itself stopped, and
# not a docker container. A freeze waits for a test's script(1) to end. Exit status: the command's.
set -u
usage='usage: stall.sh <secs>/<every> <seed> <command> [args...]'
spec=${1:?$usage} seed=${2:?$usage}
shift 2
[ $# -gt 0 ] || { echo "$usage" >&2; exit 2; }
secs=${spec%/*} every=${spec#*/}
case "$spec/$seed" in *[!0-9/]* | /* | *//* | */) echo "stall: '$spec' '$seed': whole numbers only; $usage" >&2; exit 2 ;; esac
case "$spec" in */*/* | 0* | */0*) echo "$usage" >&2; exit 2 ;; */*) ;; *) echo "$usage" >&2; exit 2 ;; esac
mark=NFLTR_STALL_RUN=$$.$(date +%s)
[ -z "${STALL_LOG:-}" ] || exec 3>>"$STALL_LOG" || exit 2
[ -n "${STALL_LOG:-}" ] || exec 3>&2

# running prints the pids of the tree that are not stopped, parents first, and
# "terminal" for a script(1) among them.
running() {
	local marked=''
	[ ! -d /proc/self ] || marked=$(grep -lsFz -- "$mark" /proc/[0-9]*/environ 2>/dev/null | cut -d/ -f3 | tr '\n' ' ')
	ps -A -o pid= -o ppid= -o state= -o comm= | awk -v root="$cmd" -v marked="$marked" '
		{ kids[$2] = kids[$2] " " $1; st[$1] = $3; up[$1] = $2; tty[$1] = $4 ~ /(^|\/)script$/ }
		function walk(p,   a, n, i) {
			if (seen[p]++ || !(p in st)) return
			if (st[p] !~ /^[TtZ]/) print (tty[p] ? "terminal" : p)
			n = split(kids[p], a, " ")
			for (i = 1; i <= n; i++) walk(a[i])
		}
		END {
			walk(root)
			n = split(marked, m, " ")
			for (i = 1; i <= n; i++) in_tree[m[i]] = 1
			for (i = 1; i <= n; i++) if (!(up[m[i]] in in_tree)) walk(m[i])
			for (i = 1; i <= n; i++) walk(m[i])
		}'
}

stopped=''
# thaw wakes children before their parents, so no parent sees a stopped child.
thaw() {
	local p back=''
	for p in $stopped; do back="$p $back"; done
	# shellcheck disable=SC2086 # pids are words
	[ -z "$back" ] || kill -CONT $back 2>/dev/null
	stopped=''
}
# freeze stops parents first, then again what was started in between. It
# fails, with nothing stopped, while script(1), a test's terminal, runs: that
# acts on its child's stop, which no stalled machine shows it (it stops
# itself, and never sees the child's end if that comes soon after).
freeze() {
	local p
	for _ in 1 2 3 4 5; do
		p=$(running | tr '\n' ' ')
		case "$p" in '') break ;; *terminal*) thaw; return 1 ;; esac
		stopped="$stopped $p"
		# shellcheck disable=SC2086
		kill -STOP $p 2>/dev/null
	done
	return 0
}

# A shell starts a background command with SIGINT and SIGQUIT ignored, and a
# test's own Ctrl+C would then end nothing; -m (each job its own process
# group) starts it with both as they were here.
set -m
env "$mark" "$@" 3>&- &
cmd=$!
set +m
freezer=
trap 'kill -TERM "$freezer" 2>/dev/null; wait "$freezer" 2>/dev/null; kill -TERM "$cmd" 2>/dev/null; exit 130' INT TERM

(
	stopped='' nap=
	RANDOM=$seed # here: bash seeds a subshell's RANDOM afresh
	trap 'thaw; kill "$nap" 2>/dev/null; exit 0' TERM INT
	while :; do
		ms=$((every * 500 + (RANDOM * 32768 + RANDOM) % (every * 1000)))
		sleep "$((ms / 1000)).$(printf %03d $((ms % 1000)))" & nap=$!
		wait "$nap"
		at=$(date +%H:%M:%S)
		until freeze; do sleep 0.2; at=$(date +%H:%M:%S); done
		# shellcheck disable=SC2086
		n=$(set -- $stopped; echo $#)
		sleep "$secs" & nap=$!
		wait "$nap"
		thaw
		echo "stall: froze $n processes for $secs s, $at to $(date +%H:%M:%S)" >&3
	done
) &
freezer=$!
wait "$cmd"
rc=$?
kill -TERM "$freezer" 2>/dev/null
wait "$freezer" 2>/dev/null
exit "$rc"

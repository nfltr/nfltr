#!/usr/bin/env bash
# orgpki-mutants.sh [mutant...]: plants each bug of
# $MUTANTS_PKG/testdata/mutants.txt (a package path from the repository
# root: transportcli, catcli, orgcli) (every line of a mutant
# replaces one whole line of its file, which must occur exactly once) and
# checks that its test then fails; the files are restored after each.
# Fails on a mutant its test does not catch, or whose line is gone.
# MUTANTS_PART=i/n runs every n-th of the list from the i-th.
# MUTANT_JOBS of them side by side (default CI_JOB_CPUS, at most 6: a
# machine busier than that could fail a test for its time limit alone).
# make test-orgpki-mutants.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pkg="$root/${MUTANTS_PKG:?a package path, e.g. cmd/nfltr/internal/transportcli}"
list="$pkg/testdata/mutants.txt"
part="${MUTANTS_PART:-1/1}"
[[ "$part" =~ ^[1-9]/[1-9]$ && ${part%/*} -le ${part#*/} ]] || { echo "orgpki-mutants: MUTANTS_PART=$part: want i/n, 1 <= i <= n <= 9" >&2; exit 2; }
# A list whose package, its dependencies, the list and this script are
# unchanged since it passed: its verdict from scripts/cicache.sh.
cicache="$root/scripts/cicache.sh"
deps="$(cd "$root" && GOFLAGS="${GOFLAGS:-} -mod=vendor" "$cicache" godeps "./${pkg#"$root"/}")"
# shellcheck disable=SC2086 # deps: one path a line, no spaces
key="$("$cicache" key -v "orgpki-mutants ${pkg#"$root"/} $part $*" -v "$(go version) $(go env GOOS GOARCH GOFLAGS GOEXPERIMENT CGO_ENABLED | tr '\n' ' ')" \
  "$list" "$root/scripts/orgpki-mutants.sh" $deps)"
! "$cicache" get "$key" || exit 0
# Each mutant is a copy of its files handed to go test as an -overlay: the
# tree is never changed, so other make ci jobs may read it meanwhile.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mutants="$(grep -v '^#' "$list" | grep -v '^$' | awk -F ' [|] ' -v i="${part%/*}" -v n="${part#*/}" '!s[$1]++ && ++k % n == i % n {print $1}')"
[[ $# -eq 0 ]] || mutants="$*"
# one MUTANT: plants it and runs its test; its line goes to $work/<mutant>.out,
# "caught ..." only when it was. Its files are under $work/<mutant>.
one() {
  local m=$1 t0=$SECONDS test="" line file copy sep f b out work="$work/$1"
  mkdir "$work" "$work/m"
  while IFS= read -r line; do
    file="$(printf '%s' "$line" | awk -F ' [|] ' '{print $2}')"
    test="$(printf '%s' "$line" | awk -F ' [|] ' '{print $5}')"
    # a file of a package this one imports is named from it (../transportcli/x.go)
    copy="$work/m/_${file//\//@}"
    [[ -e "$copy" ]] || cp "$pkg/$file" "$copy"
    ORIG="$(printf '%s' "$line" | awk -F ' [|] ' '{print $3}')" \
      REPL="$(printf '%s' "$line" | awk -F ' [|] ' '{print $4}')" \
      perl -i -ne 'BEGIN{$n=0} chomp; if ($_ eq $ENV{ORIG}) { $n++; print "$ENV{REPL}\n" } else { print "$_\n" } END{ exit($n == 1 ? 0 : 3) }' "$copy" ||
      { echo "FAIL $m: its line is not exactly once in $file: $(printf '%s' "$line" | awk -F ' [|] ' '{print $3}')"; return 1; }
  done < <(grep "^$m [|] " "$list")
  [[ -n "$test" ]] || { echo "FAIL $m: no such mutant"; return 1; }
  # Caught only when the test itself ran and did not pass: it failed, or a
  # crash or go test's time limit ended it (a planted fault may hang it).
  # A mutant that does not build proves nothing.
  { sep=""; printf '{"Replace":{'; for f in "$work/m"/*; do b="${f##*/_}" && b="$pkg/${b//@//}"; printf '%s"%s":"%s"' "$sep" "$(cd "${b%/*}" && pwd)/${b##*/}" "$f"; sep=,; done; printf '}}\n'; } >"$work/overlay.json"
  out="$(cd "$root" && go test -mod vendor -count=1 -overlay "$work/overlay.json" -v -run "^${test}\$" "./${pkg#"$root"/}/" 2>&1 || true)"
  if grep -q -- "--- FAIL: ${test} " <<<"$out" ||
    { grep -qx "=== RUN   ${test}" <<<"$out" && grep -qE "^(panic|fatal error): " <<<"$out" && ! grep -q -- "--- PASS: ${test} " <<<"$out"; }; then
    echo "caught $m: $test fails ($((SECONDS - t0))s)"
  else
    echo "MISSED $m: $test does not fail: $(tail -n 3 <<<"$out" | tr '\n' ' ')"
  fi
  rm -rf "$work"
}
jobs="${MUTANT_JOBS:-${CI_JOB_CPUS:-4}}"
[[ -n "${MUTANT_JOBS:-}" || "$jobs" -le 6 ]] || jobs=6
# A token a running fault, on fd 9 (macOS bash has no wait -n).
mkfifo "$work/tokens" && exec 9<>"$work/tokens"
for ((i = 0; i < jobs; i++)); do echo >&9; done
for m in $mutants; do
  read -r _ <&9
  { one "$m" >"$work/$m.out" 2>&1 || true; echo >&9; } &
done
wait
# Every fault has its line: one that ended without it counts as missed.
caught=0 missed=0
for m in $mutants; do
  cat "$work/$m.out"
  if grep -q "^caught $m: " "$work/$m.out"; then caught=$((caught + 1)); else missed=$((missed + 1)); fi
done
echo "caught $caught, missed $missed"
[[ $missed -eq 0 ]] || exit 1
echo "caught $caught, missed 0 (${pkg#"$root"/})" | "$cicache" put "$key" || true

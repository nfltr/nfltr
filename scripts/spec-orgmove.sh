#!/usr/bin/env bash
# spec-orgmove.sh traces: the tests of cmd/nfltr/internal/orgcli (nfltr org
# move) built -tags enroltrace, each test's ORGMOVETRACE lines checked by
# relay/spec/orgmove/TraceOrgMove.tla (make spec-orgmove-traces; TLC comes
# from relay/scripts/fetch-tla.sh). The model, its mutants and relay's own
# traces are make -C relay spec-orgmove-ci.
set -euo pipefail
cd "$(dirname "$0")/.."
[ "${1:-}" = traces ] || { sed -n '2,6p' "$0" >&2; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pkg=cmd/nfltr/internal/orgcli
go test -mod vendor -tags enroltrace -c -o "$work/orgcli.test" ./$pkg/
"$work/orgcli.test" -test.list '^Test' >"$work/tests"
: >"$work/fails"
while read -r name; do
	mkdir -p "$work/unit/$name"
	(cd $pkg && ORGMOVETRACE=$work/unit/$name "$work/orgcli.test" -test.run "^$name\$" -test.count 1 -test.timeout 10m >"$work/unit/$name.out" 2>&1) ||
		{ echo "orgcli $name: test failed"; tail -20 "$work/unit/$name.out"; echo x >>"$work/fails"; }
done <"$work/tests"
n=0
for f in "$work"/unit/*/*.ndjson; do
	[ -f "$f" ] || continue
	n=$((n + 1))
	relay/scripts/spec-orgmove.sh trace "$f" || echo x >>"$work/fails"
done
echo "$n traces (TraceOrgMove.tla), $(wc -l <"$work/fails" | tr -d ' ') failed"
[ "$n" -gt 0 ] && [ ! -s "$work/fails" ]

#!/bin/sh
# fetch-relay.sh [OS ARCH] prints the path of the released nfltr-relay that
# scripts/relay-release.pin pins for OS/ARCH (default: this machine's),
# downloading it once into $NFLTR_RELAY_CACHE (default: $(go env
# GOCACHE)/nfltr-relay) and checking it against the pinned sha256 every
# time. Concurrent fetchers each write their own mktemp file and rename it
# into place (rename(2) is atomic), as scripts/fetch-tla.sh does.
#
# fetch-relay.sh --bump <version> rewrites the pin from that release's
# SHA256SUMS (a round's version bump; review the diff).
#
# NFLTR_RELAY_DIR (a directory of nfltr-relay-OS-ARCH binaries): served in
# place of the pin, saying so on stderr: a release round sets it to binaries
# built from its own relay server source, so a relay server fix and the
# smokes that need it are judged in the same round; the nightly runs the pin.
#
# A tree with the relay server source (closed/<dir>/cmd/nfltr-relay) builds
# it instead, into that directory's bin/, and prints that path: its clients
# are tested against the relay of the same commit. Never into the Go cache,
# which the jobs of one CI machine share: a job of another commit put its own
# relay in the place of one whose tests were running (they hold the path).
# NFLTR_RELAY_PINNED=1 asks for the pinned release.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
pin=$root/scripts/relay-release.pin
base=${NFLTR_RELAY_BASE_URL:-https://storage.googleapis.com/nfltr-downloads/nfltr-relay}

if [ "${1:-}" = --bump ]; then
	v=${2:?usage: fetch-relay.sh --bump <version>}
	sums=$(curl -fsSL --retry 3 "$base/$v/SHA256SUMS")
	tmp=$(mktemp "$pin.XXXXXX")
	{ sed -n '/^#/p' "$pin"; echo "version $v"; printf '%s\n' "$sums" | grep ' nfltr-relay-'; } >"$tmp"
	mv -f "$tmp" "$pin"
	exit 0
fi

v=$(awk '$1 == "version" { print $2 }' "$pin")
os=${1:-$(uname -s | tr '[:upper:]' '[:lower:]')}
case ${2:-$(uname -m)} in x86_64 | amd64) arch=amd64 ;; arm64 | aarch64) arch=arm64 ;; *) arch=${2:-$(uname -m)} ;; esac
name=nfltr-relay-$os-$arch
if [ -n "${NFLTR_RELAY_DIR:-}" ]; then
	[ -x "$NFLTR_RELAY_DIR/$name" ] || {
		echo "fetch-relay: NFLTR_RELAY_DIR $NFLTR_RELAY_DIR has no executable $name: build it from the relay server source (CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -o $NFLTR_RELAY_DIR/$name ./cmd/nfltr-relay) or unset NFLTR_RELAY_DIR for the pinned release" >&2
		exit 1
	}
	echo "fetch-relay: $name from NFLTR_RELAY_DIR $NFLTR_RELAY_DIR, not the pinned $v" >&2
	echo "$NFLTR_RELAY_DIR/$name"
	exit 0
fi
if [ -z "${NFLTR_RELAY_PINNED:-}" ]; then
	for m in "$root"/closed/*/cmd/nfltr-relay; do
		[ -d "$m" ] || continue
		d=${m%/cmd/nfltr-relay}/bin
		mkdir -p "$d"
		tmp=$(mktemp "$d/$name.XXXXXX")
		(cd "$root" && CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -mod=vendor -o "$tmp" "./${m#"$root"/}") >&2 || { rm -f "$tmp"; exit 1; }
		mv -f "$tmp" "$d/$name"
		echo "$d/$name"
		exit 0
	done
fi
sum=$(awk -v n="$name" '$2 == n { print $1 }' "$pin")
[ -n "$sum" ] || { echo "fetch-relay: $v has no $name (scripts/relay-release.pin)" >&2; exit 1; }
cache=${NFLTR_RELAY_CACHE:-$(go env GOCACHE)/nfltr-relay}/$v
mkdir -p "$cache"
bin=$cache/$name
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
if ! [ -f "$bin" ] || [ "$(sha "$bin")" != "$sum" ]; then
	tmp=$(mktemp "$bin.XXXXXX")
	curl -fsSL --retry 3 -o "$tmp" "$base/$v/$name" || { rm -f "$tmp"; exit 1; }
	got=$(sha "$tmp")
	if [ "$got" != "$sum" ]; then
		rm -f "$tmp"
		echo "fetch-relay: $base/$v/$name: sha256 $got, want $sum" >&2
		exit 1
	fi
	chmod 0755 "$tmp"
	mv -f "$tmp" "$bin"
fi
echo "$bin"

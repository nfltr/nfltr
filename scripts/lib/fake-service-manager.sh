#!/usr/bin/env bash
# fake-service-manager.sh: launchctl, systemctl and loginctl for a harness,
# linked under those names ahead of the real ones in
# PATH, so `nfltr daemon install` (and nfltr org init, which runs it) starts
# the job's real command, `nfltr up -c <config dir>/daemon.yaml`, as a
# background process of this machine's NFLTR_CONFIG, and never registers a
# launchd job or systemd unit on the host. Its pid is in
# <config dir>/fake-daemon.pid (the harness stops it), its log
# <config dir>/daemon.log.
set -uo pipefail
dir="$(dirname "${NFLTR_CONFIG:?the fake service manager needs NFLTR_CONFIG}")"
pidf="${dir}/fake-daemon.pid"
running() { [[ -s "${pidf}" ]] && kill -0 "$(cat "${pidf}")" 2>/dev/null; }
stop() { running && kill "$(cat "${pidf}")" 2>/dev/null; rm -f "${pidf}"; return 0; }
start() {
    stop
    # its own session (setsid), as a service's: a terminal's hangup (script(1)'s) does not reach it
    (trap '' HUP && exec perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV' nfltr up -c "${dir}/daemon.yaml") >>"${dir}/daemon.log" 2>&1 </dev/null &
    echo "$!" >"${pidf}"
}
verb="${1:-}"
[[ "${verb}" == --user ]] && shift && verb="${1:-}"
case "$(basename "$0"):${verb}" in
launchctl:bootstrap | launchctl:kickstart | systemctl:restart) start ;;
launchctl:bootout | systemctl:disable | systemctl:stop) stop ;;
launchctl:print) running && echo "state = running" ;;
systemctl:is-active) running && echo active ;;
systemctl:daemon-reload | systemctl:enable | loginctl:*) ;;
*) echo "fake-service-manager: $(basename "$0") $*: not faked" >&2 && exit 1 ;;
esac

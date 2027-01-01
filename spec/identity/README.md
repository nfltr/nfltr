# The nfltr identity/config lifecycle, from the user's side (2026-11-19)

`Identity.tla` is a misuse model: what a user can do to a config and to
the processes holding its credential, and what the CLI must guarantee
whatever order they do it in. It models no wire: the relay
admits an id or not (nfltr-relay's `spec/MachineAuth.tla` owns how).

## `Identity.tla`: state and actions

| Variable | means |
|---|---|
| `relay[h]` | the relay host h's config names (`nfltr login --relay`, default nfltr.xyz) |
| `cert[h]` | the machine certificate in h's config: an id, for one relay, enrolled on one host (`on`: where its key was made; a Copy keeps it) |
| `admits[r]` | the ids relay r admits (enrolled, not revoked); every one is the owner's machine, so these are also the admin machines (may run `nfltr machines …`; nfltr-relay's `orgpeople.Admin`: a machine is admin exactly when its person is the owner or an admin, and a machine of no person is the owner's) |
| `proc[p]` | a long-running process's in-memory credential (`nfltr up`, `http`, `serve`, sidecars) |
| `out` | the last thing the user was told: ok, refused (with the fix it names) or warned; `orig`: on a copy's logout, the host the copy is of |

| Action | command |
|---|---|
| Init | host 1 enrolled at relay 1 (an admin machine); the other hosts fresh |
| Enrol | `nfltr login` (browser, `--code-file`, `--oidc-token`), `nfltr login --relay … --code-file`: only on a config holding no good certificate; the new id is an admin machine at once |
| Replace | `nfltr login --replace`: a good certificate replaced on purpose; the old id stays enrolled until revoked. Only on a copy (it is the fix there): a machine's own good certificate is an admin's and is moved, not replaced (the id stays with the host it was enrolled on) |
| SetRelay | `nfltr login --relay H:P …` without a code, `--reset` |
| Move | a move: a new id (admin at once), then the old id revoked |
| Revoke | `nfltr machines revoke` from an admin machine; the last admin machine is not revoked. Revoking its own id is told as no identity (the config no longer works) |
| Logout | `nfltr logout`: the config forgets its pair; an admin machine (not a copy) first revokes itself, and the last admin machine is refused (fix: enrol another machine, or Move); any other certificate (a copy, or one its relay no longer admits) is only forgotten |
| Copy | the config directory copied to a second machine: commands and processes there work, warned that the config is a copy, naming `--replace` (report finding 16) |
| Run | any one-shot command: `nfltr status`, `services`, `machines`, `pipe` |
| Start | a long-running process starts with the config |
| Restart | a long-running process is stopped and started again |
| Refused | a process whose id the relay no longer admits stops, naming the fix |
| Renew | a running process renews its certificate |

## Invariants

| invariant | means | mutant that breaks it (what happened) |
|---|---|---|
| OkIsTheConfigsIdentity | a command succeeds only as the config's identity at the config's relay, while that relay admits it | `ok-other-relay` |
| RefusalNamesTheFix | every refusal names the command that leaves the state | `no-relay-check` ("machine \"\": HTTP 401"), `raw-401` (fleetcli's bare `HTTP 401`) |
| ConfigChangesOnlyByTheUser | a process never rewrites the config's certificate | `renew-overwrites` (v2.1.68: a renewal over another machine's pair) |
| OperatorRemains | some host still holds an admin credential its relay admits | `login-replaces-working` (login over the admin Mac's certificate: the old id, admitted and admin but held by no config, is counted by the logout, which revokes the real last one), `revoke-last-operator`, `logout-last-operator` (report N12: a logout that does not ask the relay for the account's admin machines) |
| ReplaceIsAnnounced | a process ended by a newer one on the same identity is announced to the user who started the newer one | `silent-replace` (finding 5: today's behaviour) |
| CopyIsNoticed | a command or process never works as a config copied from another host without saying so, with the fix (`--replace` on the copy) | `silent-copy` (finding 16: it worked silently; revoking one cut both) |
| LogoutLeavesTheOriginal | a logout on a copy leaves the machine it was copied from enrolled | `logout-copy-revokes` (report W3: the copy's logout revoked the shared id and cut the original; needs a third host, the other admin machine, so it runs with `Hosts={h1,h2,h3}`) |

Each has a `Witness*` that TLC must violate (`scripts/spec-identity.sh
witnesses`), as do `WitnessRevokedProcess`, `WitnessLogout` (a logout
reached) and `WitnessLogoutLastOperator` (its refusal reached).
`Identity.cfg`: 2 hosts, 2 relays, 3 ids, 2 process slots; 28,044
distinct states, every action taken (`-coverage 1`). A line of
`mutants.txt` may name a constant for its mutant alone (`Name=Value`).
An earlier change (2026-11-29) retired the operator mark: the `Mark` action
and the `ops` variable went, and with them the mutants `move-before-mark`
(move.sh revoking before the new id was marked) and `mark-unheld` (a mark
on an id no config holds), which no longer have a step to break.
The A2A machine keys were deleted end to end (2026-12-03): the `a2a`
variable, ConfigNamesOneMachine and its mutant `login-over-org` went too.

## Running

`scripts/spec-identity.sh ci` (`make spec-identity-ci`, about 25 s on 48
CPUs): coverage, every line of `mutants.txt`, every witness, the
trace fixtures. `make spec-identity-traces` (nightly): below.

## Traces

`cmd/nfltr/internal/machinecli` built `-tags identitytrace` (`trace_on.go`)
writes one JSON line per identity step to `$IDENTITYTRACE/<pid>.ndjson`,
with the config directory `c`: `enrol` (a certificate saved, `good`: the
config held a good one before), `refuse` (an enrolment refused over a good
certificate), `replace` (`--replace` let one through), `verdict` (what
`nfltr status` shows: `has`, `same` relay, `copied` (the host id saved at
enrolment is not this host's), `expired` (lapsed: expired more
than the relay's 90-day renewal grace ago, `machinecli.Lapsed`; one in the
grace renews by itself, so it is admitted and good), `problems`, `fixed`:
every problem names a fix), `logout` (`fleetcli` `logoutRun`, `TraceLogout`:
`copied`, `op` (the relay answered its Fleet listing: an admin machine), `other` (another
admin machine beside it), `revoked`, `forgot`). `TraceIdentity.tla` replays each line through
`Identity.tla`'s rules as a projection on one config: an enrolment over a
good certificate needs a `replace` before it (Enrol/Replace), a refusal
needs a good certificate, a verdict has problems exactly when the
certificate does not work at the config's relay or is a copy (Run, CopyIsNoticed), and each problem
names its fix; a logout revokes only an admin machine's own config with another
admin machine beside it, refuses (forgets nothing) for the last one, and
otherwise only forgets (Logout, LogoutLeavesTheOriginal). A line no rule
takes diverges (Conforms). `traces` fails when no test takes one of the
five events. Each `traces/<Invariant>-*.ndjson`
is a planted bug the check must reject. Not recorded: processes (Start,
Refused, Renew, Restart: relay `client/machinecred`), Move,
Revoke and Copy (outside the CLI), so those actions are checked
only in the model.

## Code map

| model | code |
|---|---|
| Enrol, Replace | `cmd/nfltr/internal/machinecli/machine.go` (`enrol`, `keep`, `RefuseOverGood`), `cmd/nfltr/internal/config/login.go`, `cmd/nfltr/internal/config/set_relay.go` |
| SetRelay | `cmd/nfltr/internal/config/set_relay.go` |
| Run's verdict | `cmd/nfltr/internal/statuscli/status.go`, `cmd/nfltr/internal/machinecli/identity.go` (`Check`), `cmd/nfltr/internal/fleetapi/fleetapi.go` (`Do`) |
| Start, Refused, Renew | `cmd/nfltr/internal/machinecli/credential.go`, `relay/client/machinecred/` (its HTTP connections closing before the certificate they presented expires, the issuer keeper's `closeEarly`, is below these actions: nfltr-relay's MachineAuth spec models it, its invariant KeptConnValid) |
| Start (one process an agent on a machine: ReplaceIsAnnounced) | `cmd/nfltr/internal/agenthold/hold.go`; its holders `cmd/nfltr/internal/upcli/up.go` (up, serve), `cmd/nfltr/internal/tunnelcli/cmd_http.go` (nfltr share, a holder too, was deleted by the v1 cut) |
| Move | the operator's own setup |
| Logout | (on the computer that runs its organisation: `SignOut.tla`, below) `cmd/nfltr/internal/fleetcli/logout.go` (`nfltr logout`: one step here, several removals there, the key last, so a logout stopped or refused between two is finished by the next; a process still writing into the organisation's directory is not modelled: `TestLogoutWhileAProcessWrites`, `TestAuditDoesNotMakeARemovedDirectory`, `TestRenewDoesNotMakeARemovedDirectory`), its trace line `cmd/nfltr/internal/machinecli/trace_on.go` (`TraceLogout`) |
| admin machines (`admits`: every enrolled id is the owner's) | nfltr-relay's `orgpeople.Admin` (outside this repository); `cmd/nfltr/internal/fleetcli/fleet.go` (the listing's `admin` field) |
| Copy noticed (`on`, CopyIsNoticed) | `cmd/nfltr/internal/machinecli/host.go` (the host id saved beside the pair at enrolment, compared by `check` and `For`) |

## Conformance today (2026-11-20)

| invariant | code |
|---|---|
| OkIsTheConfigsIdentity | holds: the relay refuses an id it does not admit; `status` reports a certificate for another relay as a problem |
| RefusalNamesTheFix | holds for `status`, the status ladder, `machines`/`groups`, `services` and enrolment, also when the relay does not answer (`cliutil.RelayUnreachable`); `set-relay --code-file` saves nothing unless the machine enrolled |
| ConfigChangesOnlyByTheUser | `relay/client/machinecred/` renews only its own files (v2.1.68 fix); not re-checked here |
| OperatorRemains | move.sh enrols the new id (admin at once) before it revokes the old; `logout` asks the relay for the account's admin machines and refuses the last one; `--replace` on a machine's own good certificate is not refused yet (open: it leaves an admin id no config holds, which the last-admin checks count) |
| ReplaceIsAnnounced | holds on one machine, more strictly than the model's warning: `up`, `serve`, `http` and `share` refuse a second process of an agent (exit 14) naming the running one; with `--replace` the older one exits 13 saying why (`agenthold`). A copied config on another machine is warned of (CopyIsNoticed), and at the relay still newest-wins per agent |
| CopyIsNoticed | `keep` saves the host id beside the pair; `status` names a copy as a problem with its fix, and every command presenting the certificate (`machinecli.For`) says it once on stderr. `logout` on a copy only forgets (no revoke; LogoutLeavesTheOriginal, traced). Not noticed: a config enrolled before this check or on a host with no id (none saved), and clones that share one id (a VM image) |

## Environment assumptions

| assumption | relied on by | source |
|---|---|---|
| the relay admits exactly the ids enrolled and not revoked; a revoke takes effect at once on that relay | `admits`, Refused | nfltr-relay's `spec/MachineAuth.tla`, `spec/Revocation.tla` |
| one config holds one certificate and key (one pair per config directory) | `cert[h]` | relay `client/machinecert` (`KeyPath`, `CertPath`) |
| the relay keeps the newer session of an agent id and ends the older one | Start | relay-core `core/session` (session replaced by its reconnect) |
| enrolment codes are available to the user (the dashboard, `machines code`, `nfltr-relay machines code`) | Enrol, Replace | `docs/guides`, outside the CLI |

## Open

- `login --replace` on a machine's own good certificate (the model
  allows it only on a copy): the old id stays enrolled and, being the
  owner's, admin, held by no config; the relay counts it as another admin
  machine. Either refuse it (Move instead) or revoke the old id: still to do.
- Traces cover the CLI's enrolment, verdict and logout steps only (above); the
  process steps would need relay `client/machinecred` to record.
- Liveness (from every state a sequence of user steps reaches a working
  config) is checked only as RefusalNamesTheFix plus the guards; a
  `<>Working` property with user fairness is the next step.

## `SignOut.tla`: the organisation's own computer signs out, and in again (2026-12-30)

`nfltr logout` on the computer that runs its organisation moves the issuer's
directory aside with one rename and then ends the session; `nfltr login` of the
same account moves it back. Both can be stopped between any two steps, and the
service manager starts an installed service whenever it is not paused.

| invariant | meaning | mutant |
|---|---|---|
| SignedOutIsSilent | no process holds the keys of an organisation that is signed out: it signs nothing, serves nobody and answers no renewal | `aside-while-serving` |
| OneOfTwoStates | a stop leaves the computer signed in or signed out, never between | `end-first` |
| OnlyItsOwner | only a session of the organisation's account brings it back | `resume-anybody` |
| NothingLost | no organisation is made, joined or put over one that is signed out | `make-beside` |
| GetsInAgain (liveness) | a machine whose certificate ran out meanwhile is renewed after the sign-in with no command of its own | `resume-without-service` |

`scripts/spec-identity.sh signout` checks them, the mutants and the witnesses.

| model | code |
|---|---|
| the question, Pause, End, Forget | `cmd/nfltr/internal/fleetcli/logout.go` (`logoutRun`, `keepOrg`), `agentsvc.Pause` |
| the rename, both ways | `cmd/nfltr/internal/signedout` (`Keep`, `Resume`) under the serve lock and the issuer's store lock |
| whose session it is | `signedout.Kept.Owns`; `cmd/nfltr/internal/config/resume.go` (`resume`, `goesOn`) |
| nothing beside it | `signedout.Refuse` in `main.go` (`inOrg`), `upcli.pairHere` |

Not in the model: the 90 days in which a certificate that ran out is still
renewed (`Keep.tla`), and the issuer's own certificate of 30 days, which the
sign-in names once it ran out (`nfltr org issuer renew`).

## `Keep.tla`: the installed service keeps every credential (2026-11-28)

A member machine's two
credentials with a wall-clock life (`relay`: the relay certificate;
`org`: the organisation certificate with the CRL and root it follows),
the service that runs `nfltr up` there, and the issuer's machine whose
service serves the issuer. Time is in ticks; a keeper reads the wall
clock once a tick and its work takes no time (`Urgent`).

| Variable | means |
|---|---|
| `inst`, `run` | `nfltr daemon install` done; the service's `nfltr up` runs |
| `kept[c]` | a keeper for c runs in that process |
| `life[c]` | wall-clock ticks until c expires (`<= 0` expired, `-Grace` lapsed past the 90-day grace) |
| `wake[c]` | monotonic ticks until c's keeper next reads the clock |
| `okFor[c]` | ticks the process ran with c's source reachable (capped at `Bound`) |
| `relayUp`, `issOn`, `issRun`, `serving` | the relay answers; the issuer's machine is on, its service runs, the issuer is served |
| `ver`, `pver` | the installed binary's version, the running process's |

| Action | is |
|---|---|
| Install, Uninstall | `nfltr daemon install`, `uninstall` (the job file written and loaded; unloaded, its process stopped, the file removed) |
| Start | the service manager starts `nfltr up` (launchd `RunAtLoad`/`KeepAlive`, systemd `Restart=always`, linger) |
| Reboot | reboot, crash, kill: the process is gone |
| Keep(c) | c's keeper reads the clock: waits, renews (also expired, within the grace), or retries with backoff |
| Tick, Sleep(k) | both clocks advance; the wall clock jumps k with the timers standing still |
| RelayDown/Back, IssuerOff/On, IssuerStart | outages; the issuer machine's service starts |
| Update | `nfltr update --apply`: the binary replaced, the service restarted |

| invariant / property | means | mutant (incident) |
|---|---|---|
| KeptWithinBound | a credential whose source answered for `Bound` ticks while the service ran is valid, unless it lapsed | `timer-not-rearmed-after-sleep` (2026-11-18, one `time.After` across a 9.8 h sleep), `renew-failure-fatal` (2026-11-19), `org-cred-unkept` |
| IssuerServedWhileRunning | the issuer's machine's service serves the issuer while it runs | `issuer-unserved` |
| RunsTheInstalledBinary | the service runs the installed binary | `update-no-restart` (the access agent ran an old binary for days) |
| NoOrphan | no service process after uninstall | `uninstall-leaves-process` |
| Renews (liveness) | a running service with a reachable source renews an expired credential, once its keeper read the clock after the outage, before it lapses | `renew-failure-fatal` |
| ServiceReturns (liveness) | the service comes back after a reboot | |

Witnesses (`WitnessKept`, `WitnessRetried`, `WitnessIssuerBack`,
`WitnessUpdated`, `WitnessUninstalled`) are violated. `Keep.cfg`: Life 4,
Grace 3, Bound 2, every action taken (`-coverage 1`); `KeepLive.cfg`: the
liveness properties under weak fairness of Tick, Start, IssuerStart and
Keep. `scripts/spec-identity.sh keep` (in `ci`).

Environment assumptions: a keeper reads the wall clock at least once a
tick (relay `client/machinecert` `MaxSleep`, `org/orgenrol` `wakeEvery`:
1 min) and retries a failed renewal with backoff under a tick
(`RetryMax` 30 min); the relay and the issuer renew an expired credential
within the grace; launchd and
systemd restart a job that exits and start it at boot/login (launchd.plist
`KeepAlive`, systemd.service `Restart=`, `loginctl enable-linger`); an
organisation renewal's relay sign-in renews itself (machinecred at the
handshake), so `org` depends on the issuer only.

Code map:

| model | code |
|---|---|
| Install, Uninstall, Start's job | `cmd/nfltr/internal/agentsvc/` |
| Start's keepers, IssuerStart | `cmd/nfltr/internal/upcli/up.go` (`RenewOrgRelay`, `KeepOrgMachine`, `ServeOrgIssuer`), `cmd/nfltr/internal/transportcli/org_keep.go` |
| Keep(c) | `relay/client/machinecert/loop.go`, `relay/org/orgenrol/machine.go` (`Keeper.Run`) |
| Update | `cmd/nfltr/internal/updatecli/update.go` (`updateRestartService`) |

Traces: none yet. The keepers run in the relay SDK; a recorder needs an
observer there (`machinecert.Loop` and `orgenrol.Keeper`: one event
callback), then `TraceKeep.tla` over its lines (follow-up, decision doc).

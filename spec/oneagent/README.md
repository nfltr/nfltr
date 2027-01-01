# One nfltr agent per machine (2026-11-25)

`OneAgent.tla` models the design of
one agent process per
machine (per user's config) holds the identity and a pool of relay and
direct connections; local applications attach over a local socket and open
their sessions through it. It is the design's check before any code: the
agent does not exist yet, so there is no recorder (see "Traces").

The layers below are modelled only by what their specs guarantee:

| assumed | owner spec |
|---|---|
| a session's bytes arrive in order on one connection; credit per session | link `spec/Link.tla`, `LinkSession.tla` |
| a connection that ends ends its sessions with an error at both ends | link `Link.tla`; relay `spec/AgentStop.tla` (the relay resets a vanished agent's sessions) |
| a session's wait for a turn on a shared connection is bounded by the others' windows | link `CreditGrow.tla` (`TurnBound`) |
| a move to a direct path is drain-then-switch; a direct path's death falls back to the relay | link `DirectPath.tla` |
| the relay refuses a revoked machine certificate at the handshake | nfltr-relay's `spec/MachineAuth.tla` |
| one process per agent id per machine (the kernel releases a lock however its holder ends) | relay-core `spec/Takeover.tla`; nfltr `agenthold` |

## `OneAgent.tla`: state and actions

| Variable | means |
|---|---|
| `ag` | the agent: `up`, `drain` (an upgrade: GOAWAY sent, open sessions run), `down` |
| `att[a]` | application a: `off`, `on` (attached), `gone` (exited, not yet reaped) |
| `want[a]` | an open a asked for and was not answered: `int` (interactive) or `bulk` |
| `wq[k]` | the apps waiting for an open of class k, in arrival order (the agent serves opens first come, first served) |
| `ss[s]` | a session: `st` (free, open, cut), its app, class, connection, bytes `sent` and delivered (`dlv`) |
| `cs[c]` | a pool connection: free or up, its class and path (relay, direct) |
| `q[c]` | the bytes `<<s, n>>` on connection c toward the peer |
| `id`, `known` | the identity revoked at the relay; the agent knows it (kept on disk) |
| `learned`, `seen` | ghosts: the agent ever knew; seen so far: a key presented after it knew, a byte out of order, an end told clean with bytes missing, a restart, a cut told, a clean end on a direct path or in a drain |

| Action | what happens (in the design) |
|---|---|
| `Attach` | an app connects to the agent's socket; the agent admits it by its peer credentials (`Allowed`) |
| `Want` | an app asks for a session, interactive or bulk |
| `Write` | the app writes its next byte; the agent puts it on the session's connection |
| `End` | both directions ended and the peer took every byte (pipe's clean end): both ends told clean, the slot free again |
| `Exit` | the app exits; its local connection closes |
| `Open` | the agent answers the first waiting open of a class: a slot, a connection with room of the class, within the app's quota |
| `Refuse` | an open over the app's quota is answered with its code |
| `Dial` | a new relay connection, presenting the machine key: for the first waiting open of a class, under its quota, that no connection has room for, or to stay online (the agent keeps one relay connection while it runs); refused when revoked (how a revocation may be learned) |
| `DirectUp` | a direct path to the peer is up: a connection of its own |
| `Deliver` | the peer receives the next byte of a connection |
| `Move` | a session moves from the relay to a direct connection, once its relay bytes were delivered |
| `Retire` | an idle connection closes, never the last one, never one an open waits for |
| `Reap` | an exited app's sessions are reset at the peer at once and their slots freed; its registrations go |
| `Tell` | a cut session's code reaches both ends: the app's local link errors the session, the relay resets the peer's; the slot is free again |
| `Learn`, `Revoked` | the agent learns the revocation (push, CRL, refusal): every session cut, no connection up |
| `Revoke` | the environment: the identity is revoked |
| `ConnDies` | a relay connection dies (relay loss, network change): its sessions end with a code |
| `Crash` | the agent dies: the kernel closes every socket |
| `Drain` | an upgrade starts: GOAWAY to the apps and the relay; open sessions run on |
| `DrainEnd` | the drain bound: what is still open ends with a code (a reset, never a FIN) |
| `Start` | the service manager starts the agent (the new binary) |

## Invariants and properties

| name | means | mutant (`mutants.txt`) |
|---|---|---|
| `OnlyAllowed` | only an app the local policy admits is attached | `no-peercred` |
| `NoLostSession` | an open session always has a running agent and a live connection under it | `restart-silent` |
| `InOrder` | the peer receives each session's bytes in order, across a pool move too | `move-no-drain` |
| `NoCleanCut` | an end told clean means every byte arrived: a cut is told as a code at both ends, never as a clean end | `upgrade-fin` |
| `NoPresentAfterRevoke` | the key is never presented once the agent knew it revoked, also after a restart | `present-after-revoke`, `forget-revoke` |
| `RevokedNothingOpen` | a known revocation leaves no session open | `revoke-keeps` |
| `BulkApart` | a bulk session never shares its connection | `bulk-shares` |
| `Bounded` | sessions per app (Quota) and per connection (Cap) are bounded | (the quota and room guards) |
| `NoStarvation` (liveness) | every open an admitted app asks for is answered: a session or its quota's code | `no-quota`, `retire-waited` |
| `AppExitReaps` (liveness) | an exited app's sessions all end | `no-reap` |
| `RevokeEnds` (liveness) | a revocation ends every session | (Learn's fairness) |

Witnesses (each must be violated): `WitnessMovedClean` (a session moved to
a direct path ends clean), `WitnessDrainedClean` (a session ends clean
during a drain), `WitnessCrashTold` (both ends told a code after a crash),
`WitnessRevokedCut`, `WitnessBulkBesideInt`, `WitnessReattached` (a session
open after a restart), `WitnessQuotaFull`.

Configs (2 apps, 2 session slots, 2 connections (3 in the liveness model), Cap 2, Quota 1;
`Env` picks the environment events a config explores and `Classes` the
session classes, so each stays small; the safety configs use symmetry over
sessions and connections):

| config | explores | checks |
|---|---|---|
| `OneAgent.cfg` | the lifecycle: crash, upgrade (drain), revoke; interactive sessions, 1 byte each, 2 events | every invariant, `-coverage 1` |
| `OneAgentPool.cfg` | the pool: relay connection loss, direct paths and moves; interactive and bulk, 2 bytes per session (ordering), 2 events | every invariant, `-coverage 1` |
| `OneAgentLive.cfg` | revoke only (no other event), 3 connections (a pool that may grow past one per class) | the liveness properties |

An action is covered when either of the first two takes it. A mutant line
names its config and may set a constant for itself (`no-peercred` needs an
app outside `Allowed`).

## Running

`scripts/spec-oneagent.sh ci` (`make spec-oneagent-ci`): coverage, the
liveness model, every mutant, every witness.

## Traces

None yet: the agent has no code. The first code change adds `TraceOneAgent.tla` and the agent's recorder behind the
`oneagenttrace` build tag: one NDJSON line per action of the table above
(attach, want, open, refuse, write, deliver, move, end, exit, reap, cut,
tell, dial, learn, drain, start), each with the agent's and the app's
vector clocks (`internal/platform/vclog`), since an app and the agent are
two processes; `make spec-oneagent-traces` checks the agent package's tests
against it.

## Environment assumptions

| assumption | source |
|---|---|
| the kernel closes every socket of a process that dies, however it dies | POSIX `_exit(2)`; Windows `TerminateProcess` closes handles |
| a peer's credentials on a Unix socket are the kernel's, not the peer's word | Linux `SO_PEERCRED` (unix(7)); macOS/BSD `LOCAL_PEERCRED`, `getpeereid(3)`; Windows `GetNamedPipeClientProcessId` and the pipe's DACL |
| a byte stream on one connection is ordered | TCP (RFC 9293), QUIC streams (RFC 9000 2.2), link `WIRE.md` |
| the service manager restarts a dead agent | launchd `KeepAlive`, systemd `Restart=on-failure`, the Windows SCM recovery actions |
| a file written and renamed survives a crash (the known revocation) | `rename(2)` after `fsync(2)` |

## Code map

| model | code |
|---|---|
| one agent per config (the singleton) | `cmd/nfltr/internal/agenthold/hold.go` (today: one process per agent id; the agent's lock replaces it) |
| the identity keeper inside the agent | `cmd/nfltr/internal/transportcli/org_keep.go`, `cmd/nfltr/internal/machinecli/credential.go` |
| the local socket (Attach's peer check) | `cmd/nfltr/internal/localendpoint/unix_unix.go`, `cmd/nfltr/internal/localendpoint/pipe_windows.go` |

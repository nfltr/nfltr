# Fleet Management — Labels and Machine Enrolment

> Group agents by Kubernetes-style labels; machines join the account by enrolment.

---

## Table of Contents

1. [Overview](#overview)
2. [Labels & Selectors](#labels--selectors)
3. [Machine Enrolment](#machine-enrolment)
4. [Dashboard Fleet Overview API](#dashboard-fleet-overview-api)
5. [Client SDK](#client-sdk)
6. [Limits](#limits)

---

## Overview

Agents carry `key=value` labels (`fleet=hvac,zone=building-a`) set at connect
time. The dashboard groups and filters agents by label; machines join by
enrolment and authenticate with a certificate. A label is only a
label: the relay does not route requests by it (an implicit `pool=` route and
the FleetInvoke fan-out RPC were deleted with the relay core cut). Address agents by id;
send one command to many agents from your own controller.

---

## Labels & Selectors

### Agent Labels

Labels are **immutable for the lifetime of a connection**. To change labels, the
agent must reconnect with new values.

Labels are transmitted as the `x-agent-labels` gRPC metadata header:

```
x-agent-labels: {"firmware":"v2.1","fleet":"hvac","zone":"building-a"}
```

**Parsing rules** (`internal/platform/agentwire`, the one owner of the
encoding for every sender — `rpcclient.WithLabels`, `pkg/agent.WithLabels`,
`nfltr http|tcp|grpc|shell|wg --labels` — and for the relay and the API-key
interceptor):
- One JSON object of string values: a value keeps `,` and `=` (e.g.
  `nfltr.machine.resources=cpu:16,mem:64GB`)
- Anything else (`key=value` pairs, a non-string value) carries no labels
- Multiple `x-agent-labels` header values are merged by the relay

### Fleet Selector

A selector (the dashboard's label filter) specifies which labels
an agent must have. **All** selector key-value pairs must match (AND
semantics). An empty selector matches all agents.

**Examples:**

| Selector | Matches |
|----------|---------|
| `{}` (empty) | All agents |
| `{fleet: hvac}` | All agents with `fleet=hvac` label |
| `{fleet: hvac, zone: building-a}` | Agents with both `fleet=hvac` AND `zone=building-a` |
| `{firmware: v2.1}` | All agents with `firmware=v2.1` regardless of fleet |

---

## Machine Enrolment

A machine joins the account by enrolment. The dashboard's Fleet view has an
**Add machine** card; it shows its code once:

| Form | Fields | Use |
|---|---|---|
| Enrol code | machine name, group | Single use, valid 15 minutes. On the machine: `nfltr login --code-file -` |

Enrolment makes the machine's key on the machine; the key never leaves it and
is never printed. The machine gets a certificate naming it by its machine id;
`nfltr http`, `up`, `pipe`, `serve` and `node`
present it instead of an API key and renew it before it expires (24 h);
`nfltr login` saves one the same way when the relay issues them. A
machine without a certificate signs in with its API key. A refused
certificate (revoked, expired) ends the command with an error naming
`nfltr login`; the key is never tried in its place. `nfltr status [--json]` shows the
machine's id, name, group and certificate expiry.

A CI job or cloud VM can enrol with its platform's OIDC token instead
(GitHub Actions, Kubernetes service account tokens, GCP identity tokens).
In the Groups view, add a workload rule to the group: the issuer (an
`https://` URL), the exact subject (e.g.
`repo:acme/app:ref:refs/heads/main`) and the claim whose value names the
machine (a lowercase name, e.g. a pod name). The rule's id (`wlr_...`) is
the audience the workload asks its platform for; a token enrols only into
the account whose rule its audience names, and each token enrols once.
On the workload: `nfltr login --oidc-token <file>` (`-` reads
stdin; the token is never on the command line or printed). Removing a rule
stops new enrolments by it; machines it enrolled stay until revoked.

### Groups and reach

A group's machines reach each other and nothing outside the group; reach
rules (the dashboard's Groups view) open more. Groups never reach another
account.

---

### Dashboard Fleet Overview API

```
GET  /api/v1/dashboard/fleet-overview
```

It returns agents grouped by label values:

```json
{
  "groups": [
    {"label": "fleet", "value": "hvac", "count": 5, "agents": ["sensor-1", "sensor-2", ...]},
    {"label": "zone", "value": "building-a", "count": 3, "agents": ["sensor-1", "sensor-3", ...]}
  ],
  "label_keys": ["fleet", "zone", "env"],
  "total_agents": 12,
  "labeled_agents": 10,
  "unlabeled_agents": 2
}
```

---

## Client SDK

### Agent Side — Connecting with Labels

```go
agent, err := rpcclient.Dial(ctx, "rpc-server:9090",
    rpcclient.WithAgentID("sensor-42"),
    rpcclient.WithAPIKey(apiKey),
    rpcclient.WithLabels(map[string]string{
        "fleet":    "hvac",
        "zone":     "building-a",
        "firmware": "v2.1",
    }),
)
```

Labels are transmitted as `x-agent-labels: {"firmware":"v2.1","fleet":"hvac","zone":"building-a"}`
in the gRPC metadata for the `AgentTunnel` stream.

---

## Limits

### A fleet's return after a relay restart

An agent is back within a second of a relay that answers it: while the
relay's port refuses, the agent redials at most a second apart.

A relay that restarts under a large fleet gets every agent's connection
within the same second, and gives each one 10 s for its handshake. A
connection the relay takes and ends unanswered after 5 s or more is the
sign that it has more than it can answer. The agent then waits a random
time of up to 10 s before its next connection, and up to twice as long
after each further unanswered one, 5 minutes at most. The fleet's
connections spread out until the relay answers them as they come.

Measured in a simulated network (`TestFleetReturnsAfterARelayRestart`):
1,000 agents are all back 49 s after a relay that finishes 50 handshakes
a second, and 2 to 2.5 minutes after one that finishes 30 (60 runs).

A network that swallows packets is told apart: nothing comes back on it,
not even the relay's end of the connection. The agent gives a connection
15 s, and up to 35 s after a silent one, and keeps one under way, so it
has its relay back within 3 s of the network's return
(`TestNetworkBackIsUsedAtOnce`). Up to 10 s more pass when the network
returns just as the relay's 10 s for the first connection end.

This relies on the relay ending unanswered connections within 15 s
(`grpc.connection_timeout`, 10 s by default). With a longer limit a fleet's
connections spread over 20 s at most, and a large fleet may not return.

The price of the 5 minute ceiling: after a relay took connections and
ended them unanswered for about three minutes on end, an agent can be
back up to 5 minutes after the relay answers again. A relay in that state
is broken, and getting a large fleet back to a working relay matters
more.

# Fleet Management Tutorial

> A practical guide to machine enrolment, agent labels, groups and
> multi-tenant isolation. For the reference specification, see
> [fleet.md](fleet.md).

---

## Table of Contents

1. [What Is Fleet Management?](#what-is-fleet-management)
2. [Core Concepts](#core-concepts)
3. [Agent Identity](#agent-identity)
4. [Enrolling Machines](#enrolling-machines)
5. [Connecting Agents with Labels](#connecting-agents-with-labels)
6. [Multi-Tenant Isolation](#multi-tenant-isolation)
7. [Dashboard UI](#dashboard-ui)
8. [Use Cases](#use-cases)
9. [Security Best Practices](#security-best-practices)
10. [Troubleshooting](#troubleshooting)

---

## What Is Fleet Management?

Fleet management lets you control **groups of agents** with a single
operation instead of addressing each agent individually. Think of it as
Kubernetes node labels applied to your tunnel agents:

- **Label** agents at connect time (e.g. `fleet=hvac`, `zone=building-a`)
- **Select** groups with label selectors (AND semantics)
- **Filter** agents by label on the dashboard
- **Enrol** many machines into a group with one enrol token

This is essential for IoT deployments, edge computing, and any scenario
where you manage tens to thousands of agents.

---

## Core Concepts

| Concept | Description |
|---------|-------------|
| **Agent ID (AgentID)** | Unique identifier for each agent — auto-generated from hostname + hardware fingerprint |
| **API Key** | Per-agent credential — one key authenticates exactly one agent; what a machine without a certificate signs in with |
| **Machine certificate** | Issued at enrolment, names the machine by its id; the machine's key never leaves it |
| **Group** | Set of enrolled machines that reach each other and nothing outside |
| **Reach rule** | Opens reach beyond a group (dashboard Groups view); never to another account |
| **Labels** | Key-value pairs attached by an agent at connect time |
| **Tenant Isolation** | Agents owned by different users cannot communicate via A2A |

---

## Agent Identity

Every agent generates its own identity automatically. The nfltr binary
computes a stable agent ID from the machine's hostname and hardware
fingerprint:

```
Format: <hostname>-<4hex>
Example: devbox-a3f1, rpi-sensor-02-c7b8
```

This means:

- **No manual ID assignment** — each machine gets a unique, human-readable ID
- **Stable across restarts** — same machine always generates the same ID
- **Override when needed** — set `AGENT_ID` env var or `--agent-id` flag

### One API Key, One Agent

Each API key authenticates exactly one agent. When you generate a key in the
dashboard, you name it: the agent ID is required, and the server refuses an
empty one rather than inventing a name.

You cannot use the same API key for multiple agents. If you need to replace
an agent's key, revoke the old one and generate a new one.

### Per-User Agent Namespacing

Agent IDs are unique within each user's scope:
- User Alice can have an agent named `sensor-01`
- User Bob can also have an agent named `sensor-01`
- These are distinct agents, each with their own API key
- Alice's agents can only talk to Alice's other agents (A2A isolation)

---

## Enrolling Machines

The dashboard's Fleet view has an **Add machine** card with two forms. Each
shows its code or token once.

### One machine: enrol code

The **Enrol code** form takes a machine name and a group. The code is single
use and valid for 15 minutes. On the machine:

```bash
nfltr login --code-file -
```

### Workloads: OIDC token

A workload (a CI job, a cloud VM) enrols with its OIDC token:

```bash
nfltr login --oidc-token <file>
```

`-` reads the token from stdin.

### What enrolment gives the machine

Enrolment makes the machine's key on the machine; the key never leaves it and
is never printed. The machine gets a certificate naming it by its machine id.
`nfltr http`, `up`, `serve`, `pipe` and `node`
present it instead of an API key and renew it before it expires (24 h);
`nfltr login` saves one the same way when the relay issues them. A
machine without a certificate signs in with its API key. A refused
certificate (revoked, expired) ends the command with an error naming
`nfltr login`; the key is never tried in its place.

```bash
nfltr status          # id, name, group, certificate expiry
nfltr status --json
```

### Groups and reach

A group's machines reach each other and nothing outside the group. Reach
rules in the dashboard's Groups view open more. Groups never reach another
account.

---

## Connecting Agents with Labels

Agents attach labels when they connect.

### Using the rpcclient SDK

```go
import "github.com/nfltr/nfltr/relay/client/rpcclient"

// Certificate files as nfltr login keeps them.
a, err := rpcclient.Dial(ctx, "nfltr.xyz:443",
    rpcclient.WithAgentID("hvac-01"),
    rpcclient.WithClientCert(certFile, keyFile, ""),
    rpcclient.WithLabels(map[string]string{
        "fleet": "hvac",
        "zone":  "building-a",
        "model": "t-800",
    }),
)
```

### Using the agent SDK

```go
import "github.com/nfltr/nfltr/relay/client/agent"

a := agent.New(agent.Config{
    ServerAddr: "nfltr.xyz:443",
    AgentID:    "hvac-01",
    TLSConfig:  &tls.Config{Certificates: []tls.Certificate{machine}},
}, agent.WithLabels(map[string]string{
    "fleet": "hvac",
    "zone":  "building-a",
}))
```

### Label Format Rules

- Labels are `key=value` pairs sent via the `x-agent-labels` gRPC header as a JSON object, so a value may contain `,` or `=`
- Keys and values are trimmed of whitespace
- Keys: max 64 characters, must not be empty
- Values: max 256 characters
- Maximum 20 labels per agent
- Multiple labels separated by commas: `fleet=hvac,zone=building-a,model=t-800`

---

## Multi-Tenant Isolation

When the server is configured with user management (OAuth), agents are
scoped to their owning user. This enforcement happens at two levels:

### Agent Ownership

- Each API key is generated by a specific user
- The agent authenticated by that key is **owned** by that user
- Ownership is tracked in the SQL key store (`users` and `user_agents` tables)
- An agent can only be owned by one user at a time

### A2A Tenant Isolation

Agents can only communicate (A2A) with other agents owned by the **same
user**:

```
Alice owns: agent-a1, agent-a2
Bob owns:   agent-b1, agent-b2

✓ agent-a1 → agent-a2  (same owner: Alice)
✓ agent-b1 → agent-b2  (same owner: Bob)
✗ agent-a1 → agent-b1  (different owners — DENIED)
```

The server checks ownership when routing A2A messages. If the source and
target agents belong to different users, the request is rejected with
`PermissionDenied`.

**Self-hosted deployments** without OAuth have no user scoping — all agents
can communicate freely (backward-compatible behavior).

### How It Works

1. When an agent connects, the server resolves its owner from the user store (`user_agents`)
2. Owner is cached in the dispatcher for fast lookups
3. On every A2A message, the server compares source and target owners
4. Mismatched owners → error sent back to source agent

---

## Dashboard UI

The dashboard provides a visual interface for fleet management
(admin users only).

### Fleet Overview Card

The **Fleet Overview** card (click to expand) shows a real-time view of
your fleet:

- **Stats row**: total agents, labeled agents, unlabeled agents — at a glance
- **Label key tabs**: click a label key (e.g. `fleet`, `zone`, `env`) to
  filter the grid to groups using that key
- **Fleet group grid**: each card shows a `key=value` combination, the
  count of matching agents, and a preview of agent IDs. Click a group
  card to:
  - Filter the Connected Agents list to that group

### Agent Label Filtering

The Connected Agents card has a **label filter** bar:

```
Filter: fleet=hvac,zone=building-a    [Filter] [Clear]
```

- Type any label selector (comma-separated `key=value` pairs)
- Press **Filter** to show only matching agents
- The agent count updates to show `filtered/total` (e.g. `3/12`)
- Press **Clear** to reset
- **Click any label badge** on an agent card to instantly filter by that
  label

### Access Control

Fleet management cards are restricted to **super-admin** users. Cards
are hidden from non-admin users automatically.

### API Endpoints (Dashboard)

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/api/v1/dashboard/fleet-overview` | GET | Fleet groups, label inventory, stats |

---

## Use Cases

### IoT Sensor Monitoring

Enrol hundreds of sensors with one enrol token whose group and labels
describe their function:

```
Enrol token: group=sensors, labels fleet=sensor
Agent Labels: fleet=sensor, type=temperature, zone=warehouse-3
```

### Edge Computing

Run compute agents across multiple locations:

```
Enrol token: group=compute, labels fleet=compute
Agent Labels: fleet=compute, gpu=a100
```

### Development/Staging Environments

Separate groups for dev and prod:

```
Group dev:  machines enrolled with the dev enrol token
Group prod: machines enrolled with the prod enrol token

Dev machines do not reach prod machines unless a reach rule opens it.
```

### Multi-Tenant SaaS

Each customer has their own account. Tenant isolation ensures:
- Customer A's agents cannot access Customer B's agents
- A2A communication is scoped within each tenant
- Groups never reach another account

### Homelab

Single-user deployment where you label agents by function:

```
Labels: role=nas, location=closet
Labels: role=pi-hole, location=office
Labels: role=home-assistant, location=living-room
```

---

## Security Best Practices

1. **Short validity**: an enrol code lasts 15 minutes; give an enrol token
   the fewest days it needs (at most 30) and the fewest machines
2. **Token file**: keep an enrol token in a file only you can read; it is
   never on the command line
3. **Groups**: one group per environment (dev/staging/prod); open more only
   with reach rules
4. **Label Hygiene**: establish naming conventions for label keys
   (e.g. `fleet`, `zone`, `env`, `role`)

---

## Troubleshooting

### Machine Cannot Enrol

1. **Enrol code**: single use and valid 15 minutes — create a new one
2. **Enrol token**: check its validity in days and that it has not enrolled
   its maximum number of machines
3. **Certificate**: `nfltr status` shows the machine's group and
   certificate expiry

### A2A Messages Denied

1. **Check ownership**: both agents must belong to the same user
2. **Self-hosted**: ensure OAuth is configured if tenant isolation is expected
3. **Unowned agents**: agents without an owner can communicate with each other
   but not with owned agents

---

## Quick Demo — Enrol a Machine

1. In the dashboard's Fleet view, **Add machine** → **Enrol code**: machine
   name `demo-1`, group `demo`. Copy the code shown.
2. On the machine:

   ```bash
   nfltr login --code-file -
   nfltr status
   ```

3. Start an agent with labels:

   ```bash
   nfltr http 8080 --labels fleet=demo,env=dev,role=web
   ```

4. In the dashboard, **Connected Agents** shows the agent with its label
   badges; click a badge (e.g. `env=dev`) to filter, and **Fleet Overview**
   shows its groups.

---

## Label Naming Conventions

Establish consistent label names across your fleet:

| Key | Purpose | Example Values |
|-----|---------|---------------|
| `fleet` | Top-level fleet group | `hvac`, `sensors`, `gateways` |
| `env` | Environment | `dev`, `staging`, `prod` |
| `zone` | Physical/logical zone | `building-a`, `us-east-1`, `office` |
| `role` | Agent function | `web`, `api`, `worker`, `monitor` |
| `tier` | Service tier | `free`, `pro`, `enterprise` |
| `version` | Software version | `v1.2.0`, `canary` |
| `owner` | Team or owner | `platform`, `ml-team` |

### Rules

- Keys: lowercase, hyphens allowed, no spaces (e.g. `gpu-type`)
- Values: lowercase, hyphens and dots allowed (e.g. `us-east-1`)
- Labels are **immutable** per connection — changing labels requires
  reconnecting the agent
- Maximum 20 labels per agent
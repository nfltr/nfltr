# nfltr WebAssembly (WASM) Guide

`nfltr` can be compiled to WebAssembly using the WASI (WebAssembly System
Interface) target. The single `nfltr.wasm` binary includes all subcommands
— the same binary, the same flags — just running inside a WASM runtime
instead of natively.

## Building

```bash
# Build the WASM binary (included in make agent-artifacts)
make agent-artifacts

# Or build just the WASM binary directly
CGO_ENABLED=0 GOOS=wasip1 GOARCH=wasm go build -mod vendor \
  -o bin/nfltr.wasm ./cmd/nfltr
```

Output: `bin/nfltr.wasm` (~46 MB)

## Running

Any WASI-compatible runtime works. Common choices:

```bash
# wasmtime (recommended): the machine's config dir, where its certificate lives
wasmtime --inherit-network --dir=$HOME/.config/nfltr::/config --env NFLTR_CONFIG=/config/nfltr.json \
  nfltr.wasm -- http 8080

# wazero
wazero run -listen :0 -mount $HOME/.config/nfltr:/config -env NFLTR_CONFIG=/config/nfltr.json \
  nfltr.wasm http 8080

# wasmer
wasmer --net --mapdir /config:$HOME/.config/nfltr --env NFLTR_CONFIG=/config/nfltr.json \
  nfltr.wasm -- http 8080
```

---

## WASI Permissions

WASM runtimes sandbox execution by default — the binary starts with **zero
access** to the network, filesystem, and environment. You must explicitly
grant each capability. This is the key security advantage of running agents
as WASM: each subcommand gets only the permissions it actually needs.

### Permission Types

| Permission | wasmtime | wazero | wasmer | Purpose |
|------------|----------|--------|--------|---------|
| **Outbound network** | `--inherit-network` | `-listen :0` | `--net` | TCP connections to the relay server |
| **Env vars (all)** | `--inherit-env` | `-env-inherit` | `--env` (per-var) | Pass `NFLTR_CONFIG`, server address, etc. |
| **Env var (specific)** | `--env KEY=val` | `-env KEY=val` | `--env KEY=val` | Grant only named variables |
| **Filesystem (read)** | `--dir=path` | `-mount path` | `--mapdir /guest:path` | Read capture files, certs, config |
| **Filesystem (write)** | `--dir=path` | `-mount path` | `--mapdir /guest:path` | Write config, the renewed machine certificate |
| **Stdout/Stderr** | always granted | always granted | always granted | Console output |

### Principle of Least Privilege

Grant only what the subcommand needs. The tables below show the **minimum
required permissions** for each subcommand. Anything not listed should be
left denied.

---

## Subcommand Reference

### Quick Permission Matrix

| Subcommand | Network | Env Vars | Filesystem | Notes |
|------------|---------|----------|------------|-------|
| `http` | **required** | `NFLTR_CONFIG` | config dir (read+write) | the machine certificate |
| `tcp` | **required** | `NFLTR_CONFIG` | config dir (read+write) | the machine certificate |
| `grpc` | **required** | `NFLTR_CONFIG` | config dir (read+write) | the machine certificate |
| `status` | **required** | `NFLTR_CONFIG` | config dir (read) | certificate optional |
| `diagnose` | **required** | — | — | no auth needed |
| `replay` | **required** | — | capture file (read) | |
| `tail` | **required** | `NFLTR_CONFIG` | config dir (read+write), log file (read) | |
| `config` | — | — | config dir (read+write) | no network needed |
| `version` | — | — | — | stdout only |

---

### `http` — HTTP Tunnel

Expose a local HTTP service through an encrypted tunnel.

**Minimum permissions:** network, the config dir (`NFLTR_CONFIG`)

```bash
wasmtime \
  --inherit-network \
  --dir=$HOME/.config/nfltr::/config --env NFLTR_CONFIG=/config/nfltr.json \
  nfltr.wasm -- http 8080
```

With mTLS (adds filesystem for certs):

```bash
wasmtime \
  --inherit-network \
  --dir=/etc/agent \
  nfltr.wasm -- http 8080 \
    -server rpc.example.com:9090 \
    -tls-cert /etc/agent/client.crt \
    -tls-key /etc/agent/client.key \
    -tls-ca /etc/agent/ca.crt
```

| Permission | Required | Why |
|------------|----------|-----|
| Network | **yes** | gRPC connection to relay server |
| `NFLTR_CONFIG` + its directory (read+write) | **yes** | The machine certificate (`nfltr login`), renewed in place |
| Filesystem | only for mTLS | Read TLS cert/key/CA files |

| Flag | Required | Default | Description |
|------|----------|---------|-------------|
| `-server` | no | `nfltr.xyz:443` | Relay address |
| `-name` | no | auto-generated | Agent identity |
| `-share` | no | `true` | Request public share URL |
| `-no-share` | no | `false` | Disable share URL |
| `-route` | no | — | Path route `/prefix=port` (repeatable) |
| `-labels` | no | — | Fleet labels `key=value,...` |
| `-verbose` | no | `false` | Verbose request logging |

Positional: `[port|url]` — defaults to `http://localhost:8080`

---

### `tcp` — TCP Tunnel

Expose a local TCP port (SSH, databases, etc.).

**Minimum permissions:** network, the config dir (`NFLTR_CONFIG`)

```bash
wasmtime \
  --inherit-network \
  --dir=$HOME/.config/nfltr::/config --env NFLTR_CONFIG=/config/nfltr.json \
  nfltr.wasm -- tcp 22
```

| Permission | Required | Why |
|------------|----------|-----|
| Network | **yes** | gRPC connection to relay server |
| `NFLTR_CONFIG` + its directory (read+write) | **yes** | The machine certificate (`nfltr login`), renewed in place |
| Filesystem | only for mTLS | Read TLS cert/key/CA files |

| Flag | Required | Default | Description |
|------|----------|---------|-------------|
| `-server` | no | `nfltr.xyz:443` | Relay address |
| `-name` | no | auto-generated | Agent identity |
| `-forward` | no | — | Forward to `host:port` instead of localhost |
| `-labels` | no | — | Fleet labels `key=value,...` |
| `-verbose` | no | `false` | Verbose logging |

Positional: `<port>` (required) — local TCP port

---

### `grpc` — gRPC Tunnel

Expose a local gRPC service.

**Minimum permissions:** network, the config dir (`NFLTR_CONFIG`)

```bash
wasmtime \
  --inherit-network \
  --dir=$HOME/.config/nfltr::/config --env NFLTR_CONFIG=/config/nfltr.json \
  nfltr.wasm -- grpc 50051
```

| Permission | Required | Why |
|------------|----------|-----|
| Network | **yes** | gRPC connection to relay server |
| `NFLTR_CONFIG` + its directory (read+write) | **yes** | The machine certificate (`nfltr login`), renewed in place |
| Filesystem | only for mTLS | Read TLS cert/key/CA files |

| Flag | Required | Default | Description |
|------|----------|---------|-------------|
| `-server` | no | `nfltr.xyz:443` | Relay address |
| `-name` | no | auto-generated | Agent identity |
| `-labels` | no | — | Fleet labels `key=value,...` |
| `-verbose` | no | `false` | Verbose logging |

Positional: `<port>` (required) — local gRPC server port

---

### `status` — Server Status

Check server health and list connected agents.

**Minimum permissions:** network (the config dir optional — enables agent list)

```bash
# Health check only (no certificate needed)
wasmtime --inherit-network \
  nfltr.wasm -- status

# With agent list
wasmtime --inherit-network \
  --dir=$HOME/.config/nfltr::/config --env NFLTR_CONFIG=/config/nfltr.json \
  nfltr.wasm -- status
```

| Permission | Required | Why |
|------------|----------|-----|
| Network | **yes** | HTTP request to server |
| `NFLTR_CONFIG` + its directory | no | Enables agent list (otherwise health-only) |
| Filesystem | no | — |

| Flag | Required | Default | Description |
|------|----------|---------|-------------|
| `-server` | no | `nfltr.xyz:443` | Relay address |
| `-json` | no | `false` | JSON output for scripting |

---

### `diagnose` — Connectivity Diagnostics

Test DNS, TCP, TLS, HTTP, and gRPC connectivity to the server.

**Minimum permissions:** network only

```bash
wasmtime --inherit-network \
  nfltr.wasm -- diagnose
```

| Permission | Required | Why |
|------------|----------|-----|
| Network | **yes** | DNS, TCP, TLS, HTTP, gRPC probes |
| Filesystem | no | — |

| Flag | Required | Default | Description |
|------|----------|---------|-------------|
| `-server` | no | `nfltr.xyz:443` | Relay address |
| `-json` | no | `false` | JSON output |

---

### `replay` — Traffic Replay

Replay captured HTTP traffic against a server.

**Minimum permissions:** network, filesystem (read capture file)

```bash
wasmtime \
  --inherit-network \
  --dir=. \
  nfltr.wasm -- replay capture.json -target http://localhost:8080
```

| Permission | Required | Why |
|------------|----------|-----|
| Network | **yes** | HTTP requests to replay target |
| Filesystem | **yes** (read) | Read the capture JSON file |

Scope `--dir` as narrowly as possible — only the directory containing the
capture file.

| Flag | Required | Default | Description |
|------|----------|---------|-------------|
| `-target` | no | `http://localhost:8080` | Replay target URL |
| `-delay` | no | `0` | Delay between requests (ms) |
| `-method` | no | — | Filter by HTTP method |
| `-path` | no | — | Filter by URL substring |
| `-dry-run` | no | `false` | Print without executing |
| `-verbose` | no | `false` | Print response bodies |
| `-timeout` | no | `30` | Request timeout (seconds) |

Positional: `<capture-file>` (required) — JSON file from `nfltr http --record`

---

### `tail` — File Tail

Stream the tail of a local file via share URL (live SSE updates).

**Minimum permissions:** network, the config dir, filesystem (read log file)

```bash
wasmtime \
  --inherit-network \
  --dir=$HOME/.config/nfltr::/config --env NFLTR_CONFIG=/config/nfltr.json \
  --dir=/var/log \
  nfltr.wasm -- tail /var/log/app.log
```

| Permission | Required | Why |
|------------|----------|-----|
| Network | **yes** | gRPC connection to relay server |
| `NFLTR_CONFIG` + its directory (read+write) | **yes** | The machine certificate (`nfltr login`), renewed in place |
| Filesystem | **yes** (read) | Read the file being tailed |

Scope `--dir` to only the directory containing the target file.

| Flag | Required | Default | Description |
|------|----------|---------|-------------|
| `-server` | no | `nfltr.xyz:443` | Relay address |
| `-name` | no | auto-generated | Agent identity |
| `-lines` | no | `50` | Initial trailing lines |
| `-share` | no | `true` | Request share URL |
| `-labels` | no | — | Fleet labels |

Positional: `<file>` (required)

---

### `config` — Configuration

Enrol the machine and manage the configuration file.

**Minimum permissions:** the config dir; network for enrolment

```bash
# Enrol with a code (from the dashboard's Add machine), read from stdin
wasmtime --inherit-network \
  --dir=$HOME/.config/nfltr::/config --env NFLTR_CONFIG=/config/nfltr.json \
  nfltr.wasm -- login --code-file - < code

# Show config path (no permissions needed)
wasmtime nfltr.wasm -- config path
```

| Permission | Required | Why |
|------------|----------|-----|
| Network | for `login` | The relay signs the certificate request |
| Filesystem | **yes** (read+write) | Read/write `nfltr.json`, `machine.json`, `machine.key` |

Scope `--dir` to only the config directory (`~/.config/nfltr`).

---

### `version` — Version

**Minimum permissions:** none

```bash
wasmtime nfltr.wasm -- version
```

---

## Not Compatible

These commands require OS features unavailable in WASM and will not work.

| Command | Reason | Missing Capability |
|---------|--------|--------------------|
| `shell` | Embedded SSH server with PTY | PTY, process spawning |
| `ssh` | Local ssh child process | process spawning |
| `forward` | Local TCP listener (`net.Listen`) | `net.Listen` |
| `update` | Replaces the running binary | self-modification |

---

## Environment Variables

All flags can be set via environment variables. Grant only the variables
each subcommand needs:

```bash
# Grant specific variables (preferred — least privilege)
wasmtime \
  --dir=$HOME/.config/nfltr::/config --env NFLTR_CONFIG=/config/nfltr.json \
  --inherit-network \
  nfltr.wasm -- http 8080

# Grant all env vars (convenient but less secure)
wasmtime \
  --inherit-env \
  --inherit-network \
  nfltr.wasm -- http 8080
```

| Variable | Flag Equivalent | Used By |
|----------|----------------|---------|
| `NFLTR_CONFIG` | — | http, tcp, grpc, status, tail, config |
| `NFLTR_SERVER` | `-server` | all network commands |
| `RPC_TLS` | `-tls` (off only for a relay on the same machine) | all network commands |
| `NFLTR_LABELS` | `-labels` | http, tcp, grpc, tail |
| `SHARE` | `-share` | http, tail |
| `NO_SHARE` | `-no-share` | http, tail |
| `VERBOSE` | `-verbose` | http, tcp, grpc |
| `TAIL_LINES` | `-lines` | tail |
| `NFLTR_TCP_FORWARD` | `-forward` | tcp |

---

## Security Best Practices

1. **Grant `--env` per-variable, not `--inherit-env`** — Prevents leaking
   unrelated secrets (cloud credentials, tokens) into the WASM sandbox.

2. **Scope `--dir` narrowly** — Mount only the specific directory needed,
   never `/` or `$HOME`. Example: `--dir=/var/log/myapp` for tail, not
   `--dir=/var/log`.

3. **Use `--dir` read-only when possible** — Some runtimes support
   read-only mounts. Use them for replay capture files and TLS certs.
   wasmtime example: `--dir=/etc/certs::readonly` (syntax varies by
   runtime).

4. **Avoid `--inherit-network` when not needed** — Commands like `config path`
   and `version` need no network access at all.

5. **Keep the machine key in its config dir** — mount only that directory;
   the certificate renews itself there, and `nfltr machines revoke` ends a
   machine whose key may have leaked.

---

## Binary Size

The full `nfltr.wasm` binary is approximately 46 MB. This includes all
subcommands (compatible and incompatible). Incompatible commands will fail
gracefully at runtime with an error message rather than crashing.

## Use Cases

**Edge/IoT deployment** — Run nfltr agents on edge devices with WASM
runtimes where native binaries are not available for the target
architecture.

**Sandboxed execution** — WASM provides capability-based security.
The agent can only access resources explicitly granted by the runtime
(filesystem paths, network, environment variables).

**Platform-independent distribution** — Ship a single `.wasm` file that
runs on any OS/architecture with a WASI runtime, instead of building
separate binaries for each platform.

**CI/CD pipelines** — Use the WASM build in CI environments where
installing native binaries is restricted but WASM runtimes are available.

**Browser-adjacent tooling** — Combine with JavaScript WASI polyfills
to run nfltr in Node.js or Deno environments.

# Capture — HTTP Traffic Recording

Record HTTP requests flowing through an agent for debugging. Recording happens on the
agent (`nfltr http --record`, `--intercept`); the relay keeps no request or
response bodies.

---

## Quick Start

### Record traffic from the CLI

```bash
# Record all proxied requests to a file
nfltr http 8080 --mode inspectable --record --record-file capture.json
```

---

## CLI Recording (`nfltr http --record`)

Record all proxied traffic to a local JSON file:

```bash
nfltr http 8080 --mode inspectable --record --record-file traffic.json
```

The file is written incrementally as a JSON array of captured exchanges.

---

## Security

- **On your machine** — the recording file is written by the agent; the
  relay forwards requests and keeps no copy of them

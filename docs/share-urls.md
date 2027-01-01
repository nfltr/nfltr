# Share URLs

Share URLs let you expose a tunneled service to **anyone** — no account, no
login, no VPN.  An agent running behind a firewall requests a short-lived link;
the server hands back a URL that the agent can paste into a Slack message, a
pull-request comment, or a README.  Anyone who opens that URL reaches the agent's
local service through the rpc-server.

---

## How it works

```
(1) the agent (`nfltr http`) authenticates with its machine certificate and requests a share code
    POST /api/v1/share  →  {"url": "https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/",
                            "code": "k3vq7mzt2xw4hn5rbsd6jyfa2e", "expires": "…"}

(2) The operator shares the URL with anyone (no credential required for consumers)

(3) Browser / curl hits the URL
    GET https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/wapi/v2.1/network

(4) rpc-server reads the Host header, extracts the code "k3vq7mzt2xw4hn5rbsd6jyfa2e",
    looks it up in the ShareStore, finds agent_id="my-host",
    injects the agent_id into the request context and proxies to the agent —
    bypassing the normal API-key / session auth chain

(5) When the agent disconnects, its codes are revoked immediately.
    Code expires automatically after http.share_ttl (default 24 h).

(6) After a successful use, the code name can remain reserved for the same
  agent for http.share_reservation_ttl (default 2 h). During that window the
  same human-readable URL is not assigned to any other agent.
```

---

## Share codes

A code is 16 bytes from `crypto/rand` (128 bits) in lowercase base32
(RFC 4648 alphabet `a-z2-7`, no padding): 26 characters, no words, e.g.
`k3vq7mzt2xw4hn5rbsd6jyfa2e`.

- **Unguessable** — 128 random bits
- **DNS-safe** — lowercase letters and digits only, 26 characters; valid as a
  subdomain label. It has no hyphen, so it can never equal a reserved name
  (`docs`, `api`, ...) or a browse label (`b-<hash>`)
- **Rate-limited** — `/share/*` and share subdomains share a per-IP limit, so
  a client cannot enumerate codes quickly
- Codes issued between 2026-09-29 and 2026-10-08 (two words and 32 hex
  characters, e.g. `swift-bay-9f86d081884c7d659a2feaa0c55ad015`) keep working
  until they expire; new codes always use the base32 form
- Codes issued before 2026-09-29 (a bare word pair, or a word pair plus six
  hex characters) are rejected and never reissued

---

## Every share has its own origin

**Requires `--http.share_domain` to be set on the server.**

```
https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/wapi/v2.1/network
```

A share is served only on its own subdomain, never on the dashboard host.
Its pages run on their own browser origin, so they can use cookies and
`localStorage` for that origin but can never act as a visitor who is signed
in to the dashboard (the dashboard cookie is host-only `__Host-rpc_session`,
and the dashboard refuses state-changing requests from other origins).
Relative links work without rewriting because the browser stays on the
subdomain.

Old path links `https://rpc.example.com/share/k3vq7mzt2xw4hn5rbsd6jyfa2e/<path>` still work:
the dashboard host answers a `308` redirect to
`https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/<path>` and never serves the agent itself.
Without `http.share_domain` there is no share origin: `/share/` returns 404
and share issuance fails. For local development use
`http.share_domain=localhost`; browsers and curl resolve
`k3vq7mzt2xw4hn5rbsd6jyfa2e.localhost` to loopback.

On the hosted service a share is `https://<code>.nfltr.page/`: customer content has its own domain, apart from the dashboard and sign-in on nfltr.xyz (`http.content_domain`), and old
`https://nfltr.xyz/share/<code>/` links redirect there.

Every agent response also carries `Content-Security-Policy: frame-ancestors
'self'`, so other sites cannot frame a share. The app's own policy is kept
beside it, and a browser applies both; the app's local origin in it becomes
`'self'`.

### Browse views

An owner's browse view of one of their agents follows the same rule: it lives
on `b-<hash>.<domain>` (`<hash>` is the first 128 bits of `sha256(agent id)`
in hex, so any agent id fits one DNS label), for example
`https://b-<32 hex>.nfltr.xyz/`. `https://nfltr.xyz/browse/<agent>/…` links keep
working: after sign-in the dashboard checks ownership and redirects (`307`) to
the agent's browse origin, which keeps its own host-only cookie. `curl`
callers need `-L`.


---

## Share URL types at a glance

NFLTR supports multiple *share URL shapes* and *access models*. The important
thing to remember is that the access policy is attached to the **share code
itself**, so the whole share URL can sit behind the same guardrails.

| Type | Example | Best for | Notes |
|------|---------|----------|-------|
| Subdomain share | `https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/` | Every share | Requires `http.share_domain` + wildcard DNS/TLS |
| Old path link | `https://rpc.example.com/share/k3vq7mzt2xw4hn5rbsd6jyfa2e/` | Links issued before 2026-09 | Redirects (308) to the subdomain share |
| Public share | `https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/` | Demos and throwaway previews | No visitor credential challenge |
| Review share | `https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/` | Human browser review | Usually protected with HTTP Basic Auth |
| Webhook share | `https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/` | Machine callbacks | Typically protected with a required header and/or bearer token |
| Capability share alias | `https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/ssh` | Deep-linking into a browser-capable capability | Inherits the same share policy as the parent share code |

### Whole-share Basic Auth

If you issue a share with `basic_auth` (or use the `review` preset), the
**entire share URL** is protected — not just the landing page.

That means these all use the same Basic Auth challenge:

```text
https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/
https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/ai
https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/command
https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/tail
https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/terminal
```

This is the recommended way to expose browser-oriented review surfaces such as
an `nfltr terminal` session: one share code, one access policy, many capability
entrypoints.

---

## Server setup (subdomain mode)

### 1. Set `http.share_domain`

```bash
rpc-server --http.share_domain=rpc.example.com
# or env: HTTP_SHARE_DOMAIN=rpc.example.com
```

### 2. Wildcard DNS record

Point every subdomain of your share domain to the rpc-server.  One record covers
all codes:

```
*.rpc.example.com  A  <rpc-server public IP>
# or CNAME to your load balancer
```

### 3. Wildcard TLS certificate

Browsers will warn if the cert does not cover `*.rpc.example.com`.  Options in
increasing order of operational effort:

| Option | Notes |
|--------|-------|
| **Reverse proxy with wildcard cert** (nginx, Caddy, Kubernetes Ingress) | Easiest. Terminate TLS at the proxy; the rpc-server runs plain HTTP on localhost. Caddy auto-renews via Let's Encrypt DNS-01. |
| **Cloud load balancer** | Most cloud providers support wildcard SANs on managed certs. |
| **tls.cert_file / tls.key_file** | Bring your own wildcard PEM cert. rpc-server reads them at startup. |

The rpc-server does **not** yet do ACME/Let's Encrypt natively; use one of the
proxy options above.

---

## Issuing a share URL from the agent

### Via `--share` (default behaviour)

Share URLs are enabled by default. Every `nfltr http` session automatically
gets a public share URL:

```bash
nfltr http 3000 \
  --server rpc.example.com:443        # this machine enrolled: nfltr login

# Output after connecting:
Share URL (no credential needed): https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/
```

To disable: `--no-share`.

The agent prints the URL once after it successfully connects and registers with
the rpc-server.

### Via HTTP API (manual / scripted)

```bash
curl -s -X POST https://rpc.example.com/api/v1/share \
  --cert machine.pem --key ~/.config/nfltr/machine.key   # this machine's certificate (docs/guides/api-examples)

# Response
{
  "url":     "https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/",
  "code":    "k3vq7mzt2xw4hn5rbsd6jyfa2e",
  "agent_id":   "my-host",
  "expires": "2026-03-13T10:00:00Z"
}
```

The `url` field is what consumers open.  `code` is the raw share code stored on
the server.  `expires` is when the code expires if the agent stays connected.

The response now also includes:

- `preset` — the workflow label applied to the share (`public`, `review`, or `webhook`)
- `access_label` / `access_summary` — human-readable summary for dashboards and CLI banners
- `policy` — the effective access policy, including any generated credentials or headers

---

## Productized share presets

NFLTR now supports first-class share workflows on top of the raw access-control
fields. Presets are issued through the same `/api/v1/share` endpoint and are
available from the CLI via `--share-preset`.

| Preset | Best for | What NFLTR does |
|---|---|---|
| `public` | Fast demos and throwaway previews | Leaves the link open to anyone with the URL |
| `review` | Browser-based review and approvals | Auto-generates HTTP Basic Auth if you did not supply your own credentials |
| `webhook` | API callbacks, webhook testing, automation | Auto-generates a required `X-NFLTR-Token` header if you did not supply a token or header gate |

### Review preset

```bash
nfltr http ./dist --share-preset review
```

Banner output includes the generated browser-compatible credential:

```text
Share URL              https://k3vq7mzt2xw4hn5rbsd6jyfa2e.nfltr.page/
  Access               Review Share
  Policy               browser-friendly Basic Auth
  Basic Auth           curl -u "review:8f2a1c7b9d4e" <url>
```

### Webhook preset

```bash
nfltr http 8080 --share-preset webhook --share-ttl 30m
```

Banner output includes the generated header gate:

```text
Share URL              https://k3vq7mzt2xw4hn5rbsd6jyfa2e.nfltr.page/
  Access               Webhook Share
  Policy               1 required header
  Required header      X-NFLTR-Token=2f8c4b5f0d8e6a41
```

If you already pass `--share-auth`, `--share-bearer`, or `--share-header`, the
preset keeps its workflow label but NFLTR reuses your explicit restriction
instead of generating a new one.

---

## Capability aliases on share URLs

When a shared agent exposes browser-capable surfaces, NFLTR can deep-link the
visitor directly into that capability instead of always starting at `/`.

Typical aliases include:

| Alias | Example | Intended surface |
|------|---------|------------------|
| `/ai` | `https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/ai` | AI/chat workspace |
| `/command` | `https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/command` | Command UI / API |
| `/tail` | `https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/tail` | Tail viewer |
| `/terminal` | `https://k3vq7mzt2xw4hn5rbsd6jyfa2e.rpc.example.com/terminal` | Managed browser terminal |

These aliases do **not** create separate share codes. They are alternate paths
under the same share code, so expiry, Basic Auth, bearer checks, header gates,
and IP allowlists all remain identical.

---

## Per-share TTL overrides

Use `--share-ttl` to shorten a share URL without changing the server-wide
`http.share_ttl` default:

```bash
nfltr http 3000 --share-ttl 45m
nfltr http ./preview --share-preset webhook --share-ttl 20m
```

The server may cap the requested lifetime to its configured maximum. The CLI
and dashboard always show the actual expiry returned by `/api/v1/share`.

---

## Access policies — restricting who can use the URL

By default a share URL is **publicly accessible** — anyone with the link can
reach the agent.  You can attach one or more access restrictions to a share
code; all active restrictions must pass before a request is proxied.

Restrictions are evaluated in this order (fail-fast):

```
IP allowlist  →  Required headers  →  Bearer token  →  Basic Auth
```

**End-to-end encrypted share URLs** (verified mode, the default; on a relay
with E2EE TLS passthrough, such as nfltr.xyz) are enforced the same way, but
split: the relay cannot read the requests, so it checks the IP allowlist
when it accepts the connection, and the agent checks the credentials
(Basic Auth, Bearer token, required headers) after it ends TLS. The agent
gets the policy in the share's issue response and tells the relay it
enforces it; the relay refuses the share's connections to any agent that
does not (an older agent, `--mode passthrough`, a share issued from the
dashboard for an agent that never saw its policy) instead of passing them
through unchecked. `--mode passthrough` refuses every share policy flag at
startup, `--share-ip-allowlist` included (an IP-only share gets the review
preset's generated Basic Auth): nobody reads the requests there. See
[e2ee.md](e2ee.md#share-policies-on-e2ee-urls).

---

### 1. HTTP Basic Auth — browser-compatible password

Suitable for sharing with humans who will open the URL in a browser.  The
browser shows a native login dialog.

**CLI:**
```bash
nfltr http 3000 --share-auth alice:s3cr3t
```

**Banner output:**
```
Share URL              https://k3vq7mzt2xw4hn5rbsd6jyfa2e.nfltr.page/
  Basic Auth           curl -u "alice:s3cr3t" <url>
```

**API access:**
```bash
curl -u alice:s3cr3t https://k3vq7mzt2xw4hn5rbsd6jyfa2e.nfltr.page/api/users
```

**API body (manual issuance):**
```bash
curl -s -X POST https://nfltr.xyz/api/v1/share \
  --cert machine.pem --key ~/.config/nfltr/machine.key \
  -H "Content-Type: application/json" \
  -d '{"basic_auth": "alice:s3cr3t"}'
```

> Passwords may contain `:` — only the first `:` is treated as the
> user/password separator by HTTP Basic Auth.

---

### 2. Bearer token — API / machine access

Suitable for machine-to-machine API calls, CI pipelines, and SDKs.
**Browsers do not show any login UI for bearer auth** — use Basic Auth
instead for human visitors.

Recipients must send `Authorization: Bearer <token>` with every request.

**CLI:**
```bash
nfltr http 3000 --share-bearer my-secret-token
```

**Banner output:**
```
Share URL              https://k3vq7mzt2xw4hn5rbsd6jyfa2e.nfltr.page/
  Bearer token         curl -H "Authorization: Bearer my-secret-token" <url>
```

**Consumer access:**
```bash
curl -H "Authorization: Bearer my-secret-token" https://k3vq7mzt2xw4hn5rbsd6jyfa2e.nfltr.page/api/users

# or in code
fetch("https://k3vq7mzt2xw4hn5rbsd6jyfa2e.nfltr.page/api/users", {
  headers: { "Authorization": "Bearer my-secret-token" }
})
```

**API body (manual issuance):**
```bash
curl -s -X POST https://nfltr.xyz/api/v1/share \
  --cert machine.pem --key ~/.config/nfltr/machine.key \
  -H "Content-Type: application/json" \
  -d '{"bearer_token": "my-secret-token"}'
```

---

### 3. IP allowlist — restrict by source IP

Block all visitors except those coming from the listed CIDR ranges or
exact IPs.  IP check happens **before** any auth challenge (forbidden
requests receive a plain `403`, leaking no information about other
restrictions).

**CLI:**
```bash
# Single CIDR
nfltr http 3000 --share-ip-allowlist 203.0.113.0/24

# Multiple ranges (comma-separated)
nfltr http 3000 --share-ip-allowlist "203.0.113.0/24,198.51.100.5"
```

**API body:**
```bash
curl -s -X POST https://nfltr.xyz/api/v1/share \
  --cert machine.pem --key ~/.config/nfltr/machine.key \
  -H "Content-Type: application/json" \
  -d '{"allowed_ips": ["203.0.113.0/24", "198.51.100.5"]}'
```

> The server resolves the client IP from `X-Forwarded-For` (leftmost
> entry), then `X-Real-IP`, then `RemoteAddr` — in that order.  When
> running behind a reverse proxy, ensure it sets `X-Forwarded-For`
> correctly.

---

### 4. Required headers — custom header gate

Require any arbitrary header to carry a specific value.  Useful for:
- Webhook secret headers (`X-Hub-Signature-256`)
- Custom API-key headers (`X-API-Key`, `X-Tenant-Id`)
- Combining with bearer tokens for multi-tenant gating

**CLI (repeatable):**
```bash
nfltr http 3000 --share --share-header "X-My-Secret=abc123"

# Multiple required headers
nfltr http 3000 --share \
  --share-header "X-Api-Key=key1" \
  --share-header "X-Tenant-Id=tenant-a"
```

**Consumer access:**
```bash
curl -H "X-My-Secret: abc123" https://k3vq7mzt2xw4hn5rbsd6jyfa2e.nfltr.page/api/users
```

**API body:**
```bash
curl -s -X POST https://nfltr.xyz/api/v1/share \
  --cert machine.pem --key ~/.config/nfltr/machine.key \
  -H "Content-Type: application/json" \
  -d '{
    "required_headers": {
      "X-Api-Key": "key1",
      "X-Tenant-Id": "tenant-a"
    }
  }'
```

---

### Combining policies

All restrictions are ANDed — a request must pass **all** active checks.
Order of evaluation: IP → required headers → bearer token → Basic Auth.

```bash
# IP-restricted + password-protected (humans behind a corporate VPN)
nfltr http 3000 --share \
  --share-ip-allowlist 10.0.0.0/8 \
  --share-auth reviewer:pa55word

# IP-restricted + bearer token (internal CI pipeline)
nfltr http 3000 --share \
  --share-ip-allowlist 10.20.30.0/24 \
  --share-bearer ci-pipeline-secret

# All four restrictions at once (maximum control)
nfltr http 3000 --share \
  --share-ip-allowlist 203.0.113.0/24 \
  --share-header "X-Tenant-Id=acme" \
  --share-bearer api-token \
  --share-auth admin:s3cr3t
```

**Combined API body:**
```bash
curl -s -X POST https://nfltr.xyz/api/v1/share \
  --cert machine.pem --key ~/.config/nfltr/machine.key \
  -H "Content-Type: application/json" \
  -d '{
    "basic_auth": "reviewer:pa55word",
    "allowed_ips": ["10.0.0.0/8"],
    "bearer_token": "ci-pipeline-secret",
    "required_headers": {
      "X-Tenant-Id": "acme"
    }
  }'
```

---

### Policy decision matrix

| Visitor type | Recommended restriction |
|---|---|
| Human in a browser | `--share-auth user:password` |
| API client / curl | `--share-bearer token` |
| Internal network only | `--share-ip-allowlist 10.0.0.0/8` |
| Webhook receiver | `--share-header X-Hub-Signature-256=<sig>` |
| Specific office IP + password | `--share-ip-allowlist <office-cidr>` + `--share-auth` |
| CI pipeline | `--share-bearer` or `--share-header X-CI-Token=…` |
| Completely public | _(no policy flags)_ |

---

## Expiry and revocation

| Event | Effect |
|-------|--------|
| Agent disconnects (graceful shutdown, crash, heartbeat timeout) | **Immediate revocation** — the URL returns 401 within the same request cycle |
| TTL reached (`http.share_ttl`, default 24 h) | Code is evicted by a background cleanup goroutine; URL returns 401 |
| Successful use (`http.share_reservation_ttl`, default 2 h) | Code name stays reserved for the same agent after access so another agent cannot immediately claim the same URL |
| Server restart | All in-memory codes are lost; the agent must request a new one after reconnecting (use `--share`) |
| Manual revoke | Not yet exposed via API; restart the agent or wait for TTL |

---

## Server configuration reference

| Flag | Env | Default | Description |
|------|-----|---------|-------------|
| `--http.share_domain` | `HTTP_SHARE_DOMAIN` | _(empty)_ | Base domain agent origins live under (`<code>.<domain>`, `b-<hash>.<domain>`). Required for shares and browsing; when empty both are unavailable. |
| `--http.share_ttl` | `HTTP_SHARE_TTL` | `24h` | Lifetime of a share code. Accepts Go duration strings: `1h`, `48h`, `7 * 24h`. |
| `--http.share_reservation_ttl` | `HTTP_SHARE_RESERVATION_TTL` | `2h` | How long a successfully-used share code name stays reserved for the same agent. Set `0s` to disable reservation. |

---

## `nfltr http` flags

| Flag | Default | Description |
|------|---------|-------------|
| `--share` | `true` | Request a share URL immediately after connecting and print it to stderr. |
| `--http-addr` | _(derived from `--server`)_ | Override the HTTP base URL used to call `/api/v1/share`. Set this when the relay's HTTP address differs from `--server`. |
| `--share-auth` | _(empty)_ | Require HTTP Basic Auth `user:password` for share URL visitors. Browser-compatible. |
| `--share-bearer` | _(empty)_ | Require `Authorization: Bearer <token>` for share URL visitors. API/curl only. |
| `--share-ip-allowlist` | _(empty)_ | Comma-separated IP/CIDR allowlist for share URL visitors. |
| `--share-header` | _(empty)_ | Require a specific header value (`Name=Value`). Repeatable. |

---

## Security model

- **The code is the credential.** Anyone with the URL can reach the agent.
  Treat it like a signed link or a one-time password — share it only with
  intended recipients.
- **Scoped to one agent.** A code grants access only to the specific agent_id it
  was issued for; it cannot be used to reach other agents.
- **Own origin.** The share runs on its own subdomain, never on the
  dashboard origin, so its scripts cannot use a visitor's dashboard session.
- **Expiry is enforced server-side.** The code and its expiry are stored by the
  relay (keys.db / the SQL key store when `security.sql.enabled` is set, Redis
  when `cache.type=redis`, otherwise memory); a consumer cannot extend it.
  Expired rows are pruned every minute.
- **Credentials are stored sealed.** A share's Basic Auth, Bearer token and
  required header values are kept only as argon2id hashes; the
  plaintext is returned once, in the issue response.
- **The URL outlives a disconnect, not its expiry.** While the sharer is
  offline (network drop, relay restart) requests to the URL fail; when the
  same agent reconnects the same URL serves again. Revoke
  a share from the dashboard to end it early.
- **Code space.** 2^128 codes; the store still checks a fresh code is unused
  before issuing it.

---

## FAQ

**Can I get a custom subdomain instead of a random code?**  
Not yet. The code is generated server-side; its randomness is what keeps the
link private.

**Does a share URL survive a server restart?**  
Yes, when the relay has a durable share store (the SQL key store, as on
nfltr.xyz, or Redis): the sharer reconnects on its own and the same URL works
until it expires. A relay with neither keeps codes in memory and loses them on
restart.

**Can multiple agents share the same agent_id?**  
No. Each machine's agent ids are its own (`<machine id>-<service>`). If two agents connect with the same agent_id
the second connection is rejected.  Each agent gets its own code.

**What happens if I open the URL before the agent connects?**  
If the code was not yet issued it returns `401` "This share link has ended (it
expired or was revoked) or never existed." If the agent connected and `--share`
was used, the code is ready before the URL is printed.

**What does a link say once its program stops?**
While the code lives but its agent is not connected (the `nfltr http` or
`nfltr up` behind it exited, or lost its network), the link answers `503`
"Nothing is serving this link right now: the program behind it has stopped or
lost its connection. The link works again if that program reconnects." The
relay cannot tell an exit from a lost network, so it does not say the machine
is offline. Once the code's idle lifetime passes with no visit, the link answers
the `401` above.

**What does `503` on a share URL mean?**  
The relay could not check share links at that moment (its share store did not
answer). The link may well be valid: retry after the `Retry-After` seconds. A
503 does not count against the visitor's budget of failed share lookups; a
`401` for an unknown code does.

**Can I revoke a code without disconnecting the agent?**  
Not via API yet. Options: restart the agent (it will get a fresh code on
reconnect with `--share`), or wait for TTL expiry.

---

## DNS and Hosting Setup

To use subdomain mode (`*.rpc.example.com`) in production you need:

1. A **wildcard DNS record** pointing at the rpc-server HTTP load balancer.
2. A **wildcard TLS certificate** covering `*.rpc.example.com` (Let's Encrypt
   DNS-01 or cloud-provider managed cert).

The simplest provider combination is **Cloudflare DNS** (free wildcard records,
excellent API, AI/MCP toolable) + **cert-manager DNS-01 challenge** for
automatic wildcard certificate issuance and renewal.

> nfltr.xyz keeps `*.nfltr.xyz` DNS-only: the relay serves it on `:443` with
> its own Let's Encrypt wildcard, obtained over DNS-01 (one level, which is
> all share and browse origins use).

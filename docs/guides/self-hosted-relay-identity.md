# Run your own relay with OIDC or mTLS

A relay you run (`nfltr-relay serve`) authenticates every connection with
its identity providers. Beside its own machine certificates (`nfltr-relay machines`) it has two
that use credentials you already have, both off unless configured:

- **mTLS**: a TLS client certificate your CA issued.
- **OIDC/JWT**: a token your organization's IdP issued, verified offline
  against the IdP's published keys (JWKS).

Use them when your machines already carry certificates or your people
already sign in to an IdP: no relay key is minted, copied or rotated, and a
user or machine your PKI or IdP drops loses access. The hosted relay
(nfltr.xyz) runs neither; its keys are unchanged.

The code is in nfltr-relay's `core/identity`, `provider/mtls`
and `provider/oidc`.

## Who is who

Each provider's owners and agent ids live in a namespace of their own, set
by the relay core, so no provider can take another's:

| Credential | Owner | Agent id (subject `alice`, name `laptop`) |
|---|---|---|
| key file key | `keys:<key id>` | `<key id>.laptop` |
| client certificate | `mtls:<owner>` | `mtls:alice.laptop` |
| IdP token | `oidc:<12 hex of SHA-256(issuer)>:<owner>` | `oidc:3f2a9c1b7e04:alice.laptop` |

A credential reaches the agents under its own subject (a bare name is
resolved there: `nfltr pipe laptop/ssh`), and, agent to agent over gRPC,
the agents of the same owner. The same person through two providers is two
owners. Neither provider can grant the `admin` scope.

## mTLS

```bash
# The relay: TLS is required (a client certificate is a TLS credential).
SECURITY_MTLS_CA_FILE=/etc/nfltr-relay/clients-ca.pem \
SECURITY_MTLS_REVOKED_FILE=/etc/nfltr-relay/revoked \
nfltr-relay serve --data-dir /var/lib/nfltr-relay --tls-cert server.crt --tls-key server.key
```

| Setting (env) | Default | |
|---|---|---|
| `security.mtls.ca_file` (`SECURITY_MTLS_CA_FILE`) | off | PEM bundle of one or more CAs; reloaded when the file changes |
| `security.mtls.revoked_file` | none | a CRL (PEM or DER) signed by a CA of the bundle, or hex serials one per line; reloaded on change |
| `security.mtls.owner` | `{cn}` | rule making the owner from the certificate: `{cn}` `{o}` `{ou}` `{dns}` `{email}` `{uri}` `{serial}` (first of each), e.g. `{o}` |
| `security.mtls.subject` | `{cn}` | the same, for the subject (the agent id's base) |
| `security.mtls.names` | any | agent names a certificate may take (`ci-*` a prefix) |

The relay asks every TLS client for a certificate of those CAs but does not
require one: a machine certificate or a token still authenticates. A certificate must have
the clientAuth extended key usage; it lives until its (or its chain's)
NotAfter, when its connections end. Revoking it (a new CRL or serials file,
or a CA leaving the bundle) ends its connections at once on every replica.
So does revoking a machine (`nfltr-relay machines revoke`, `nfltr machines
revoke`): its connections and their open sessions end at once on every
replica, a client's open session with reason `ERROR_REASON_UNAUTHENTICATED`
(`nfltr pipe` exits 2, `auth`).
A mapped value is 1-128 of `A-Z a-z 0-9 . _ @ + -`; a certificate whose
fields do not map is refused.

Clients present the certificate (no enrolment needed):

```bash
# an SDK agent presenting the certificate is mtls:<CN>.<machine>
nfltr forward --plain <CN>.<machine>/ssh --listen :2222 --tls-cert me.crt --tls-key me.key
```

The SDK: `rpcclient.WithClientCert`, `agent.Config.TLSConfig`.

## OIDC/JWT

```bash
SECURITY_OIDC_ISSUER=https://idp.example.com \
SECURITY_OIDC_AUDIENCE=nfltr-relay \
SECURITY_OIDC_OWNER='{org}' \
nfltr-relay serve --data-dir /var/lib/nfltr-relay --tls-cert server.crt --tls-key server.key
```

| Setting (env) | Default | |
|---|---|---|
| `security.oidc.issuer` (`SECURITY_OIDC_ISSUER`) | off | the `iss` tokens carry; https (http only to a loopback IdP) |
| `security.oidc.audience` | required | a value the `aud` claim must hold |
| `security.oidc.jwks_url` | discovered | else `<issuer>/.well-known/openid-configuration`'s `jwks_uri` |
| `security.oidc.owner` / `subject` | `{sub}` | rules over the token's string claims |
| `security.oidc.scopes_claim` | `scope` | space-separated or a list |
| `security.oidc.names_claim` | any name | the claim listing the agent names a token may take |
| `security.oidc.clock_skew` | `1m` | allowed on `exp`, `nbf`, `iat` (at most 5m) |

Tokens are verified offline: RS256/384/512, PS256/384/512, ES256/384/512 or
EdDSA, with a key of the published set whose type is the algorithm's (`alg:
none`, HMAC and a key pinned to another algorithm are refused). An unknown
`kid` fetches the key set again, at most once in 10 s; the set is refreshed
in the background after an hour. A connection ends at `exp` (plus the skew);
there is no push revocation, so keep tokens short. The relay never logs a
token.

A machine (a CI job, a cloud VM) enrols once with its token and then
presents its machine certificate, which nfltr renews; the token is not
sent again:

```bash
nfltr login --oidc-token ~/.cache/idp/token   # - reads stdin
nfltr serve ssh --forward localhost:22
nfltr pipe --plain ssh/ssh
```

Or the token itself is the credential, with no machine enrolled:
`--token-file` (or `$NFLTR_TOKEN_FILE`) names a file (mode 0600) holding an
identity provider's token, never an nfltr key, and the machine certificate
is not presented. Clients send it as `x-nfltr-token` on gRPC and
`Authorization: Bearer` over HTTP (the SDK: `agent.Config.Token`/`TokenFile`,
`rpcclient.WithToken`). Refreshing it is the client's job: a token helper
rewrites the file before it expires; the agents of `nfltr up`, `nfltr
serve` and `nfltr http` read it again at every reconnect, `nfltr pipe`,
`nfltr forward` and `connect:` mappings at start.

```bash
nfltr serve ssh --forward localhost:22 --token-file ~/.cache/idp/token   # agent: oidc:<hash>:<sub>.<machine>
nfltr pipe --plain --token-file ~/.cache/idp/token ssh/ssh
```

## Verify

`make smoke-test-relay-oidc` ($0, host-local, no docker): a relay with no
database, a test CA and an in-process IdP; an agent and a client per
provider move bytes (the token pair with `--token-file`), neither reaches
the other's agent nor a machine of the relay theirs, a revoked certificate
and an expired token are refused.
nfltr-relay's conformance suites: `go test ./provider/... ./core/identity/`
(good, expired, wrong-CA, revoked certificates; JWKS rotation, expired
token, wrong audience, alg none and HS256 confusion, unknown kid) and
`relaytest.TestOutsideIdentityProviders` (the real relay).

## Limits

- One issuer per relay; the CA names the relay's TLS asks clients for are
  those loaded at start (verification uses the reloaded bundle).
- Over HTTP (`/connect`, `nfltr pipe`) a credential reaches the agents under
  its own subject only, not every agent of its owner (gRPC agent-to-agent
  does); owner-wide reach on HTTP moves with the access rule into the core
  (phase 3).
- An agent id with `:` cannot be a subdomain: reach these agents by `nfltr
  pipe`/`forward`, not by an agent subdomain.

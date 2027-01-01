# NFLTR guides (repository)

The user guides are the published site's pages, in
[`web/docs/guides/`](../../web/docs/guides/) (start with
[Getting Started](../../web/docs/guides/00-getting-started.md) and
[When to use NFLTR](../../web/docs/guides/when-to-use-nfltr.md)). This
directory holds the guides that are not on the site; tests, smoke scripts
and the client's messages cite them by path.

| Guide | Description |
|-------|-------------|
| [Connect sidecar](connect-sidecar.md) | An application in any language reaches remote services through a local endpoint or `nfltr pipe` |
| [gRPC over connect](grpc-over-connect.md) | Moving a gRPC application onto the connect sidecar |
| [nfltr up](nfltr-up.md) | Many http/tcp services from one config file in one process |
| [Organisation enrolment](org-enrolment.md) | Machines enrol once from a token; services admit groups, clients name machines: no pins; revoke, rotate, audit |
| [Your relay with OIDC or mTLS](self-hosted-relay-identity.md) | A self-hosted relay authenticating client certificates and IdP tokens |
| [Trying an inbox in a bucket](inbox-bucket-trial.md) | One bucket at Cloudflare R2, Hetzner or Amazon: the least rights, a trial, and how to remove everything |

Generated references (CLI commands, metrics, wire, architecture map):
[`../reference/README.md`](../reference/README.md).

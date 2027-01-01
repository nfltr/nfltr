# Security

## Report a vulnerability

Write to **oss@nfltr.xyz**. Please do not open a public issue or pull request
for it. Tell us:

- the version (`nfltr version`, or the release's name) and the platform;
- what an attacker has to control: a relay, a machine of the same
  organisation, a network path, a local user;
- what the attacker gains;
- how to reproduce it, or the code path.

One person reads this address. You get an answer, but we promise no time for it
and pay no bounty. We fix the newest release only.

## State

There has been no independent security review yet. The trust model is in
[docs/spec/security.md](docs/spec/security.md) and the published threat model in
[web/docs/guides/threat-model.md](web/docs/guides/threat-model.md).

The relay server and the apps are closed source; report a problem in them, or in
the service at nfltr.xyz, to the same address. The public keys that releases
are checked with are in `internal/platform/releasesig/trusted_keys.txt`.

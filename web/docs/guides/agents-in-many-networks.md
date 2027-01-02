---
title: Agents in many networks, data to your cloud
head_title: Agents in Many Networks, Data to Your Cloud | NFLTR
description: "Run agents in factories, shops and customer sites that send data to your organisation's cloud, and reach one agent or a labelled set from the cloud: enrolment, groups and rules, an ingest service with no public endpoint, bulk files, offline agents, revocation, Kubernetes today, and the limits as measured."
section: Guides
lead: "Your agents run in networks you do not control: factories, shops, customer sites. They collect data and send it to your cloud, and your cloud reaches one of them, or a labelled set. Every machine dials out, no side opens a port, and each session is end-to-end encrypted between two machines of your organisation."
---

***

## What you build {#what}

- **`home`** holds the [organisation](/docs/guides/organisations)'s root and issuer. It stays on.
- **`cloud-1`**, group `cloud`, runs your ingest program on a loopback port and publishes it as `cloud/ingest`. It has no public endpoint.
- **`plant-7`**, group `sites`, is an agent at a site. It dials `cloud/ingest`, and serves `control` so the cloud can reach it.
- **`enrol-1`** makes the sites' join codes. It belongs to a person who is a member, not an admin ([why](#enrol)).

If your component only sends data out and that already works, [nfltr is not a fit](/docs/guides/your-software-in-customer-networks#not-a-fit). For a customer who must approve each visit, see [your software in your customers' networks](/docs/guides/your-software-in-customer-networks). For a device that cannot run nfltr, put [a gateway](/docs/guides/device-gateway) beside it.

## 1. Groups and rules {#rules}

On `home`, sign in, [make the organisation](/docs/guides/organisations#init) with its two groups, and allow what each side needs. Move the two recovery key files `init` names offline:

```bash {run skip="needs a relay account and an IdP" demo="many-networks home"}
$ nfltr login --no-org
$ nfltr org init --groups cloud,sites
$ nfltr access allow sites cloud/ingest
$ nfltr access allow sites cloud/inbox
$ nfltr access allow cloud 'sites/*'
```

With groups of your own there is no first rule: nothing is reachable but what these three allow. No rule lets one site reach another, so no site can.

To add a group later, renew the issuer on `home` with every group it should give out: [`nfltr org issuer renew --groups cloud,sites,labs`](/docs/guides/organisations#renew). `home` adds machines to the new group as soon as that returns.

## 2. Enrol the machines {#enrol}

A site's machine joins with a code that names no power, so it adds no machine and revokes no machine but itself, whoever made the code. Still enrol sites from the machine of a person who is a member, not the owner's: the sites then belong to that person in the organisation's member log, and one `nfltr people remove` ends them all at once. A person per customer lets you end one customer's sites and keep the others.

On `home`, make the cloud's code and invite that person (`--sign-in` and `--client-id` name [your identity provider](/docs/guides/organisations#sso)):

```bash {run skip="needs a relay account and an IdP" demo="many-networks home"}
$ nfltr machines add cloud-1 --group cloud
$ nfltr people invite fleet@example.com --sign-in https://accounts.google.com --client-id 1234.apps.googleusercontent.com --group sites
```

On `cloud-1`, paste the code:

```bash {run skip="needs a relay account and an IdP" demo="many-networks cloud-1"}
$ nfltr join
```

On `enrol-1`, paste the invite, sign in, and make a code for the site. It works once, within 15 minutes:

```bash {run skip="needs a relay account and an IdP" demo="many-networks enrol-1"}
$ nfltr login --join -
$ nfltr machines add plant-7 --group sites
```

On `plant-7`, paste the code. A script gives it in a file instead: `nfltr join --code-file FILE`.

```bash {run skip="needs a relay account and an IdP" demo="many-networks plant-7"}
$ nfltr join
```

A workload's OIDC token (`nfltr login --oidc-token`) signs a machine in to the relay account. It does not join the organisation: that takes a code, a [token](/docs/guides/organisations#one) or an invite.

## 3. The cloud's ingest service {#ingest}

Your program listens on `localhost:8080`. Publish it under the group's name, as an agent of its own (`--agent`), so that the machine's name stays free for the inbox [below](#files):

```bash {run skip="needs machines enrolled in an organisation" demo="many-networks cloud-1"}
$ nfltr serve ingest --agent ingest --forward localhost:8080 --publish cloud
```

## 4. Agents send data {#send}

On `plant-7`, one session on standard input and output:

```bash {run skip="needs machines enrolled in an organisation" demo="many-networks plant-7"}
$ echo '{"temp_c":21.5}' | nfltr pipe cloud/ingest
```

For a program that speaks its own protocol, a local port whose every connection is one session:

```bash {run skip="needs machines enrolled in an organisation" demo="many-networks plant-7"}
$ nfltr forward cloud/ingest --listen 127.0.0.1:9000
```

A program in any language uses that port, Go included, or runs `nfltr pipe` as a child process. The Go package that dials from inside a program is not published yet.

**Have the ingest program answer each batch once it is stored, and keep the batch until that answer arrives.** When a relayed session ends cleanly, the relay has acknowledged the bytes, not your program ([what exit 0 means](/docs/cli#nfltr-pipe)).

### Files {#files}

`nfltr cp` checks every file against its hash at the receiver, resumes when run again after a cut, and exits 0 only once the receiver has the files. On `cloud-1`, turn the inbox on (it starts within 5 seconds); on `plant-7`, send:

```bash {run skip="needs machines enrolled in an organisation" demo="many-networks cloud-1"}
$ nfltr inbox on
```

```bash {run skip="needs machines enrolled in an organisation" demo="many-networks plant-7"}
$ nfltr cp readings.csv cloud-1/inbox
```

The inbox is served under the machine's own name. If a process on `cloud-1` already serves that name, as `nfltr serve` does without `--agent`, `nfltr inbox on` refuses and changes nothing: start that one with `--agent`, as [above](#ingest), then turn the inbox on.

A resumed `cp` must reach the machine that holds the first part, so name the machine, not the group. For a one-off file from a device with no account, use [`nfltr send`](/docs/guides/send-without-an-account).

## 5. The cloud reaches agents {#reach}

On `plant-7`, publish a control service in `plant-7.yaml`:

```yaml
agent: plant-7
services:
  control: { tcp: 9100, e2ee: true }
```

`NFLTR_LABELS` gives the whole agent its labels:

```bash {run skip="needs machines enrolled in an organisation" demo="many-networks plant-7"}
$ NFLTR_LABELS=site=plant-7,type=press nfltr up -c plant-7.yaml
```

From `cloud-1`, by machine name:

```bash {run skip="needs machines enrolled in an organisation" demo="many-networks cloud-1"}
$ echo '{"action":"flush"}' | nfltr pipe plant-7/control
```

A labelled set is a listing and one session per machine; the relay copies no stream to several. The [presence API](/docs/guides/api-examples) filters by exact `key=value` labels, and `nfltr.machine` is the label nfltr sets to the machine's name. Save this as `each-press.sh` on `cloud-1` (it needs `curl` and `jq`):

```bash
D=~/.config/nfltr
jq -r .chain "$D/machine.json" > "$D/machine.pem"
curl -s "https://nfltr.xyz/api/v1/presence/agents?selector%5Btype%5D=press" \
  --cert "$D/machine.pem" --key "$D/machine.key" |
  jq -r '.agents[].labels["nfltr.machine"]' |
  while read -r m; do
    echo '{"action":"flush"}' | nfltr pipe "$m/control" || echo "$m: not reached" >&2
  done
```

```bash {run skip="needs machines enrolled in an organisation" demo="many-networks cloud-1"}
$ bash each-press.sh
```

Labels are what an agent says about itself. Use them to choose machines, never to decide what a machine may do: that is the groups' and the rules' job.

### Offline agents {#offline}

The listing has only connected agents. A dial to an offline one waits `--open-timeout` (10 s unless you set it), then exits 3 with the reason. nfltr queues no commands. Keep pending work in your cloud and have each agent ask for it when it reconnects, over the same `cloud/ingest` session or another service.

## 6. Process the data on many machines {#process}

nfltr is not a work queue. Put yours behind the ingest service:

1. **Agents** dial `cloud/ingest`.
2. **A few stateless ingest machines** publish that same service in the group `cloud`. The relay picks one at random for each session, among those whose service is up.
3. **Each writes to your queue or storage**, then answers the agent.
4. **Any number of workers** read the queue and scale on its depth. They need no nfltr.

A session stays on the machine it opened on. Open one per batch, so that a new ingest machine gets its share. For the relay to know a service is down, publish it with `nfltr up`, which checks the port (`nfltr serve` does not):

```yaml
agent: ingest
services:
  ingest: { tcp: 8080, e2ee: true, publish: cloud }
```

### Replies {#replies}

- **On the same session**, the answer reaches only the machine that opened it. The session is encrypted between the two machines' certificates, and `nfltr pipe` exits 7 if a relay puts another machine there or drops the encryption.
- **On a new connection**, the answer goes wherever it is dialled. `cloud/ingest` is any one of the ingest machines. To call back the one that asked, send its machine name in the request and dial that name (in [fleets of up to about 1,000](#limits)), or pass the answer through your queue with a request id. Each instance needs an identity of its own for this; never share one between instances.

## 7. Kubernetes today {#kubernetes}

To reach a service of a cluster, run nfltr as one pod: [Reach a service in a Kubernetes cluster](/docs/guides/kubernetes) has the manifest and every command. A test runs them on a real cluster. For a program that itself dials or serves by name, nfltr also runs as a sidecar beside its container, which talks to it on loopback or a unix socket. [Two files](/docs/guides/your-software-in-customer-networks#try) show that configuration. A conformance suite tests the sidecar, outside Kubernetes.

- **Identity.** Each pod is a machine with a name of its own. Give it a single-use code (`nfltr machines add NAME`, 15 minutes) in a Secret, and delete the Secret once the pod has joined.
- **Restarts.** The identity lives in nfltr's directory, so put that on a volume. A name joins once: a pod that loses the volume cannot come back under its name.
- **Several pods, one service.** Pods that publish the same service in one group share its name, as [above](#process). Each needs its own name, code and volume.

**Not supported yet:** joining the organisation with a Kubernetes service-account token, and autoscaled pods that run nfltr. Autoscale the workers behind the queue instead.

## What the site's network team is asked {#firewall}

Outbound TCP to `nfltr.xyz:443`, or `CONNECT` to it through the site's proxy (`HTTPS_PROXY`). No inbound rule. The [full answer](/docs/guides/your-software-in-customer-networks#firewall) covers proxies with a password and TLS inspection.

Sessions start through the relay and move to a direct path between the two machines where the networks allow one, and fall back to the relay when it dies. A direct path uses UDP; a site that blocks UDP stays on the relay. Each side learns the other's addresses; `--direct=off`, or `direct: false` in the file, [prevents that](/docs/guides/organisations#direct).

## Take a machine out {#revoke}

On `enrol-1` or `home`:

```bash {run skip="needs machines enrolled in an organisation" demo="many-networks enrol-1"}
$ nfltr machines revoke plant-7
```

Its open sessions end and new ones are refused, within seconds when the relay delivers the update; the [bounds](/docs/guides/organisations#revoke) say how long a relay that withholds it can delay that. The name is not used again: a replacement gets a new one.

## Limits, as measured {#limits}

- **Fleet size.** Measured to 10,000 agents on one relay with 4 cores, on December 24, 2026; nothing larger is claimed. All of them connected and none was lost in 10 idle minutes. The runs were too short for a certificate to come due, so for an organisation the renewal limit below comes first:

  | Agents | Relay memory | Cores used, idle | All connected in |
  |---|---|---|---|
  | 1,000 | 295 MiB | 0.05 | 0.9 s |
  | 5,000 | 1,141 MiB | 0.25 | 4.0 s |
  | 10,000 | 2,169 MiB | 0.44 | 8.2 s |

- **A group service, with those 10,000 agents.** Four instances each took a quarter of the sessions. When one was killed, its share moved to the others within seconds. A fifth took its fifth, starting within 1.5 seconds. In a run where callers were killed while they waited, 127,069 answers came back and none reached the wrong caller; some requests timed out, and that is being studied. <!-- nfltr-claim: evidence nfltr's fleet tests (idle, spread, answers), one relay on a 4-core CI slot, December 24, 2026 -->
- **Opening sessions.** At 10,000 agents one relay opened about 600 sessions a second. Finding one machine by its name takes the relay as long with 10,000 agents as with 1,000. <!-- nfltr-claim: evidence nfltr's fleet tests (spread, answers), one relay on a 4-core CI slot, December 24, 2026 -->
- **Renewals after an issuer outage.** Machine certificates last 24 hours and renew at half their life, so keep the issuer up. In a test on December 31, 2026, every certificate was due when the issuer came back. All of 100 machines had renewed after 3 seconds, all of 400 after 19 seconds and all of 1,000 after 101 seconds. Nothing larger was measured. Joining them all at once is slower: the 1,000 machines took 8 minutes to join. <!-- nfltr-claim: evidence nfltr's fleet renewal test, issuer off 30 s with every certificate due, one relay on a 4-core CI slot, December 31, 2026 -->
- **One relay on one VM.** That is how nfltr.xyz runs. While it restarts, relayed sessions end and agents reconnect. Placing a fleet over several relays is designed, not built.
- **Delivery.** A relayed session in an organisation does not confirm delivery end to end. Use `nfltr cp`, or have the ingest answer each batch.
- **Join codes are not scoped.** Until a code can carry less than its maker's rights, enrol sites under a person who is a member, as [above](#enrol).

## Next {#next}

- [Organisations](/docs/guides/organisations): roles, rules, the audit log, a lost root
- [Your software in your customers' networks](/docs/guides/your-software-in-customer-networks): support visits a customer approves
- [Fleet management](/docs/features/fleet-management): labels, groups and the dashboard

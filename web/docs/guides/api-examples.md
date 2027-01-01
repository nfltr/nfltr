---
title: HTTP API Examples (curl + REST)
head_title: HTTP API Examples — curl, REST, and Presence | NFLTR
description: "Integrate with hosted NFLTR at nfltr.xyz using curl and REST: list your connected agents and watch them come and go with the presence API."
section: Guides
lead: "Many teams integrate with [nfltr.xyz](https://nfltr.xyz) from CI, internal portals, or agent frameworks using plain HTTP. This guide uses the relay's API with `curl` and your machine's certificate: list your connected agents, watch them come and go, and change an agent's labels."
keywords: nfltr api, presence api, curl, machine certificate, server-sent events, nfltr.xyz integration
robots: index, follow
og_type: article
og_title: HTTP API Examples — curl, REST, and Presence | NFLTR
og_description: curl and REST examples for the relay presence API.
theme_color: "#0d1117"
json_ld: |
  {"@context":"https://schema.org","@type":"TechArticle","headline":"HTTP API Examples (curl + REST)","description":"curl and REST examples for the relay presence API on nfltr.xyz.","url":"https://nfltr.xyz/docs/guides/api-examples","publisher":{"@type":"Organization","name":"NFLTR","url":"https://nfltr.xyz"}}
---

<p class="page-desc">You need a machine enrolled in your account (<code>nfltr login</code>), whose certificate authenticates each request, and a connected agent under the same account (the dashboard <strong>Fleet</strong> view lists them).</p>

***

## Authentication {#authentication}

Every request presents this machine's certificate, the same one the CLI uses. `nfltr login` saved it beside the config file as `machine.json` (the certificate chain in its `chain` field) and `machine.key` (PEM, mode 0600). curl wants the chain as a PEM file:

```bash
D=~/.config/nfltr                        # the directory of NFLTR_CONFIG, when you set it
jq -r .chain "$D/machine.json" > "$D/machine.pem"
C=(--cert "$D/machine.pem" --key "$D/machine.key")

curl -s https://nfltr.xyz/api/v1/presence/agents "${C[@]}"
```

The certificate lasts 24 hours and the CLI renews it; extract the PEM again at the start of each script run. The [dashboard](/docs/features/dashboard)'s session comes only from a browser sign-in with Google; there is no key to trade for one, so scripts and CI use a machine certificate as above.

To enrol the machine a script runs on, take a single-use code from the dashboard's **Machines → Add machines** (or run `nfltr machines add <name>` on a machine already enrolled), then run `nfltr login --code-file -` on the new machine with the code on stdin.

***

## 1. Who is connected

List your connected agents (the same scope as `/api/v1/my/agents`), optionally only those whose labels match:

```bash
curl -s "https://nfltr.xyz/api/v1/presence/agents?selector%5Bstatus%5D=busy" \
  "${C[@]}" \
  | jq '{cursor, agents: [.agents[] | {agent_id, labels}]}'
```

The answer carries a `cursor` taken before the list, so a watcher that starts from it misses nothing.

***

## 2. Watch agents come and go

A long-poll: it answers as soon as an agent you may see connects (`up`), leaves (`down`) or advertises new labels (`labels`), or after `wait_ms` (at most 25000) with no events. Pass the returned `cursor` to the next call. `reset: true` means changes may be missing (the cursor is too old, or the relay restarted): list again.

```bash
CURSOR=$(curl -s https://nfltr.xyz/api/v1/presence/events "${C[@]}" | jq -r .cursor)
while :; do
  R=$(curl -s "https://nfltr.xyz/api/v1/presence/events?cursor=$CURSOR&wait_ms=25000" "${C[@]}")
  echo "$R" | jq -c '.events[]?'
  CURSOR=$(echo "$R" | jq -r .cursor)
done
```

Errors are `google.rpc.Status` JSON: branch on `details[0].reason` (for example `ERROR_REASON_UNAUTHENTICATED`, `ERROR_REASON_LIMIT_EXCEEDED`), never on the message.

***

## 3. An agent changes its own labels

The labels the presence API filters on are the ones an agent connected with, plus the ones it advertises since. An agent written with the Go SDK changes them while connected with one call to the relay's own agent, `nfltr-relay` (`rpcclient.RelayAgentID`):

```go
req, _ := protojson.Marshal(&presencev1.UpdateLabelsRequest{
	Labels: map[string]string{"status": "busy"},
	Patch:  true, // merge into the previous update; false replaces it
})
reply, err := agent.Invoke(ctx, rpcclient.RelayAgentID, req) // agent: an *rpcclient.Agent
var resp presencev1.UpdateLabelsResponse
_ = protojson.Unmarshal(reply, &resp) // the full label set now advertised
```

The relay applies the update to the connection that sent it, never to another agent, and keeps the connect-time labels as they were. Watchers of `/api/v1/presence/events` get a `labels` event. The SDK's README ("Change your own labels") has the whole example and the bounds.

***

## Endpoint map (relay)

<table>
  <thead><tr><th>Method</th><th>Path</th><th>Use</th></tr></thead>
  <tbody>
    <tr><td><code>GET</code></td><td><code>/api/v1/presence/agents</code></td><td>Connected agents you may see, with labels; <code>selector[key]=value</code> filters; returns a watch <code>cursor</code></td></tr>
    <tr><td><code>GET</code></td><td><code>/api/v1/presence/events?cursor=C&amp;wait_ms=N</code></td><td>Long-poll for agents connecting, leaving and re-advertising labels</td></tr>
    <tr><td><code>GET</code></td><td><code>/api/v1/my/agents</code></td><td>Your connected agents with traffic counters</td></tr>
    <tr><td><code>POST</code></td><td><code>/api/v1/mailboxes/{name}/messages</code>, <code>…/messages:pull</code>, <code>…/messages:ack</code></td><td>Durable mailboxes: append, read from a cursor, acknowledge</td></tr>
    <tr><td><code>POST</code></td><td><code>/api/v1/webhooks</code>, <code>/api/v1/webhooks/{id}/deliveries</code></td><td>Webhooks into a mailbox, and their ingress</td></tr>
    <tr><td><code>GET</code></td><td><code>/api/v1/machines/resolve?name=N</code></td><td>The machine id of a machine name of your account; without <code>name</code>, the caller's own</td></tr>
    <tr><td><code>GET</code></td><td><code>/api/v1/machines/revoked?cursor=C&amp;wait_ms=N</code></td><td>Your account's revoked machines; a long-poll from the cursor</td></tr>
  </tbody>
</table>


# The share wire's version range and update-required

Store builds ship on a frozen wire. The protocol, its prior art (TLS 1.3
supported_versions, RFC 8446 4.2.1) and its model: 
`relaycore/spec/WireVersion.tla` and its section in
`relaycore/spec/README.md` (TLC; six mutants and six witnesses). This page is the CLI's and the app's
side.

## What each side says

| case | who | CLI (`nfltr send` / `nfltr receive`) | app (its message's id) |
|---|---|---|---|
| the relay list's `min_app_wire` or the relay's minimum is above this build | sender | "...; nothing was shared: run nfltr update, then run nfltr send ..." | `err_update` (iOS `ios_update`), next `update` (store) |
| the same | receiver | "...; the code is still unused: run nfltr update, then nfltr receive again" | `err_update`, next `update` |
| the sender's app is newer than the receiver's | receiver | the same as above; the code stays unused | `err_update`, next `update` |
| the sender's app is older than the receiver's | receiver | "the other side's app is older ... ask them to update the app (or nfltr), then share a new code" | `err_peer_update`, next `ok` |
| the same | sender | "...; the code no longer works: run nfltr update, then run nfltr send ..." | `err_update`, next `update` |

The browser receive page shows the same (same ids; its
`update` step is "Try again", the page has no store). `err_version`
remains only for a relay that does not check ranges.

Tests: nfltr `cmd/nfltr/internal/anoncli` `TestSendBelowRelayMinWire`,
`TestSendBelowListMinAppWire`, `TestReceiveOlderThanSender`,
`TestReceiveNewerThanSender`, `TestSendOlderThanReceiver`; relaycore
`core/anonshare` `TestWire*`, `core/relaylist` `TestMinAppWireSigned`.

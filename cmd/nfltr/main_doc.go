// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// nfltr exposes local services to the internet through an rpc-server.
//
// Usage:
//
//	nfltr <command> [flags]
//
// Tunnel Commands:
//
//	http         Expose a local HTTP service (the primary "ngrok replacement" pattern)
//	tcp          Expose a local TCP port (SSH, databases, etc.)
//	tcp-connect  Connect to a remote agent's TCP service locally
//	shell        Embedded SSH server (no sshd required)
//	a2a          Agent-to-agent communication (send, listen, pipe)
//	p2p          Peer-to-peer direct transfer (send, recv, chat, call, list)
//	command      Expose a local CLI command as an HTTP endpoint
//
// Management Commands:
//
//	config       Manage nfltr configuration (sign in, the relay)
//	status       Check server connectivity and agent list
//	diagnose     Run connectivity diagnostics (DNS, TCP, TLS, gRPC)
//	ssh-proxy    SSH ProxyCommand helper (tunnel SSH via rpc-server)
//
// Run "nfltr <command> --help" for command-specific usage.
package main

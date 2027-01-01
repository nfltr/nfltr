// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package localendpoint

import "net"

// listenUnix binds an AF_UNIX socket (Windows 10 1803+); its access follows
// the directory's ACL, so put it in a directory of the user's profile.
// allow:wrapper
func listenUnix(path string) (net.Listener, error) { return net.Listen("unix", path) }

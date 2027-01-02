// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package localendpoint

import (
	"errors"
	"net"
)

var errNoPipes = errors.New("pipe: endpoints are Windows named pipes; use unix:<path> here")

func listenPipe(string) (net.Listener, error) { return nil, errNoPipes }

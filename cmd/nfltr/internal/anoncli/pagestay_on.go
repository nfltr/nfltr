// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js && nfltr_teststep

package anoncli

// pageStaysDirect: this page engine is the direct cells' (make
// test-receive-page): a share that moved to the data channel is not
// measured back to the relay (pageDialer.stay), so a cell that names the
// direct path does not depend on how fast its host's browser is. The
// released page has no such switch.
const pageStaysDirect = true

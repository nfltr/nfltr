// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

//go:debug tracebacklabels=1

package httpingress

// goAllocs is what the Go release adds to an allocation budget: none on
// Go 1.27 with its default tracebacklabels=1 (a go directive below 1.27
// would default it to 0, which costs front 4 more).
const goAllocs = 0

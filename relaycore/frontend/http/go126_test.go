// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

package httpingress

// goAllocs is what the Go release adds to an allocation budget: front
// allocates 4 more per request on Go 1.26 than on 1.27.
const goAllocs = 4

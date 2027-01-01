// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package spec exports nfltr's TLA+ modules, so a module that vendors nfltr
// resolves claims against them offline: the operator's private repository's site
// diagram truth check (`%% truth: tla <Module> ...`).
package spec

import "embed"

// TLA holds every spec/<dir>/<Module>.tla at that path.
//
//go:embed */*.tla
var TLA embed.FS

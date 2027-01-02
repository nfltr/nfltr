// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package docsref holds the drift tests that render the reference documents
// under docs/reference/ from the code: task event types, metrics, wire and
// API contracts, the architecture map, the relay's settings, and the check
// that docs/spec cites code that exists. `make docs-generate` runs them with
// NFLTR_DOCS_WRITE=1 to rewrite the documents (internal/platform/docgen).
package docsref

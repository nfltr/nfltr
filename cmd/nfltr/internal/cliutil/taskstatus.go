// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

// TaskStatusJSON is a flexible wrapper for get_task_status output: the full
// nested document, accepted as-is and re-rendered. It lives here (a shared,
// importable package) rather than package main so extracted CLI sub-packages
// can reference the same task-status shape without importing main.
type TaskStatusJSON map[string]any

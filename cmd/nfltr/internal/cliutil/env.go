// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package cliutil holds small, dependency-free helpers shared across the
// nfltr CLI and its sub-packages (e.g. internal/mcpadapters). It exists so
// extracted sub-packages can reuse these leaf utilities without importing
// package main (which is not importable). Keep this package tiny and free of
// nfltr-specific types.
package cliutil

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// EnvOrDefault returns the value of environment variable key, or def when the
// variable is unset or empty.
func EnvOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// EnvOrDefaultInt returns the int value of environment variable key, or def
// when the variable is unset, empty, or not a valid integer.
func EnvOrDefaultInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// EnvOrBool returns the bool value of environment variable key, or def when
// the variable is unset, empty, or not a valid bool.
func EnvOrBool(key string, def bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

// EnvOrDuration returns the time.Duration value of environment variable
// key, or fallback when the variable is unset, empty, or not a valid
// duration.
func EnvOrDuration(key string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	duration, err := Length(value)
	if err != nil {
		return fallback
	}
	return duration
}

// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build nfltr_teststep

package teststep

import (
	"fmt"
	"os"
	"time"
)

// Here announces the point name and, when Env names it, stops there until
// a signal ends the process.
func Here(name string) {
	want, ok := os.LookupEnv(Env)
	if !ok {
		return
	}
	if name != want {
		fmt.Fprintf(os.Stderr, "nfltr-test-step %s pid %d\n", name, os.Getpid())
		return
	}
	fmt.Fprintf(os.Stderr, "nfltr-test-step %s pid %d pause\n", name, os.Getpid())
	for {
		time.Sleep(time.Hour)
	}
}

// AnswerWait is AnswerWaitEnv's duration; zero (orgenrol.AnswerWait)
// without it.
func AnswerWait() time.Duration {
	v := os.Getenv(AnswerWaitEnv)
	if v == "" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		panic(AnswerWaitEnv + ": " + err.Error())
	}
	return d
}

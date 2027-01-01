// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package teststep names the points between a command's state writes, so
// a test can interrupt the real binary there (the journey's interrupts
// story). Only the tests' build (-tags nfltr_teststep, nfltrtestbin) acts
// on them: there, with NFLTR_TEST_STEP set, Here prints each point it
// passes to stderr ("nfltr-test-step NAME pid PID") and stops for good at
// the point NFLTR_TEST_STEP names ("... pause"), for the test's SIGINT.
// The release's Here does nothing.
//
// AnswerWait is the tests' other seam: NFLTR_TEST_ANSWER_WAIT (a duration)
// is how long that build's machine waits for its organisation's issuer to
// answer a renewal, for a test whose issuer is off for good. The release
// always waits orgenrol.AnswerWait.
package teststep

// Env names the point a test's binary stops at.
const Env = "NFLTR_TEST_STEP"

// AnswerWaitEnv shortens the wait for the issuer's answer (AnswerWait).
const AnswerWaitEnv = "NFLTR_TEST_ANSWER_WAIT"

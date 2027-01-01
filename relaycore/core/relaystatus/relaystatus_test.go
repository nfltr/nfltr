// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaystatus_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	spb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"

	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/relaystatus"
)

// onlyInfo is st's one detail, which must be an ErrorInfo.
func onlyInfo(t *testing.T, details []any) *errdetails.ErrorInfo {
	t.Helper()
	if len(details) != 1 {
		t.Fatalf("%d details, want one ErrorInfo: %v", len(details), details)
	}
	info, ok := details[0].(*errdetails.ErrorInfo)
	if !ok {
		t.Fatalf("detail %T, want *errdetails.ErrorInfo", details[0])
	}
	return info
}

// New carries the code and message, and one ErrorInfo naming the reason
// by its enum value name in the relay's domain: clients branch on that
// reason, never on the message.
func TestNewCarriesReasonInRelayDomain(t *testing.T) {
	t.Parallel()
	st := relaystatus.New(codes.Unauthenticated, relayv1.ErrorReason_ERROR_REASON_MACHINE_REVOKED, "revoked")
	if st.Code() != codes.Unauthenticated || st.Message() != "revoked" {
		t.Fatalf("code %v message %q, want Unauthenticated %q", st.Code(), st.Message(), "revoked")
	}
	info := onlyInfo(t, st.Details())
	if info.Reason != "ERROR_REASON_MACHINE_REVOKED" || info.Domain != relaystatus.Domain {
		t.Fatalf("ErrorInfo reason %q domain %q, want ERROR_REASON_MACHINE_REVOKED %q", info.Reason, info.Domain, relaystatus.Domain)
	}
	if relaystatus.Domain != "relay.nfltr.xyz" {
		t.Fatalf("Domain %q: clients match relay.nfltr.xyz", relaystatus.Domain)
	}
}

// WriteHTTP answers with the HTTP status asked for and New's status as
// JSON (grpc-gateway's shape): the same code, message and ErrorInfo a
// gRPC client reads.
func TestWriteHTTPIsNewAsJSON(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	relaystatus.WriteHTTP(rec, http.StatusUnauthorized, codes.Unauthenticated, relayv1.ErrorReason_ERROR_REASON_MACHINE_EXPIRED, "expired")
	res := rec.Result()
	defer res.Body.Close() //nolint:errcheck
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("HTTP %d, want 401", res.StatusCode)
	}
	if ct := res.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type %q, want application/json", ct)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	var got spb.Status
	if err := protojson.Unmarshal(body, &got); err != nil {
		t.Fatalf("body is not a google.rpc.Status: %v: %s", err, body)
	}
	if codes.Code(got.Code) != codes.Unauthenticated || got.Message != "expired" { // #nosec G115 -- a grpc code
		t.Fatalf("code %v message %q, want Unauthenticated %q", codes.Code(got.Code), got.Message, "expired") // #nosec G115 -- a grpc code
	}
	if len(got.Details) != 1 {
		t.Fatalf("%d details, want one ErrorInfo: %s", len(got.Details), body)
	}
	var info errdetails.ErrorInfo
	if err := got.Details[0].UnmarshalTo(&info); err != nil {
		t.Fatalf("detail is not an ErrorInfo: %v", err)
	}
	if info.Reason != "ERROR_REASON_MACHINE_EXPIRED" || info.Domain != relaystatus.Domain {
		t.Fatalf("ErrorInfo reason %q domain %q", info.Reason, info.Domain)
	}
}

// MachineReason names each typed machine refusal, wrapped or not, and
// nothing for any other error.
func TestMachineReason(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		want relayv1.ErrorReason
		ok   bool
	}{
		{"revoked", identity.ErrMachineRevoked, relayv1.ErrorReason_ERROR_REASON_MACHINE_REVOKED, true},
		{"expired", identity.ErrMachineExpired, relayv1.ErrorReason_ERROR_REASON_MACHINE_EXPIRED, true},
		{"not enrolled", identity.ErrMachineNotEnrolled, relayv1.ErrorReason_ERROR_REASON_MACHINE_NOT_ENROLLED, true},
		{"wrapped", fmt.Errorf("provider: %w", identity.ErrMachineRevoked), relayv1.ErrorReason_ERROR_REASON_MACHINE_REVOKED, true},
		{"other", errors.New("disk full"), 0, false},
		{"nil", nil, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := relaystatus.MachineReason(tc.err)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("MachineReason(%v) = %v %v, want %v %v", tc.err, got, ok, tc.want, tc.ok)
			}
		})
	}
}

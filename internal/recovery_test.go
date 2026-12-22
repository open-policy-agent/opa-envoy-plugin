// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package internal

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/open-policy-agent/opa/v1/logging/test"
)

func TestUnaryPanicRecoveryInterceptor(t *testing.T) {
	logger := test.New()
	interceptor := unaryPanicRecoveryInterceptor(logger)

	resp, err := interceptor(
		context.Background(),
		"req",
		&grpc.UnaryServerInfo{FullMethod: "/envoy.service.auth.v3.Authorization/Check"},
		func(context.Context, any) (any, error) {
			panic("secret-internal-detail")
		},
	)
	if resp != nil {
		t.Fatalf("expected nil response on panic, got %v", resp)
	}
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected codes.Internal, got %v (%v)", status.Code(err), err)
	}
	if strings.Contains(err.Error(), "secret-internal-detail") {
		t.Fatalf("internal panic value leaked to caller: %v", err)
	}
	entries := logger.Entries()
	if len(entries) != 1 || entries[0].Fields["method"] != "/envoy.service.auth.v3.Authorization/Check" {
		t.Fatalf("expected structured panic log entry, got %+v", entries)
	}
	if entries[0].Fields["stack"] == "" {
		t.Fatal("expected stack trace in panic log entry")
	}

	// Normal call passes through unchanged.
	okResp, okErr := interceptor(
		context.Background(),
		"req",
		&grpc.UnaryServerInfo{FullMethod: "/test/Ok"},
		func(context.Context, any) (any, error) {
			return "allowed", nil
		},
	)
	if okErr != nil || okResp != "allowed" {
		t.Fatalf("expected passthrough (allowed, nil), got (%v, %v)", okResp, okErr)
	}
}

func TestStreamPanicRecoveryInterceptor(t *testing.T) {
	logger := test.New()
	interceptor := streamPanicRecoveryInterceptor(logger)

	err := interceptor(
		nil,
		nil,
		&grpc.StreamServerInfo{FullMethod: "/test/Stream"},
		func(any, grpc.ServerStream) error {
			panic("stream-boom")
		},
	)
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected codes.Internal, got %v (%v)", status.Code(err), err)
	}
	if strings.Contains(err.Error(), "stream-boom") {
		t.Fatalf("internal panic value leaked to caller: %v", err)
	}
	entries := logger.Entries()
	if len(entries) != 1 || entries[0].Fields["method"] != "/test/Stream" {
		t.Fatalf("expected structured panic log entry, got %+v", entries)
	}

	// Normal stream call passes through unchanged.
	if err := interceptor(nil, nil, &grpc.StreamServerInfo{FullMethod: "/test/StreamOK"}, func(any, grpc.ServerStream) error {
		return nil
	}); err != nil {
		t.Fatalf("expected nil error on normal stream call, got %v", err)
	}
}

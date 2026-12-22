// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package internal

import (
	"context"
	"runtime/debug"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/open-policy-agent/opa/v1/logging"
)

func logRecoveredPanic(logger logging.Logger, kind, method string, recovered any) {
	if logger == nil {
		return
	}
	logger.WithFields(map[string]any{
		"method": method,
		"panic":  recovered,
		"stack":  string(debug.Stack()),
	}).Error("Recovered from panic in gRPC %s handler.", kind)
}

func unaryPanicRecoveryInterceptor(logger logging.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		defer func() {
			if r := recover(); r != nil {
				method := ""
				if info != nil {
					method = info.FullMethod
				}
				logRecoveredPanic(logger, "unary", method, r)
				err = status.Error(codes.Internal, "internal server error")
			}
		}()
		return handler(ctx, req)
	}
}

func streamPanicRecoveryInterceptor(logger logging.Logger) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
		defer func() {
			if r := recover(); r != nil {
				method := ""
				if info != nil {
					method = info.FullMethod
				}
				logRecoveredPanic(logger, "stream", method, r)
				err = status.Error(codes.Internal, "internal server error")
			}
		}()
		return handler(srv, ss)
	}
}

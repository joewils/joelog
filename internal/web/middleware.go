package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

type requestIDContextKey struct{}

type responseStatusRecorder struct {
	http.ResponseWriter
	status int
}

func (recorder *responseStatusRecorder) WriteHeader(status int) {
	recorder.status = status
	recorder.ResponseWriter.WriteHeader(status)
}

func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		id := newRequestID()
		response.Header().Set("X-Request-ID", id)
		ctx := context.WithValue(request.Context(), requestIDContextKey{}, id)
		next.ServeHTTP(response, request.WithContext(ctx))
	})
}

func requestLogger(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		started := time.Now()
		recorder := &responseStatusRecorder{ResponseWriter: response, status: http.StatusOK}
		next.ServeHTTP(recorder, request)
		logger.Info("HTTP request",
			"request_id", RequestID(request.Context()),
			"method", request.Method,
			"path", safeLogPath(request.URL.Path),
			"status", recorder.status,
			"duration_ms", time.Since(started).Milliseconds(),
		)
	})
}

func safeLogPath(path string) string {
	if strings.HasPrefix(path, "/invitations/") {
		if strings.HasSuffix(path, "/accept") {
			return "/invitations/[redacted]/accept"
		}
		return "/invitations/[redacted]"
	}
	if strings.HasPrefix(path, "/verify-email/confirm/") {
		return "/verify-email/confirm/[redacted]"
	}
	if strings.HasPrefix(path, "/reset-password/") {
		return "/reset-password/[redacted]"
	}
	return path
}

func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDContextKey{}).(string)
	return id
}

func newRequestID() string {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		panic("generate request ID: " + err.Error())
	}
	return hex.EncodeToString(buffer)
}

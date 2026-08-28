package web

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealth(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	response := httptest.NewRecorder()

	testServer(nil).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, response.Code)
	}
	if response.Body.String() != "ok\n" {
		t.Fatalf("expected health response, got %q", response.Body.String())
	}
}

func TestWelcomePage(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()

	testServer(nil).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, response.Code)
	}
	for _, content := range []string{"JoeLog", "Personal firearm collections", "family and close friends", "Data encryption", "Privacy", "Role-based access", "Logical tenant isolation", "Provenance with a purpose", "Insurance readiness", "Estate continuity", "ATF-informed recordkeeping", "Built with regulated-record discipline", "not currently an ATF-compliant electronic recordkeeping system", "Annual plans", "Starter features", "Collector features", "Collector Plus features", "$30", "$100", "Regulated FFL recordkeeping will be priced separately"} {
		if !strings.Contains(response.Body.String(), content) {
			t.Fatalf("expected welcome page to contain %q", content)
		}
	}
}

func TestDashboardIncludesHTMXStats(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/app", nil)
	response := httptest.NewRecorder()

	testServer(nil).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, response.Code)
	}
	if !strings.Contains(response.Body.String(), `hx-get="/app/dashboard/stats"`) {
		t.Fatal("expected dashboard to include the HTMX stats endpoint")
	}
	if strings.Contains(response.Body.String(), "Forms 4473") {
		t.Fatal("expected dashboard to hide Forms 4473 navigation")
	}
}

func TestDashboardStatsPartial(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/app/dashboard/stats", nil)
	response := httptest.NewRecorder()

	testServer(nil).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, response.Code)
	}
	if strings.Contains(response.Body.String(), "<!doctype html>") {
		t.Fatal("expected an HTML partial, got a full page")
	}
	if !strings.Contains(response.Body.String(), "On hand") {
		t.Fatal("expected statistics markup")
	}
}

func TestHealthReportsDependencyFailure(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	response := httptest.NewRecorder()

	testServer(stubHealthChecker{err: errors.New("database unavailable")}).ServeHTTP(response, request)

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, response.Code)
	}
}

func TestResponseIncludesGeneratedRequestID(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	request.Header.Set("X-Request-ID", "untrusted-client-value")
	response := httptest.NewRecorder()

	testServer(nil).ServeHTTP(response, request)

	requestID := response.Header().Get("X-Request-ID")
	if len(requestID) != 32 {
		t.Fatalf("expected generated 32-character request ID, got %q", requestID)
	}
	if requestID == "untrusted-client-value" {
		t.Fatal("expected client request ID to be replaced")
	}
}

type stubHealthChecker struct {
	err error
}

func (checker stubHealthChecker) Health(context.Context) error {
	return checker.err
}

func testServer(healthChecker HealthChecker) http.Handler {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewServer(Dependencies{HealthChecker: healthChecker, Logger: logger})
}

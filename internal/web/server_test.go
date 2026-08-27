package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealth(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	response := httptest.NewRecorder()

	NewServer().ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, response.Code)
	}
	if response.Body.String() != "ok\n" {
		t.Fatalf("expected health response, got %q", response.Body.String())
	}
}

func TestDashboardIncludesHTMXStats(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/app", nil)
	response := httptest.NewRecorder()

	NewServer().ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, response.Code)
	}
	if !strings.Contains(response.Body.String(), `hx-get="/app/dashboard/stats"`) {
		t.Fatal("expected dashboard to include the HTMX stats endpoint")
	}
}

func TestDashboardStatsPartial(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/app/dashboard/stats", nil)
	response := httptest.NewRecorder()

	NewServer().ServeHTTP(response, request)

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

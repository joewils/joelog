package delegation

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequestGuardLimitsAndCorrelation(t *testing.T) {
	guard := NewRequestGuard(2, 1)
	handler := guard.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), PeerIdentity)
	for attempt := 0; attempt < 3; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "https://example.test/mcp", nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if attempt < 2 {
			if response.Code != http.StatusNoContent || response.Header().Get("X-Request-ID") == "" ||
				response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("request %d failed: %d %#v", attempt, response.Code, response.Header())
			}
		} else if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
			t.Fatalf("rate limit missing: %d %#v", response.Code, response.Header())
		}
	}
}

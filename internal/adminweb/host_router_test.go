package adminweb

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRouteByHostIsolatesProductionAdminSurface(t *testing.T) {
	admin := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(210) })
	public := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(211) })
	router := RouteByHost("admin.example.com", false, admin, public)

	publicAdminPath := httptest.NewRequest(http.MethodGet, "https://app.example.com/admin", nil)
	publicAdminPath.Host = "app.example.com"
	publicResponse := httptest.NewRecorder()
	router.ServeHTTP(publicResponse, publicAdminPath)
	if publicResponse.Code != 211 {
		t.Fatalf("expected public handler on public host, got %d", publicResponse.Code)
	}

	adminRequest := httptest.NewRequest(http.MethodGet, "https://admin.example.com/admin", nil)
	adminRequest.Host = "admin.example.com"
	adminResponse := httptest.NewRecorder()
	router.ServeHTTP(adminResponse, adminRequest)
	if adminResponse.Code != 210 {
		t.Fatalf("expected admin handler on admin host, got %d", adminResponse.Code)
	}
}

func TestRouteByHostAllowsOnlyAdminPrefixOnSharedDevelopmentHost(t *testing.T) {
	admin := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(210) })
	public := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(211) })
	router := RouteByHost("localhost", true, admin, public)

	for path, expected := range map[string]int{"/admin": 210, "/admin/users": 210, "/app": 211, "/administrator": 211} {
		request := httptest.NewRequest(http.MethodGet, "http://localhost"+path, nil)
		request.Host = "localhost:8080"
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != expected {
			t.Fatalf("path %s: expected %d, got %d", path, expected, response.Code)
		}
	}
}

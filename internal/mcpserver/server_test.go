package mcpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/joewils/joeffl/internal/delegation"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
)

func TestTransportRequiresBearerAndCanonicalHost(t *testing.T) {
	manager := dbtest.OpenMariaDB(t)
	const (
		issuer   = "https://mcp.example.test"
		clientID = "test-client"
	)
	oauth, err := delegation.NewOAuthServer(
		manager.Control(), issuer, issuer+"/mcp", clientID, "Test Client",
		"http://127.0.0.1:8765/callback",
	)
	if err != nil {
		t.Fatalf("create OAuth server: %v", err)
	}
	handler, err := New(Dependencies{
		OAuth:         oauth,
		Organizations: organizations.NewService(manager.Control(), manager),
		Tenants:       manager,
	})
	if err != nil {
		t.Fatalf("create MCP server: %v", err)
	}

	request := httptest.NewRequest(http.MethodPost, issuer+"/mcp", http.NoBody)
	request.Host = "mcp.example.test"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-free MCP request status=%d, want 401", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, issuer+"/mcp", http.NoBody)
	request.Host = "mcp.example.test"
	request.AddCookie(&http.Cookie{Name: "joelog_session", Value: "website-session"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-only MCP request status=%d, want 401", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, issuer+"/mcp", http.NoBody)
	request.Host = "attacker.example.test"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("non-canonical MCP host status=%d, want 404", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, issuer+"/mcp", http.NoBody)
	request.Host = "mcp.example.test"
	request.Header.Set("Origin", "https://client.example.test")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("browser-origin MCP request status=%d, want 403", response.Code)
	}
}

func TestMetadataIsPublicButHostBound(t *testing.T) {
	manager := dbtest.OpenMariaDB(t)
	const issuer = "https://mcp.example.test"
	oauth, err := delegation.NewOAuthServer(
		manager.Control(), issuer, issuer+"/mcp", "test-client", "Test Client",
		"http://127.0.0.1:8765/callback",
	)
	if err != nil {
		t.Fatalf("create OAuth server: %v", err)
	}
	handler, err := New(Dependencies{
		OAuth:         oauth,
		Organizations: organizations.NewService(manager.Control(), manager),
		Tenants:       manager,
	})
	if err != nil {
		t.Fatalf("create MCP server: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, issuer+"/.well-known/oauth-protected-resource/mcp", nil)
	request.Host = "mcp.example.test"
	request.Header.Set("Origin", "https://client.example.test")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("protected-resource metadata status=%d, want 200", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, issuer+"/.well-known/oauth-authorization-server", nil)
	request.Host = "attacker.example.test"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("non-canonical metadata host status=%d, want 404", response.Code)
	}
}

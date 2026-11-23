package mcpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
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
	oauth, err := newTestOAuthServer(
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

func TestSelfServiceOAuthMetadataAndEndpointBoundaries(t *testing.T) {
	manager := dbtest.OpenMariaDB(t)
	const issuer = "https://mcp.example.test"
	oauth, err := delegation.NewOAuthServer(manager.Control(), issuer, issuer+"/mcp", "", "", "", delegation.OAuthOptions{DCREnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Dependencies{OAuth: oauth, Organizations: organizations.NewService(manager.Control(), manager), Tenants: manager})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, issuer+"/.well-known/oauth-authorization-server", nil))
	var metadata map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata["registration_endpoint"] != issuer+"/oauth/register" || metadata["revocation_endpoint"] != issuer+"/oauth/revoke" || metadata["client_id_metadata_document_supported"] != nil {
		t.Fatal("OAuth discovery misadvertises implemented endpoints or CIMD")
	}
	body := `{"client_name":"Pilot","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"token_endpoint_auth_method":"none"}`
	for _, endpoint := range []string{"/oauth/register", "/oauth/token", "/oauth/revoke"} {
		for _, invalid := range []string{"host", "origin"} {
			request := httptest.NewRequest(http.MethodPost, issuer+endpoint, strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			if invalid == "host" {
				request.Host = "attacker.example"
			} else {
				request.Header.Set("Origin", "https://claude.ai")
			}
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			expected := http.StatusForbidden
			if invalid == "host" {
				expected = http.StatusNotFound
			}
			if response.Code != expected {
				t.Fatalf("%s %s boundary: status=%d", endpoint, invalid, response.Code)
			}
		}
	}
	request := httptest.NewRequest(http.MethodPost, issuer+"/oauth/register", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("valid registration rejected: %d", response.Code)
	}
	var grants int
	if err := manager.Control().QueryRow(`SELECT COUNT(*) FROM mcp_oauth_grants`).Scan(&grants); err != nil || grants != 0 {
		t.Fatal("registration granted account access")
	}
}

func TestMetadataIsPublicButHostBound(t *testing.T) {
	manager := dbtest.OpenMariaDB(t)
	const issuer = "https://mcp.example.test"
	oauth, err := newTestOAuthServer(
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

func TestDiscoveryAdvertisesAllDelegatedScopes(t *testing.T) {
	manager := dbtest.OpenMariaDB(t)
	const issuer = "https://mcp.example.test"
	oauth, err := newTestOAuthServer(
		manager.Control(), issuer, issuer+"/mcp", "test-client", "Test Client",
		"http://127.0.0.1:8765/callback",
	)
	if err != nil {
		t.Fatalf("create OAuth server: %v", err)
	}
	for _, mutationsEnabled := range []bool{false, true} {
		name := "read-only"
		if mutationsEnabled {
			name = "mutations-enabled"
		}
		t.Run(name, func(t *testing.T) {
			handler, err := New(Dependencies{
				OAuth:            oauth,
				Organizations:    organizations.NewService(manager.Control(), manager),
				Tenants:          manager,
				DB:               manager.Control(),
				MutationsEnabled: mutationsEnabled,
			})
			if err != nil {
				t.Fatalf("create MCP server: %v", err)
			}
			for _, path := range []string{
				"/.well-known/oauth-protected-resource/mcp",
				"/.well-known/oauth-authorization-server",
			} {
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, issuer+path, nil))
				if response.Code != http.StatusOK {
					t.Fatalf("%s status=%d, want 200", path, response.Code)
				}
				var metadata struct {
					ScopesSupported []string `json:"scopes_supported"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &metadata); err != nil {
					t.Fatalf("decode %s: %v", path, err)
				}
				if !slices.Equal(metadata.ScopesSupported, delegation.SupportedScopes) {
					t.Errorf("%s scopes=%v, want all delegated scopes %v", path, metadata.ScopesSupported, delegation.SupportedScopes)
				}
			}
		})
	}
}

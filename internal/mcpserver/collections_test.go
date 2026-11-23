package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/joewils/joeffl/internal/delegation"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpTestTransport struct {
	token string
}

func (transport mcpTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	request = request.Clone(request.Context())
	request.Header.Set("Authorization", "Bearer "+transport.token)
	request.Host = "mcp.example.test"
	return http.DefaultTransport.RoundTrip(request)
}

func TestSDKCollectionToolsAndLiveRevocation(t *testing.T) {
	manager := dbtest.OpenMariaDB(t)
	ctx := context.Background()
	authService, err := identity.NewAuthService(manager.Control())
	if err != nil {
		t.Fatal(err)
	}
	user, err := authService.Register(ctx, identity.RegistrationInput{
		Email: "sdk-user@example.test", DisplayName: "SDK Test", Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Control().Exec(`UPDATE users SET email_verified_at = '2026-10-30T00:00:00Z' WHERE id = ?`, user.ID); err != nil {
		t.Fatal(err)
	}
	orgService := organizations.NewService(manager.Control(), manager)
	org, err := orgService.Create(ctx, organizations.CreateInput{
		OwnerUserID: user.ID, Slug: "sdk-collection", DisplayName: "SDK Collection", TimeZone: "UTC",
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := manager.OpenTenant(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	service, err := inventory.NewService(store, user.ID, organizations.RoleOwner)
	if err != nil {
		t.Fatal(err)
	}
	_, book, err := service.BootstrapPersonalCollection(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://mcp.example.test"
	const redirect = "http://127.0.0.1:8765/callback"
	oauth, err := newTestOAuthServer(manager.Control(), issuer, issuer+"/mcp", "sdk-test", "SDK Test", redirect)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := oauth.CreateGrant(ctx, user.ID, []string{"identity:read", "organizations:read", "inventory:read", "locations:read"}, []string{org.ID})
	if err != nil {
		t.Fatal(err)
	}
	token := issueCollectionTestToken(t, oauth, grant, redirect)
	handler, err := New(Dependencies{OAuth: oauth, Organizations: orgService, Tenants: manager,
		DB: manager.Control(), Objects: artifactObjects{}, MutationsEnabled: true, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(handler)
	defer httpServer.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "collection-integration-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: httpServer.URL + "/mcp", HTTPClient: &http.Client{Transport: mcpTestTransport{token: token}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	discovered := make(map[string]*mcp.Tool)
	params := &mcp.ListToolsParams{}
	for page := 0; ; page++ {
		if page >= 10 {
			t.Fatal("tool pagination did not terminate")
		}
		tools, err := session.ListTools(ctx, params)
		if err != nil {
			t.Fatal(err)
		}
		if len(tools.Tools) > 50 {
			t.Fatal("tool page exceeded the advertised page size")
		}
		for _, tool := range tools.Tools {
			if _, duplicate := discovered[tool.Name]; duplicate {
				t.Fatalf("duplicate tool across pages: %s", tool.Name)
			}
			discovered[tool.Name] = tool
		}
		if tools.NextCursor == "" {
			break
		}
		params.Cursor = tools.NextCursor
	}
	if len(discovered) <= 50 {
		t.Fatalf("tool discovery did not exercise pagination: count=%d", len(discovered))
	}
	for _, name := range []string{"current_access", "list_organizations", "inventory_acquire", "inventory_dispose", "documents_commit_upload", "team_list"} {
		if discovered[name] == nil {
			t.Errorf("complete paginated discovery omitted %s", name)
		}
	}
	call := func(name string, args map[string]any) (*mcp.CallToolResult, toolEnvelope) {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(result.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		var envelope toolEnvelope
		if err := json.Unmarshal(raw, &envelope); err != nil {
			t.Fatal(err)
		}
		return result, envelope
	}
	result, envelope := call("books_list", map[string]any{"organization_id": org.ID, "page_size": 1})
	if result.IsError || !envelope.OK {
		t.Fatalf("books_list: %#v %#v", result, envelope)
	}
	data := envelope.Data.(map[string]any)
	items := data["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != book.ID {
		t.Fatalf("book not returned: %#v", envelope.Data)
	}
	result, envelope = call("books_list", map[string]any{"organization_id": org.ID, "page_size": 101})
	if !result.IsError || envelope.OK {
		t.Fatal("invalid page did not return an MCP tool error")
	}
	result, envelope = call("books_list", map[string]any{"organization_id": "00000000-0000-0000-0000-000000000001"})
	if !result.IsError || envelope.OK {
		t.Fatal("unconsented organization accepted")
	}
	for _, version := range []string{"2025-11-25", "2025-06-18"} {
		t.Run(version, func(t *testing.T) {
			post := func(body any, status int, output any) {
				t.Helper()
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				request, err := http.NewRequestWithContext(ctx, http.MethodPost, httpServer.URL+"/mcp", strings.NewReader(string(raw)))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Accept", "application/json, text/event-stream")
				request.Header.Set("Mcp-Protocol-Version", version)
				response, err := (&http.Client{Transport: mcpTestTransport{token: token}}).Do(request)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				if response.StatusCode != status {
					t.Fatalf("protocol %s status=%d, want %d", version, response.StatusCode, status)
				}
				if output != nil {
					if err := json.NewDecoder(response.Body).Decode(output); err != nil {
						t.Fatal(err)
					}
				}
			}
			var initialized struct {
				Result struct {
					ProtocolVersion string `json:"protocolVersion"`
				} `json:"result"`
			}
			post(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
				"protocolVersion": version, "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "legacy-test", "version": "1.0"}}},
				http.StatusOK, &initialized)
			if initialized.Result.ProtocolVersion != version {
				t.Fatalf("negotiated unexpected protocol: %s", initialized.Result.ProtocolVersion)
			}
			post(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}, http.StatusAccepted, nil)
			var response struct {
				Result mcp.CallToolResult `json:"result"`
			}
			post(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
				"params": map[string]any{"name": "current_access", "arguments": map[string]any{}}}, http.StatusOK, &response)
			if response.Result.IsError || response.Result.StructuredContent == nil {
				t.Fatalf("legacy call failed: %+v", response.Result)
			}
		})
	}
	if err := oauth.RevokeGrant(ctx, user.ID, grant.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "books_list", Arguments: map[string]any{"organization_id": org.ID}}); err == nil {
		t.Fatal("revoked credential remained usable")
	}
}

func issueCollectionTestToken(t *testing.T, oauth *delegation.OAuthServer, grant delegation.Grant, redirect string) string {
	t.Helper()
	verifier := strings.Repeat("a", 43)
	digest := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"client_id": {grant.ClientID}, "response_type": {"code"}, "redirect_uri": {redirect},
		"scope": {strings.Join(grant.Scopes, " ")}, "state": {"sdk-test-state"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(digest[:])},
		"code_challenge_method": {"S256"}, "resource": {oauth.Resource()},
	}
	response := httptest.NewRecorder()
	if err := oauth.Authorize(response, httptest.NewRequest(http.MethodGet, oauth.Issuer()+"/oauth/authorize?"+query.Encode(), nil), grant.UserID, grant.ID); err != nil {
		t.Fatal(err)
	}
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, oauth.Issuer()+"/oauth/token", strings.NewReader(url.Values{
		"client_id": {grant.ClientID}, "grant_type": {"authorization_code"},
		"code": {location.Query().Get("code")}, "code_verifier": {verifier},
		"redirect_uri": {redirect}, "resource": {oauth.Resource()},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	if err := oauth.HandleToken(response, request); err != nil || response.Code != http.StatusOK {
		t.Fatalf("token exchange: status %d error %v", response.Code, err)
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &token); err != nil || token.AccessToken == "" {
		t.Fatal("token response missing access token")
	}
	return token.AccessToken
}

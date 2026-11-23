package web

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/joewils/joeffl/internal/delegation"
)

func TestMCPAuthorizationResumesAfterBrowserLogin(t *testing.T) {
	server := authenticatedMCPTestServer(t)
	_, csrf := registerBrowserUser(t, server, "mcp-return@example.com", "Return User")
	digest := sha256.Sum256([]byte(strings.Repeat("x", 43)))
	query := url.Values{
		"client_id": {"test-client"}, "response_type": {"code"},
		"redirect_uri": {"http://127.0.0.1:8765/callback"}, "scope": {"identity:read"},
		"state": {"resume-state"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])},
		"code_challenge_method": {"S256"}, "resource": {"http://example.com/mcp"},
	}
	target := "/oauth/authorize?" + query.Encode()
	anonymous := performRequest(t, server, http.MethodGet, target, nil, nil)
	if anonymous.Code != http.StatusSeeOther || anonymous.Header().Get("Location") != "/login" {
		t.Fatalf("anonymous authorization: %d %q", anonymous.Code, anonymous.Header().Get("Location"))
	}
	var pending *http.Cookie
	for _, cookie := range anonymous.Result().Cookies() {
		if cookie.Name == mcpReturnCookie {
			pending = cookie
		}
	}
	if pending == nil || !pending.HttpOnly {
		t.Fatal("authorization return cookie missing or not protected")
	}
	loginPage := performRequest(t, server, http.MethodGet, "/login", nil, []*http.Cookie{csrf, pending})
	login := performRequest(t, server, http.MethodPost, "/login", url.Values{
		"csrf_token": {formToken(t, loginPage)}, "email": {"mcp-return@example.com"},
		"password": {"correct horse battery staple"},
	}, []*http.Cookie{csrf, pending})
	if login.Code != http.StatusSeeOther || login.Header().Get("Location") != target {
		t.Fatalf("authorization not resumed: %d %q %s", login.Code, login.Header().Get("Location"), login.Body.String())
	}
}

func TestMCPLongAuthorizationResumesWithBoundedCookie(t *testing.T) {
	server := authenticatedTestServerWithMCP(t, false, true, true).(authenticatedBrowserServer)
	_, csrf := registerBrowserUser(t, server, "mcp-long-return@example.com", "Return User")
	callback := "https://claude.ai/api/mcp/auth_callback?tenant=" + strings.Repeat("x", 1700)
	registration := `{"client_name":"Long request pilot","redirect_uris":["` + callback + `"],"token_endpoint_auth_method":"none"}`
	request := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(registration))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("DCR failed: %d", response.Code)
	}
	var client struct {
		ID string `json:"client_id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &client); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(strings.Repeat("v", 43)))
	query := url.Values{
		"client_id": {client.ID}, "response_type": {"code"}, "redirect_uri": {callback},
		"scope": {strings.Join(delegation.SupportedScopes, " ")}, "state": {strings.Repeat("s", 1024)},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(digest[:])},
		"code_challenge_method": {"S256"}, "resource": {"http://example.com/mcp"},
	}
	target := "/oauth/authorize?" + query.Encode()
	if len(target) <= 2800 || len(target) > 8192 {
		t.Fatal("long authorization fixture does not exercise the old cookie limit")
	}
	anonymous := performRequest(t, server, http.MethodGet, target, nil, nil)
	if anonymous.Code != http.StatusSeeOther {
		t.Fatalf("long request login: %d", anonymous.Code)
	}
	var pending *http.Cookie
	for _, cookie := range anonymous.Result().Cookies() {
		if cookie.Name == mcpReturnCookie {
			pending = cookie
		}
	}
	if pending == nil || len(pending.Value) != 43 || !pending.HttpOnly {
		t.Fatal("long request used an unbounded or unprotected cookie")
	}
	page := performRequest(t, server, http.MethodGet, "/login", nil, []*http.Cookie{csrf, pending})
	login := performRequest(t, server, http.MethodPost, "/login", url.Values{
		"csrf_token": {formToken(t, page)}, "email": {"mcp-long-return@example.com"},
		"password": {"correct horse battery staple"},
	}, []*http.Cookie{csrf, pending})
	if login.Code != http.StatusSeeOther || login.Header().Get("Location") != target {
		t.Fatal("long authorization was not resumed exactly")
	}
	var remaining int
	if err := server.manager.Control().QueryRow(`SELECT COUNT(*) FROM mcp_oauth_authorization_returns`).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("login did not consume its pending authorization")
	}
}

func TestMCPPendingAuthorizationRejectsExternalRedirect(t *testing.T) {
	server := authenticatedMCPTestServer(t)
	_, csrf := registerBrowserUser(t, server, "mcp-return-forged@example.com", "Return User")
	cookie := &http.Cookie{Name: mcpReturnCookie,
		Value: base64.RawURLEncoding.EncodeToString([]byte("https://attacker.example/oauth/authorize"))}
	page := performRequest(t, server, http.MethodGet, "/login", nil, []*http.Cookie{csrf, cookie})
	response := performRequest(t, server, http.MethodPost, "/login", url.Values{
		"csrf_token": {formToken(t, page)}, "email": {"mcp-return-forged@example.com"},
		"password": {"correct horse battery staple"},
	}, []*http.Cookie{csrf, cookie})
	if response.Code != http.StatusBadRequest || response.Header().Get("Location") != "" {
		t.Fatalf("external return accepted: %d %q", response.Code, response.Header().Get("Location"))
	}
}

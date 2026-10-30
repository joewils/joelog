package web

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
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

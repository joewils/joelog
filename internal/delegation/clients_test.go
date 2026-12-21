package delegation

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
)

func TestDCRCallbackProfiles(t *testing.T) {
	for _, raw := range []string{
		"https://claude.ai/api/mcp/auth_callback",
		"https://chatgpt.com/connector_platform_oauth_redirect",
		"https://chatgpt.com/connector/oauth/opaque-id",
		"https://vscode.dev/redirect", "http://127.0.0.1:33418/",
		"https://insiders.vscode.dev/redirect", "http://127.0.0.1/",
		"http://[::1]:33419/callback?session=pilot",
		"https://oauth-redirect.googleusercontent.com/r/gemini-app",
		"https://oauth-redirect.googleusercontent.com/a/app_123",
	} {
		if !approvedDCRCallback(raw) {
			t.Errorf("rejected supported callback profile %q", raw)
		}
	}
	for _, raw := range []string{
		"https://claude.ai.attacker.test/api/mcp/auth_callback",
		"https://attacker@claude.ai/api/mcp/auth_callback",
		"https://claude.ai:444/api/mcp/auth_callback",
		"https://claude.ai/api/mcp/auth_callback#fragment",
		"https://claude.ai/api/mcp/%61uth_callback",
		"https://claude.ai/api/mcp/../mcp/auth_callback",
		"https://claude.ai//api/mcp/auth_callback",
		"https://claude.ai/api/mcp/auth_callback?code=existing",
		"https://chatgpt.com/connector/oauth/", "https://chatgpt.com/connector/oauth/id/elsewhere",
		"https://chatgpt.com/anything", "https://vscode.dev/redirect/elsewhere",
		"https://oauth-redirect.googleusercontent.com/r/",
		"https://oauth-redirect.googleusercontent.com/r/app/extra",
		"https://test.oauth-redirect.googleusercontent.com/r/app",
		"https://oauth-redirect.googleusercontent.com.attacker.test/r/app",
		"http://localhost:33418/", "http://127.0.0.2:33418/", "http://192.168.1.1:33418/",
		"http://0.0.0.0:33418/", "http://localhost/", "http://127.0.0.1:0/",
		"https://insiders.vscode.dev/redirect/elsewhere", "https://evil.vscode.dev/redirect",
		"http://127.0.0.1:99999/", "https://claude.ai/api/mcp/auth_callback\n",
		"https://claude.ai/api/mcp/auth_callback?bad=%ZZ",
	} {
		if approvedDCRCallback(raw) {
			t.Errorf("accepted unsafe callback %q", raw)
		}
	}
	c := Client{Source: "dcr", RedirectURIs: []string{"http://127.0.0.1:33418/callback?session=a"}}
	if !c.AllowsRedirect("http://127.0.0.1:33419/callback?session=a") {
		t.Fatal("RFC 8252 port fallback rejected")
	}
	for _, raw := range []string{"http://127.0.0.1:33419/elsewhere?session=a", "http://127.0.0.1:33419/callback?session=b", "http://[::1]:33419/callback?session=a"} {
		if c.AllowsRedirect(raw) {
			t.Errorf("port fallback changed callback identity: %q", raw)
		}
	}
	portless := Client{Source: "dcr", RedirectURIs: []string{"http://127.0.0.1/"}}
	if !portless.AllowsRedirect("http://127.0.0.1:52011/") || !portless.AllowsRedirect("http://127.0.0.1/") {
		t.Fatal("portless loopback registration rejected an RFC 8252 port")
	}
	for _, raw := range []string{"http://127.0.0.1:52011/elsewhere", "http://[::1]:52011/"} {
		if portless.AllowsRedirect(raw) {
			t.Errorf("portless loopback changed callback identity: %q", raw)
		}
	}
	c.Source = "legacy"
	if c.AllowsRedirect("http://127.0.0.1:33419/callback?session=a") {
		t.Fatal("legacy exact callback registration changed")
	}
}

func registerTestClient(t *testing.T, s *OAuthServer, redirect, name, scope string) Client {
	t.Helper()
	metadata := registrationRequest{ClientName: name, RedirectURIs: []string{redirect}, TokenEndpointAuthMethod: "none", Scope: scope}
	body, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	response := registrationResponse(s, string(body))
	if response.Code != http.StatusCreated {
		t.Fatalf("DCR failed: status=%d body=%s", response.Code, response.Body.String())
	}
	var result struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	client, err := LoadClient(context.Background(), s.db, result.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func registrationResponse(s *OAuthServer, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, s.issuer+"/oauth/register", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.RegistrationHandler().ServeHTTP(response, request)
	return response
}

func newDCRTestServer(t *testing.T, opts OAuthOptions) (*OAuthServer, *sql.DB, string) {
	t.Helper()
	db := dbtest.OpenMariaDB(t).Control()
	user := uuid.NewString()
	if _, err := db.Exec(`INSERT INTO users (id, email, display_name, email_verified_at) VALUES (?, ?, 'Multi Client', '2026-11-23T00:00:00Z')`, user, user+"@example.test"); err != nil {
		t.Fatal(err)
	}
	opts.DCREnabled = true
	s, err := NewOAuthServer(db, "https://joelog.example", "https://joelog.example/mcp", "", "", "", opts)
	if err != nil {
		t.Fatal(err)
	}
	return s, db, user
}

func clientCode(t *testing.T, s *OAuthServer, client Client, user, redirect string) (string, string, Grant) {
	t.Helper()
	grant, err := s.CreateClientGrant(context.Background(), client.ID, user, []string{"identity:read"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	verifier := strings.Repeat("v", 43)
	digest := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"client_id": {client.ID}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {"identity:read"}, "state": {"private-state"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(digest[:])},
		"code_challenge_method": {"S256"}, "resource": {s.Resource()},
	}
	response := httptest.NewRecorder()
	err = s.Authorize(response, httptest.NewRequest(http.MethodGet, s.Issuer()+"/oauth/authorize?"+query.Encode(), nil), user, grant.ID)
	if err != nil {
		t.Fatalf("authorize registered client: %v", err)
	}
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil || location.Query().Get("iss") != s.Issuer() || location.Query().Get("code") == "" {
		t.Fatal("missing bound code or issuer")
	}
	return location.Query().Get("code"), verifier, grant
}

func tokenForm(t *testing.T, s *OAuthServer, clientID string, values url.Values) (*httptest.ResponseRecorder, tokenResponse) {
	t.Helper()
	values.Set("client_id", clientID)
	values.Set("resource", s.Resource())
	request := httptest.NewRequest(http.MethodPost, s.Issuer()+"/oauth/token", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	if err := s.HandleToken(response, request); err != nil {
		t.Fatal(err)
	}
	var result tokenResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("invalid token JSON: %v", err)
	}
	return response, result
}

func TestDCRAcceptsVSCodeRegistrationRequest(t *testing.T) {
	s, db, _ := newDCRTestServer(t, OAuthOptions{})
	// Mirrors VS Code's fetchDynamicRegistration body; one rejected callback
	// makes VS Code fall back to a manual client ID prompt.
	response := registrationResponse(s, `{"client_name":"Visual Studio Code","client_uri":"https://code.visualstudio.com",
		"grant_types":["authorization_code","refresh_token"],"response_types":["code"],
		"redirect_uris":["https://insiders.vscode.dev/redirect","https://vscode.dev/redirect","http://127.0.0.1/","http://127.0.0.1:33418/"],
		"scope":"identity:read organizations:read inventory:read","token_endpoint_auth_method":"none","application_type":"native"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("VS Code registration rejected: status=%d body=%s", response.Code, response.Body.String())
	}
	var result struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	client, err := LoadClient(context.Background(), db, result.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	for _, redirect := range []string{"http://127.0.0.1:33418/", "http://127.0.0.1:50123/", "https://insiders.vscode.dev/redirect"} {
		if !client.AllowsRedirect(redirect) {
			t.Errorf("VS Code callback %q not allowed", redirect)
		}
	}
}

func TestMultipleOAuthClientsPersistAndRemainIsolated(t *testing.T) {
	s, db, user := newDCRTestServer(t, OAuthOptions{})
	callbacks := []string{
		"http://127.0.0.1:33418/", "https://chatgpt.com/connector_platform_oauth_redirect",
		"https://oauth-redirect.googleusercontent.com/r/joelog-pilot", "https://claude.ai/api/mcp/auth_callback",
	}
	var clients []Client
	var tokens []tokenResponse
	for i, callback := range callbacks {
		client := registerTestClient(t, s, callback, "Unverified client", "identity:read organizations:read")
		clients = append(clients, client)
		if i == 0 {
			callback = "http://127.0.0.1:33419/"
		}
		code, verifier, _ := clientCode(t, s, client, user, callback)
		foreign := clients[0].ID
		if i == 0 {
			foreign = "unknown-client"
		}
		response, _ := tokenForm(t, s, foreign, url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {callback}, "code": {code}, "code_verifier": {verifier}})
		if response.Code < 400 {
			t.Fatal("foreign client redeemed authorization code")
		}
		if i == 0 {
			response, _ = tokenForm(t, s, client.ID, url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {callbacks[0]}, "code": {code}, "code_verifier": {verifier}})
			if response.Code < 400 {
				t.Fatal("code accepted a different loopback port on exchange")
			}
		}
		response, token := tokenForm(t, s, client.ID, url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {callback}, "code": {code}, "code_verifier": {verifier}})
		if response.Code != 200 || token.AccessToken == "" || token.RefreshToken == "" {
			t.Fatal("registered client could not exchange its own code")
		}
		tokens = append(tokens, token)
	}
	// Reconstruct from the same DB, with no registration imports or caches.
	restarted, err := NewOAuthServer(db, s.Issuer(), s.Resource(), "", "", "", OAuthOptions{DCREnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, s.Resource(), nil)
	for i, client := range clients {
		info, err := restarted.VerifyToken(context.Background(), tokens[i].AccessToken, request)
		if err != nil || info.Extra["client_id"] != client.ID {
			t.Fatalf("restart lost active client: %v", err)
		}
		for cycle := 0; cycle < 2; cycle++ {
			foreign := clients[(i+1)%len(clients)].ID
			response, _ := tokenForm(t, restarted, foreign, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens[i].RefreshToken}})
			if response.Code < 400 {
				t.Fatal("foreign client refreshed another client's token")
			}
			response, rotated := tokenForm(t, restarted, client.ID, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens[i].RefreshToken}})
			if response.Code != 200 || rotated.RefreshToken == tokens[i].RefreshToken {
				t.Fatal("refresh failed or did not rotate")
			}
			tokens[i] = rotated
		}
	}
	if _, err := db.Exec(`UPDATE mcp_oauth_clients SET disabled_at = ? WHERE client_id = ?`, time.Now().Unix(), clients[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.VerifyToken(context.Background(), tokens[0].AccessToken, request); err == nil {
		t.Fatal("disabled client retained access")
	}
	response, _ := tokenForm(t, restarted, clients[0].ID, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens[0].RefreshToken}})
	if response.Code < 400 {
		t.Fatal("disabled client refreshed")
	}
	if _, err := restarted.VerifyToken(context.Background(), tokens[1].AccessToken, request); err != nil {
		t.Fatal("client disablement affected an independent connection")
	}
	withoutDCR, err := NewOAuthServer(db, s.Issuer(), s.Resource(), "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := withoutDCR.VerifyToken(context.Background(), tokens[1].AccessToken, request); err != nil {
		t.Fatal("DCR flag rollback invalidated a previously registered dynamic client")
	}
}

func TestOAuthConsentAndRequestBindings(t *testing.T) {
	s, _, user := newDCRTestServer(t, OAuthOptions{})
	callback := "https://claude.ai/api/mcp/auth_callback"
	a := registerTestClient(t, s, callback, "Client A", "identity:read organizations:read")
	b := registerTestClient(t, s, callback, "Client B", "identity:read organizations:read")
	digest := sha256.Sum256([]byte(strings.Repeat("v", 43)))
	query := url.Values{
		"client_id": {a.ID}, "redirect_uri": {callback}, "response_type": {"code"},
		"scope": {"identity:read"}, "state": {"private-state"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(digest[:])},
		"code_challenge_method": {"S256"}, "resource": {s.Resource()},
	}
	get := httptest.NewRequest(http.MethodGet, s.Issuer()+"/oauth/authorize?"+query.Encode(), nil)
	signature, err := s.SignConsent(get, user)
	if err != nil {
		t.Fatal(err)
	}
	postForm := func(values url.Values) *http.Request {
		request := httptest.NewRequest(http.MethodPost, s.Issuer()+"/oauth/authorize", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := request.ParseForm(); err != nil {
			t.Fatal(err)
		}
		return request
	}
	query.Set("requested_scope", "identity:read")
	query.Set("consent_token", signature)
	if !s.ValidateConsent(postForm(query), user) {
		t.Fatal("unaltered consent signature rejected")
	}
	for _, field := range []string{"client_id", "state", "redirect_uri", "resource", "code_challenge", "requested_scope"} {
		changed := url.Values{}
		for key, values := range query {
			changed[key] = append([]string(nil), values...)
		}
		value := "changed"
		switch field {
		case "client_id":
			value = b.ID
		case "redirect_uri":
			value = callback + "?tenant=other"
		case "resource":
			value = s.Issuer() + "/other"
		case "requested_scope":
			value = "organizations:read"
		}
		changed.Set(field, value)
		if s.ValidateConsent(postForm(changed), user) {
			t.Errorf("consent accepted changed %s", field)
		}
	}
	if s.ValidateConsent(postForm(query), uuid.NewString()) {
		t.Fatal("consent signature crossed users")
	}
	response := httptest.NewRecorder()
	if err := s.Deny(response, postForm(query)); err != nil {
		t.Fatal(err)
	}
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil || location.Query().Get("iss") != s.Issuer() || location.Query().Get("error") != "access_denied" || location.Query().Get("state") != "private-state" {
		t.Fatal("redirectable denial omitted state or issuer")
	}
	query.Set("redirect_uri", "https://attacker.example/callback")
	response = httptest.NewRecorder()
	if err := s.Deny(response, postForm(query)); err == nil || response.Header().Get("Location") != "" {
		t.Fatal("invalid redirect received an OAuth error redirect")
	}
	if _, err := s.CreateClientGrant(context.Background(), a.ID, user, []string{"inventory:read"}, []string{uuid.NewString()}); err == nil {
		t.Fatal("registration scope ceiling bypassed")
	}
	query.Set("redirect_uri", callback)
	query.Add("client_id", b.ID)
	if _, err := s.ValidateAuthorizationRequest(postForm(query)); err == nil {
		t.Fatal("duplicate client IDs accepted")
	}
}

func TestOAuthPublicClientRejectsIgnoredAuthentication(t *testing.T) {
	s, _, user := newDCRTestServer(t, OAuthOptions{})
	callback := "https://claude.ai/api/mcp/auth_callback"
	client := registerTestClient(t, s, callback, "Pilot", "identity:read")
	code, verifier, _ := clientCode(t, s, client, user, callback)
	values := url.Values{
		"client_id": {client.ID}, "resource": {s.Resource()}, "grant_type": {"authorization_code"},
		"redirect_uri": {callback}, "code": {code}, "code_verifier": {verifier},
	}
	for _, method := range []string{"basic", "post"} {
		if method == "post" {
			values.Set("client_secret", "not-a-public-client-secret")
		}
		request := httptest.NewRequest(http.MethodPost, s.Issuer()+"/oauth/token", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if method == "basic" {
			request.SetBasicAuth(client.ID, "")
		}
		response := httptest.NewRecorder()
		if err := s.HandleToken(response, request); err != nil {
			t.Fatal(err)
		}
		if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "invalid_client") {
			t.Fatal("public client accepted an ignored authentication method")
		}
	}
	values.Del("client_secret")
	values.Set("resource", s.Issuer()+"/other")
	request := httptest.NewRequest(http.MethodPost, s.Issuer()+"/oauth/token", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	if err := s.HandleToken(response, request); err != nil {
		t.Fatal(err)
	}
	if response.Code != 400 || !strings.Contains(response.Body.String(), "invalid_target") {
		t.Fatal("wrong resource accepted")
	}
	response, _ = tokenForm(t, s, client.ID, values)
	if response.Code != 200 {
		t.Fatal("rejected unauthenticated attempts consumed the legitimate client's code")
	}
}

func TestOAuthCredentialsAreBoundToCanonicalResource(t *testing.T) {
	s, db, user := newDCRTestServer(t, OAuthOptions{})
	callback := "https://claude.ai/api/mcp/auth_callback"
	client := registerTestClient(t, s, callback, "Pilot", "identity:read")
	code, verifier, _ := clientCode(t, s, client, user, callback)
	other, err := NewOAuthServer(db, "https://other.example", "https://other.example/mcp", "", "", "", OAuthOptions{DCREnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	response, _ := tokenForm(t, other, client.ID, url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {callback}, "code": {code}, "code_verifier": {verifier}})
	if response.Code < 400 {
		t.Fatal("code crossed canonical resources")
	}
	response, token := tokenForm(t, s, client.ID, url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {callback}, "code": {code}, "code_verifier": {verifier}})
	if response.Code != 200 {
		t.Fatal("foreign resource attempt consumed a valid code")
	}
	if _, err := other.VerifyToken(context.Background(), token.AccessToken, httptest.NewRequest(http.MethodPost, other.Resource(), nil)); err == nil {
		t.Fatal("access token crossed canonical resources")
	}
	response, _ = tokenForm(t, other, client.ID, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token.RefreshToken}})
	if response.Code < 400 {
		t.Fatal("refresh credential crossed canonical resources")
	}
	if _, err := s.VerifyToken(context.Background(), token.AccessToken, httptest.NewRequest(http.MethodPost, s.Resource(), nil)); err != nil {
		t.Fatal("wrong resource revoked a valid token family")
	}
}

func TestLegacyOAuthImportIsExplicitIdempotentAndNonDestructive(t *testing.T) {
	db := dbtest.OpenMariaDB(t).Control()
	ctx := context.Background()
	const issuer = "https://joelog.example"
	const callback = "https://claude.ai/api/mcp/auth_callback"
	if _, err := NewOAuthServer(db, issuer, issuer+"/mcp", "claude-desktop", "Claude", callback); err == nil {
		t.Fatal("runtime silently imported missing legacy client")
	}
	for i := 0; i < 2; i++ {
		if err := ImportLegacyClient(ctx, db, "claude-desktop", "Claude", callback); err != nil {
			t.Fatal(err)
		}
	}
	if err := ImportLegacyClient(ctx, db, "claude-desktop", "Changed name", callback); err == nil {
		t.Fatal("legacy import overwrote a registration")
	}
	s, err := NewOAuthServer(db, issuer, issuer+"/mcp", "claude-desktop", "Claude", callback)
	if err != nil {
		t.Fatal(err)
	}
	user := uuid.NewString()
	if _, err := db.Exec(`INSERT INTO users (id, email, display_name, email_verified_at) VALUES (?, ?, 'Legacy', '2026-11-23T00:00:00Z')`, user, user+"@example.test"); err != nil {
		t.Fatal(err)
	}
	client, err := LoadClient(ctx, db, "claude-desktop")
	if err != nil {
		t.Fatal(err)
	}
	code, verifier, _ := clientCode(t, s, client, user, callback)
	// Match the credential metadata produced before explicit resource binding.
	if _, err := db.Exec(`UPDATE mcp_oauth_tokens SET token_data = JSON_REMOVE(token_data, '$.resource')`); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewOAuthServer(db, issuer, issuer+"/mcp", "claude-desktop", "Claude", callback, OAuthOptions{DCREnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	response, token := tokenForm(t, restarted, client.ID, url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {callback}, "code": {code}, "code_verifier": {verifier}})
	if response.Code != 200 {
		t.Fatal("enabling DCR invalidated legacy code")
	}
	if _, err := restarted.VerifyToken(ctx, token.AccessToken, httptest.NewRequest(http.MethodPost, issuer+"/mcp", nil)); err != nil {
		t.Fatal(err)
	}
	// Disabling DCR does not disable existing registrations or tokens.
	staticOnly, err := NewOAuthServer(db, issuer, issuer+"/mcp", "claude-desktop", "Claude", callback)
	if err != nil {
		t.Fatal(err)
	}
	response, _ = tokenForm(t, staticOnly, client.ID, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token.RefreshToken}})
	if response.Code != 200 {
		t.Fatal("DCR rollback invalidated a legacy refresh credential")
	}
}

func TestDCRRejectsInvalidMetadataAndEnforcesBudgets(t *testing.T) {
	s, db, _ := newDCRTestServer(t, OAuthOptions{DCRMaxClients: 2, DCRGlobalPerMinute: 2})
	valid := `{"client_name":"Pilot","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"token_endpoint_auth_method":"none"}`
	for _, body := range []string{
		`null`, `{}`, valid + "{}", strings.Replace(valid, `"none"`, `"client_secret_post"`, 1),
		strings.Replace(valid, `"none"`, `"client_secret_basic"`, 1),
		strings.Replace(valid, `"Pilot"`, `null`, 1),
		strings.Replace(valid, `"Pilot"`, `"bad\nname"`, 1),
		strings.Replace(valid, `"Pilot"`, `"`+strings.Repeat("x", 161)+`"`, 1),
		strings.Replace(valid, `"none"`, `"none","token_endpoint_auth_method":"none"`, 1),
		strings.Replace(valid, `"none"`, `"none","scope":"unknown:scope"`, 1),
		strings.Replace(valid, `"none"`, `"none","grant_types":["client_credentials"]`, 1),
		strings.Replace(valid, `"none"`, `"none","response_types":["token"]`, 1),
		strings.Replace(valid, `"none"`, `"none","client_uri":"`+strings.Repeat("x", 17<<10)+`"`, 1),
		strings.Replace(valid, "https://claude.ai/api/mcp/auth_callback", "https://evil.example/callback", 1),
	} {
		response := registrationResponse(s, body)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid metadata status=%d", response.Code)
		}
		var errorBody map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &errorBody); err != nil || errorBody["error"] == nil {
			t.Fatal("registration error is not standard JSON")
		}
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM mcp_oauth_clients`).Scan(&count); err != nil || count != 0 {
		t.Fatal("invalid metadata persisted a client")
	}
	var wg sync.WaitGroup
	statuses := make([]int, 4)
	for i := range statuses {
		wg.Add(1)
		go func(i int) { defer wg.Done(); statuses[i] = registrationResponse(s, valid).Code }(i)
	}
	wg.Wait()
	successes := 0
	for _, status := range statuses {
		if status == http.StatusCreated {
			successes++
		} else if status != http.StatusTooManyRequests {
			t.Fatalf("unexpected registration status %d", status)
		}
	}
	if successes != 2 {
		t.Fatalf("concurrent budget admitted %d clients, want 2", successes)
	}
	// A new process and forged forwarding headers do not reset the DB budget.
	restarted, err := NewOAuthServer(db, s.Issuer(), s.Resource(), "", "", "", OAuthOptions{DCREnabled: true, DCRMaxClients: 2})
	if err != nil {
		t.Fatal(err)
	}
	response := registrationResponse(restarted, valid)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatal("persistent registration capacity was bypassed")
	}
	rateLimited, err := NewOAuthServer(db, s.Issuer(), s.Resource(), "", "", "", OAuthOptions{
		DCREnabled: true, DCRMaxClients: 10, DCRGlobalPerMinute: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	response = registrationResponse(rateLimited, valid)
	if response.Code != http.StatusTooManyRequests || !strings.Contains(response.Body.String(), "Global registration rate") {
		t.Fatal("restart bypassed the global rate budget below storage capacity")
	}
	if _, err := db.Exec(`UPDATE mcp_oauth_registration_budget SET window_start = ? WHERE singleton_id = 1`, time.Now().Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if response := registrationResponse(rateLimited, valid); response.Code != http.StatusCreated {
		t.Fatalf("expired global rate window did not reset: %d", response.Code)
	}
}

func TestOAuthRevocationChecksClientOwnership(t *testing.T) {
	s, _, user := newDCRTestServer(t, OAuthOptions{})
	callback := "https://claude.ai/api/mcp/auth_callback"
	a := registerTestClient(t, s, callback, "Client A", "identity:read")
	b := registerTestClient(t, s, callback, "Client B", "identity:read")
	code, verifier, _ := clientCode(t, s, a, user, callback)
	_, token := tokenForm(t, s, a.ID, url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {callback}, "code": {code}, "code_verifier": {verifier}})
	revoke := func(id, raw string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, s.Issuer()+"/oauth/revoke", strings.NewReader(url.Values{"client_id": {id}, "token": {raw}}.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		if err := s.HandleRevocation(response, request); err != nil {
			t.Fatal(err)
		}
		return response
	}
	foreign, unknown := revoke(b.ID, token.RefreshToken), revoke(b.ID, "unknown-token")
	if foreign.Code != 200 || unknown.Code != 200 || foreign.Body.String() != unknown.Body.String() {
		t.Fatal("revocation leaked foreign credential existence")
	}
	request := httptest.NewRequest(http.MethodPost, s.Resource(), nil)
	if _, err := s.VerifyToken(context.Background(), token.AccessToken, request); err != nil {
		t.Fatal("foreign client revoked a token family")
	}
	if response := revoke(a.ID, token.AccessToken); response.Code != 200 {
		t.Fatal("own-token revocation failed")
	}
	if _, err := s.VerifyToken(context.Background(), token.AccessToken, request); err == nil {
		t.Fatal("revoked family retained access")
	}
	response, _ := tokenForm(t, s, a.ID, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token.RefreshToken}})
	if response.Code < 400 {
		t.Fatal("revoked family refreshed")
	}
}

func TestDCRPeerBudgetDoesNotTrustForwardedAddresses(t *testing.T) {
	s, _, _ := newDCRTestServer(t, OAuthOptions{})
	for attempt := 0; attempt < 31; attempt++ {
		request := httptest.NewRequest(http.MethodPost, s.Issuer()+"/oauth/register", strings.NewReader(`{}`))
		request.RemoteAddr = "192.0.2.1:1234"
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Forwarded-For", uuid.NewString())
		response := httptest.NewRecorder()
		s.RegistrationHandler().ServeHTTP(response, request)
		expected := http.StatusBadRequest
		if attempt == 30 {
			expected = http.StatusTooManyRequests
		}
		if response.Code != expected {
			t.Fatalf("attempt %d: status=%d want=%d", attempt+1, response.Code, expected)
		}
		if attempt == 30 && response.Header().Get("Retry-After") != "60" {
			t.Fatal("peer limit omitted retry interval")
		}
	}
}

func TestDCRExactMetadataLimits(t *testing.T) {
	s, _, _ := newDCRTestServer(t, OAuthOptions{})
	base := `{"redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"token_endpoint_auth_method":"none","extra":""}`
	exact := strings.Replace(base, `"extra":""`, `"extra":"`+strings.Repeat("x", (16<<10)-len(base))+`"`, 1)
	if len(exact) != 16<<10 || registrationResponse(s, exact).Code != http.StatusCreated {
		t.Fatal("16 KiB registration boundary was not accepted")
	}
	if registrationResponse(s, strings.Replace(exact, `"extra":"`, `"extra":"x`, 1)).Code != 400 {
		t.Fatal("registration over 16 KiB was accepted")
	}
	metadata := registrationRequest{ClientName: strings.Repeat("x", 160), TokenEndpointAuthMethod: "none"}
	for i := 0; i < 8; i++ {
		metadata.RedirectURIs = append(metadata.RedirectURIs, "https://oauth-redirect.googleusercontent.com/r/"+uuid.NewString())
	}
	body, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if registrationResponse(s, string(body)).Code != http.StatusCreated {
		t.Fatal("eight callbacks / 160-character name boundary was not accepted")
	}
	metadata.RedirectURIs = append(metadata.RedirectURIs, "https://vscode.dev/redirect")
	body, err = json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if registrationResponse(s, string(body)).Code != 400 {
		t.Fatal("more than eight callbacks accepted")
	}
	prefix := "https://claude.ai/api/mcp/auth_callback?tenant="
	metadata.RedirectURIs = []string{prefix + strings.Repeat("x", 2048-len(prefix))}
	body, err = json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if registrationResponse(s, string(body)).Code != http.StatusCreated {
		t.Fatal("2048-byte callback boundary was not accepted")
	}
	metadata.RedirectURIs[0] += "x"
	body, err = json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if registrationResponse(s, string(body)).Code != 400 {
		t.Fatal("callback over 2048 bytes accepted")
	}
}

func TestAuthorizationReturnIsBoundedExpiringAndSingleUse(t *testing.T) {
	s, db, _ := newDCRTestServer(t, OAuthOptions{})
	ctx := context.Background()
	uri := "/oauth/authorize?" + strings.Repeat("x", 6000)
	token, err := s.SaveAuthorizationReturn(ctx, uri)
	if err != nil || len(token) != 43 {
		t.Fatal("authorization transaction not created")
	}
	got, err := s.ConsumeAuthorizationReturn(ctx, token)
	if err != nil || got != uri {
		t.Fatal("authorization transaction lost state")
	}
	if _, err := s.ConsumeAuthorizationReturn(ctx, token); err == nil {
		t.Fatal("authorization return replay accepted")
	}
	if _, err := s.SaveAuthorizationReturn(ctx, strings.Repeat("x", 8193)); err == nil {
		t.Fatal("oversized pending request accepted")
	}
	token, err = s.SaveAuthorizationReturn(ctx, uri)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE mcp_oauth_authorization_returns SET expires_at = 0`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeAuthorizationReturn(ctx, token); err == nil {
		t.Fatal("expired pending request accepted")
	}
	var args []any
	for i := 0; i < 4096; i++ {
		args = append(args, credentialDigest(uuid.NewString()), []byte("/oauth/authorize?pending=fixture"), time.Now().Add(codeLifetime).Unix())
	}
	if _, err := db.Exec(`INSERT INTO mcp_oauth_authorization_returns (token_digest, request_uri, expires_at) VALUES `+strings.TrimSuffix(strings.Repeat("(?,?,?),", 4096), ","), args...); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveAuthorizationReturn(ctx, uri); err == nil || !strings.Contains(err.Error(), "capacity") {
		t.Fatal("pending authorization storage cap was bypassed")
	}
	if _, err := db.Exec(`UPDATE mcp_oauth_authorization_returns SET expires_at = 0`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveAuthorizationReturn(ctx, uri); err != nil {
		t.Fatal("expired pending records did not free capacity")
	}
}

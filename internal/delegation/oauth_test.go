package delegation

import (
	"context"
	"crypto/sha256"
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
	"github.com/modelcontextprotocol/go-sdk/auth"
)

func TestOAuthAuthorizationCodePKCERefreshRotationAndRevocation(t *testing.T) {
	manager := dbtest.OpenMariaDB(t)
	db := manager.Control()
	ctx := context.Background()
	userID := uuid.NewString()
	organizationID := uuid.NewString()
	_, err := db.ExecContext(ctx, `
		INSERT INTO users (id, email, display_name, email_verified_at)
		VALUES (?, ?, 'OAuth Test User', '2026-10-30T00:00:00.000000Z')
	`, userID, userID+"@example.test")
	if err != nil {
		t.Fatalf("create OAuth test user: %v", err)
	}

	const issuer = "https://joelog.example"
	const redirectURI = "http://127.0.0.1:8765/callback"
	if err := ImportLegacyClient(ctx, db, "test-client", "Test Client", redirectURI); err != nil {
		t.Fatal(err)
	}
	oauth, err := NewOAuthServer(db, issuer, issuer+"/mcp", "test-client", "Test Client", redirectURI)
	if err != nil {
		t.Fatalf("create OAuth server: %v", err)
	}
	grant, err := oauth.CreateGrant(ctx, userID, []string{"inventory:read"}, []string{organizationID})
	if err != nil {
		t.Fatalf("create user-consented OAuth grant: %v", err)
	}
	grants, err := oauth.ListGrantsPage(ctx, userID, 1, 1)
	if err != nil || len(grants.Grants) != 1 || grants.Grants[0].ID != grant.ID ||
		grants.TotalItems != 1 || grants.TotalPages != 1 {
		t.Fatalf("list paginated OAuth grants: page=%#v error=%v", grants, err)
	}

	verifier := strings.Repeat("a", 43)
	challengeDigest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeDigest[:])
	authorizeQuery := url.Values{
		"client_id":             {"test-client"},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI},
		"scope":                 {"inventory:read"},
		"state":                 {"opaque-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {issuer + "/mcp"},
	}
	authorizeRequest := httptest.NewRequest(http.MethodGet, issuer+"/oauth/authorize?"+authorizeQuery.Encode(), nil)
	authorizeResponse := httptest.NewRecorder()
	if err := oauth.Authorize(authorizeResponse, authorizeRequest, userID, grant.ID); err != nil {
		t.Fatalf("authorize PKCE request: %v", err)
	}
	redirected, err := url.Parse(authorizeResponse.Header().Get("Location"))
	if err != nil || redirected.Scheme != "http" || redirected.Host != "127.0.0.1:8765" ||
		redirected.Query().Get("state") != "opaque-state" || redirected.Query().Get("code") == "" ||
		redirected.Query().Get("iss") != issuer {
		t.Fatalf("unexpected OAuth authorization response: location=%q error=%v", authorizeResponse.Header().Get("Location"), err)
	}
	code := redirected.Query().Get("code")

	token := exchangeCode(t, oauth, issuer, redirectURI, code, verifier)
	if token.AccessToken == "" || token.RefreshToken == "" || token.ExpiresIn != int64(accessLifetime/time.Second) {
		t.Fatalf("unexpected token response: %#v", token)
	}
	replayed := httptest.NewRecorder()
	replayRequest := httptest.NewRequest(http.MethodPost, issuer+"/oauth/token", strings.NewReader(url.Values{
		"client_id": {"test-client"}, "grant_type": {"authorization_code"},
		"redirect_uri": {redirectURI}, "code": {code}, "code_verifier": {verifier},
		"resource": {issuer + "/mcp"},
	}.Encode()))
	replayRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := oauth.HandleToken(replayed, replayRequest); err != nil || replayed.Code < http.StatusBadRequest {
		t.Fatalf("authorization code replay accepted: status=%d error=%v", replayed.Code, err)
	}
	mcpRequest := httptest.NewRequest(http.MethodPost, issuer+"/mcp", nil)
	info, err := oauth.VerifyToken(ctx, token.AccessToken, mcpRequest)
	if err != nil || info.UserID != userID || !contains(info.Scopes, "inventory:read") ||
		!contains(stringSlice(info.Extra["organization_ids"]), organizationID) {
		t.Fatalf("verify issued access token: info=%#v error=%v", info, err)
	}
	wrongHostRequest := httptest.NewRequest(http.MethodPost, issuer+"/mcp", nil)
	wrongHostRequest.Host = "other.example"
	if _, err := oauth.VerifyToken(ctx, token.AccessToken, wrongHostRequest); err == nil || err != auth.ErrInvalidToken {
		t.Fatalf("expected wrong-host token rejection, got %v", err)
	}

	var storedTokenData []byte
	err = db.QueryRowContext(ctx, `
		SELECT token_data FROM mcp_oauth_tokens WHERE access_digest IS NOT NULL
		ORDER BY created_at DESC LIMIT 1
	`).Scan(&storedTokenData)
	if err != nil {
		t.Fatalf("read stored token metadata: %v", err)
	}
	for _, credential := range []string{token.AccessToken, token.RefreshToken, code} {
		if strings.Contains(string(storedTokenData), credential) {
			t.Fatal("raw OAuth credential was persisted in token metadata")
		}
	}
	var digestMatches int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM mcp_oauth_tokens WHERE access_digest = ?
	`, credentialDigest(token.AccessToken)).Scan(&digestMatches); err != nil || digestMatches != 1 {
		t.Fatalf("expected a stored access-token digest, count=%d error=%v", digestMatches, err)
	}

	rotated := exchangeRefresh(t, oauth, issuer, token.RefreshToken)
	if rotated.AccessToken == "" || rotated.RefreshToken == "" || rotated.AccessToken == token.AccessToken {
		t.Fatalf("refresh did not rotate access and refresh credentials: %#v", rotated)
	}
	if _, err := oauth.VerifyToken(ctx, token.AccessToken, mcpRequest); err == nil {
		t.Fatal("expected prior access token to be invalid after rotation")
	}

	// Concurrent refresh of one token can produce at most one response, and
	// replay detection revokes the grant even when the requests race.
	var wait sync.WaitGroup
	statuses := make([]int, 2)
	errorsFound := make([]error, 2)
	for index := range statuses {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			request := httptest.NewRequest(http.MethodPost, issuer+"/oauth/token", strings.NewReader(url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {"test-client"},
				"refresh_token": {rotated.RefreshToken},
				"resource":      {issuer + "/mcp"},
			}.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response := httptest.NewRecorder()
			errorsFound[index] = oauth.HandleToken(response, request)
			statuses[index] = response.Code
		}(index)
	}
	wait.Wait()
	successes := 0
	for index, status := range statuses {
		if errorsFound[index] != nil {
			t.Fatalf("handle concurrent refresh %d: %v", index, errorsFound[index])
		}
		if status == http.StatusOK {
			successes++
		} else if status < http.StatusBadRequest {
			t.Fatalf("unexpected concurrent refresh status: %d", status)
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly one concurrent refresh to succeed, statuses=%v", statuses)
	}
	if _, err := oauth.VerifyToken(ctx, rotated.AccessToken, mcpRequest); err == nil {
		t.Fatal("expected concurrent refresh replay to revoke the active grant")
	}
}

func TestOAuthRejectsTokenCredentialsInURL(t *testing.T) {
	manager := dbtest.OpenMariaDB(t)
	const issuer = "https://joelog.example"
	if err := ImportLegacyClient(context.Background(), manager.Control(), "test-client", "Test Client", "http://127.0.0.1:8765/callback"); err != nil {
		t.Fatal(err)
	}
	oauth, err := NewOAuthServer(
		manager.Control(), issuer, issuer+"/mcp",
		"test-client", "Test Client", "http://127.0.0.1:8765/callback",
	)
	if err != nil {
		t.Fatalf("create OAuth server: %v", err)
	}
	query := url.Values{
		"client_id":             {"test-client"},
		"response_type":         {"code"},
		"redirect_uri":          {"http://127.0.0.1:8765/callback"},
		"scope":                 {"inventory:read"},
		"code_challenge":        {strings.Repeat("x", 43)},
		"code_challenge_method": {"S256"},
		"resource":              {issuer + "/mcp"},
	}
	if _, err := oauth.ValidateAuthorizationRequest(httptest.NewRequest(
		http.MethodGet, issuer+"/oauth/authorize?"+query.Encode(), nil,
	)); err == nil {
		t.Fatal("expected authorization request without state to be rejected")
	}
	request := httptest.NewRequest(http.MethodPost,
		issuer+"/oauth/token?refresh_token=must-not-be-accepted",
		strings.NewReader("grant_type=refresh_token"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	if err := oauth.HandleToken(response, request); err != nil {
		t.Fatalf("handle query-bearing token request: %v", err)
	}
	if response.Code != http.StatusBadRequest {
		t.Fatalf("token endpoint accepted URL credentials: status=%d", response.Code)
	}
}

func exchangeCode(t *testing.T, oauth *OAuthServer, issuer, redirectURI, code, verifier string) tokenResponse {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, issuer+"/oauth/token", strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"test-client"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"resource":      {issuer + "/mcp"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	if err := oauth.HandleToken(response, request); err != nil {
		t.Fatalf("exchange authorization code: %v", err)
	}
	if response.Code != http.StatusOK {
		t.Fatalf("authorization-code exchange status %d: %s", response.Code, response.Body.String())
	}
	var token tokenResponse
	if err := json.Unmarshal(response.Body.Bytes(), &token); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	return token
}

func exchangeRefresh(t *testing.T, oauth *OAuthServer, issuer, refresh string) tokenResponse {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, issuer+"/oauth/token", strings.NewReader(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"test-client"},
		"refresh_token": {refresh},
		"resource":      {issuer + "/mcp"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	if err := oauth.HandleToken(response, request); err != nil {
		t.Fatalf("refresh access token: %v", err)
	}
	if response.Code != http.StatusOK {
		t.Fatalf("refresh status %d: %s", response.Code, response.Body.String())
	}
	var token tokenResponse
	if err := json.Unmarshal(response.Body.Bytes(), &token); err != nil {
		t.Fatalf("decode refreshed token response: %v", err)
	}
	return token
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func stringSlice(value any) []string {
	values, _ := value.([]string)
	return values
}

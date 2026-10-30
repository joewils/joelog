package web

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestMCPConsentRequiresCSRFReauthenticationAndExplicitCollection(t *testing.T) {
	server := authenticatedMCPTestServer(t)
	sessionCookie, csrfCookie := registerBrowserUser(t, server, "mcp-owner@example.com", "MCP Owner")
	createBrowserOrganization(t, server, sessionCookie, csrfCookie, "MCP Collection", "mcp-collection")

	var organizationID string
	if err := server.manager.Control().QueryRow(`
		SELECT id FROM organizations WHERE slug = 'mcp-collection'
	`).Scan(&organizationID); err != nil {
		t.Fatalf("load test organization: %v", err)
	}

	verifier := strings.Repeat("v", 43)
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	query := url.Values{
		"client_id":             {"test-client"},
		"response_type":         {"code"},
		"redirect_uri":          {"http://127.0.0.1:8765/callback"},
		"scope":                 {"inventory:read"},
		"state":                 {"consent-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {"http://example.com/mcp"},
	}
	consentURL := "/oauth/authorize?" + query.Encode()
	consentPage := performRequest(t, server, http.MethodGet, consentURL, nil, []*http.Cookie{sessionCookie, csrfCookie})
	if consentPage.Code != http.StatusOK || !strings.Contains(consentPage.Body.String(), "Authorize Test MCP Client") ||
		!strings.Contains(consentPage.Body.String(), "Confirm your identity") ||
		!strings.Contains(consentPage.Body.String(), `name="requested_scope" value="inventory:read"`) ||
		strings.Contains(consentPage.Body.String(), "Connected client list") {
		t.Fatalf("expected authenticated consent page, status=%d body=%q", consentPage.Code, consentPage.Body.String())
	}

	badPassword := performRequest(t, server, http.MethodPost, "/oauth/authorize", url.Values{
		"csrf_token":            {formToken(t, consentPage)},
		"client_id":             {"test-client"},
		"response_type":         {"code"},
		"redirect_uri":          {"http://127.0.0.1:8765/callback"},
		"state":                 {"consent-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {"http://example.com/mcp"},
		"scope":                 {"inventory:read"},
		"requested_scope":       {"inventory:read"},
		"organization_ids":      {organizationID},
		"reauth_password":       {"incorrect password"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if badPassword.Code != http.StatusBadRequest || !strings.Contains(badPassword.Body.String(), "password or MFA code was not accepted") {
		t.Fatalf("expected bad reauthentication to be denied, status=%d body=%q", badPassword.Code, badPassword.Body.String())
	}
	var grantCount int
	if err := server.manager.Control().QueryRow(`SELECT COUNT(*) FROM mcp_oauth_grants`).Scan(&grantCount); err != nil || grantCount != 0 {
		t.Fatalf("bad password created an OAuth grant: count=%d error=%v", grantCount, err)
	}

	forgedCollection := uuid.NewString()
	forged := performRequest(t, server, http.MethodPost, "/oauth/authorize", url.Values{
		"csrf_token":            {formToken(t, consentPage)},
		"client_id":             {"test-client"},
		"response_type":         {"code"},
		"redirect_uri":          {"http://127.0.0.1:8765/callback"},
		"state":                 {"consent-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {"http://example.com/mcp"},
		"scope":                 {"inventory:read"},
		"requested_scope":       {"inventory:read"},
		"organization_ids":      {forgedCollection},
		"reauth_password":       {"correct horse battery staple"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if forged.Code != http.StatusBadRequest || !strings.Contains(forged.Body.String(), "selected collections are unavailable") {
		t.Fatalf("expected forged organization selection to be denied, status=%d body=%q", forged.Code, forged.Body.String())
	}
	if err := server.manager.Control().QueryRow(`SELECT COUNT(*) FROM mcp_oauth_grants`).Scan(&grantCount); err != nil || grantCount != 0 {
		t.Fatalf("forged organization selection created an OAuth grant: count=%d error=%v", grantCount, err)
	}

	authorized := performRequest(t, server, http.MethodPost, "/oauth/authorize", url.Values{
		"csrf_token":            {formToken(t, consentPage)},
		"client_id":             {"test-client"},
		"response_type":         {"code"},
		"redirect_uri":          {"http://127.0.0.1:8765/callback"},
		"state":                 {"consent-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {"http://example.com/mcp"},
		"scope":                 {"inventory:read"},
		"requested_scope":       {"inventory:read"},
		"organization_ids":      {organizationID},
		"reauth_password":       {"correct horse battery staple"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if authorized.Code != http.StatusSeeOther {
		t.Fatalf("expected authorization redirect, status=%d location=%q body=%q", authorized.Code, authorized.Header().Get("Location"), authorized.Body.String())
	}
	location, err := url.Parse(authorized.Header().Get("Location"))
	if err != nil || location.Scheme != "http" || location.Host != "127.0.0.1:8765" ||
		location.Query().Get("state") != "consent-state" || location.Query().Get("code") == "" {
		t.Fatalf("unexpected OAuth redirect: location=%q error=%v", authorized.Header().Get("Location"), err)
	}
	if err := server.manager.Control().QueryRow(`SELECT COUNT(*) FROM mcp_oauth_grants`).Scan(&grantCount); err != nil || grantCount != 1 {
		t.Fatalf("expected one persisted OAuth grant, count=%d error=%v", grantCount, err)
	}
	connectionsPage := performRequest(t, server, http.MethodGet, "/account/connections", nil, []*http.Cookie{sessionCookie, csrfCookie})
	if connectionsPage.Code != http.StatusOK || !strings.Contains(connectionsPage.Body.String(), "Revoke all connections") {
		t.Fatalf("expected connected-client management page, status=%d body=%q", connectionsPage.Code, connectionsPage.Body.String())
	}
	revokedAll := performRequest(t, server, http.MethodPost, "/account/connections/revoke-all", url.Values{
		"csrf_token":      {formToken(t, connectionsPage)},
		"reauth_password": {"correct horse battery staple"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if revokedAll.Code != http.StatusSeeOther {
		t.Fatalf("revoke all connections status=%d body=%q", revokedAll.Code, revokedAll.Body.String())
	}
	var activeGrantCount int
	if err := server.manager.Control().QueryRow(`
		SELECT COUNT(*) FROM mcp_oauth_grants WHERE revoked_at IS NULL
	`).Scan(&activeGrantCount); err != nil || activeGrantCount != 0 {
		t.Fatalf("expected revoke-all to invalidate every grant, count=%d error=%v", activeGrantCount, err)
	}
}

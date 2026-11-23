package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestMCPConsentTemplateUsesAccountLayout(t *testing.T) {
	templates := template.Must(template.ParseFS(content, "templates/*.html"))
	for _, state := range []string{"consent", "error", "no collections"} {
		t.Run(state, func(t *testing.T) {
			data := mcpConsentPageData{
				ClientID: "test-client", ClientName: "Test MCP Client",
				RedirectURI: "https://client.example/callback",
				State:       "consent-state", CodeChallenge: strings.Repeat("x", 43),
				Resource: "https://joelog.example/mcp", CSRFToken: "test-csrf",
				RequestedScopes: []string{"identity:read", "inventory:read"},
				Scopes:          mcpScopeOptions([]string{"identity:read", "inventory:read"}),
				Organizations: []mcpConsentOrganization{
					{ID: "test-collection", Name: "Test collection", Role: "owner"},
				},
			}
			if state == "error" {
				data.Error = "The password or MFA code was not accepted."
			}
			if state == "no collections" {
				data.Organizations = nil
			}
			var output bytes.Buffer
			if err := templates.ExecuteTemplate(&output, "mcp_consent", data); err != nil {
				t.Fatal(err)
			}
			body := output.String()
			for _, expected := range []string{
				"fonts.googleapis.com/css2?family=IBM+Plex+Mono",
				`<body class="flex min-h-screen flex-col bg-stone-100 font-sans text-zinc-950 antialiased">`,
				`max-w-3xl`, `aria-labelledby="consent-title"`,
				`border border-zinc-300 bg-white p-6`, `sm:grid-cols-2`,
				`<form method="post" action="/oauth/authorize"`,
				`name="csrf_token" value="test-csrf"`,
				`name="requested_scope" value="identity:read"`,
				`name="scope" value="inventory:read"`,
				`name="reauth_password" type="password" autocomplete="current-password"`,
				`name="reauth_mfa" inputmode="numeric" autocomplete="one-time-code"`,
				`aria-describedby="reauth-help"`, "Authorize selected access",
				`formnovalidate>Decline connection</button>`,
				`aria-label="Legal and service information"`,
			} {
				if !strings.Contains(body, expected) {
					t.Errorf("consent page missing %q", expected)
				}
			}
			for _, obsolete := range []string{`class="auth-shell"`, `class="auth-card"`, `class="checkbox-row"`, ` checked`} {
				if strings.Contains(body, obsolete) {
					t.Errorf("consent page contains obsolete styling or implicit consent: %q", obsolete)
				}
			}
			if state == "error" && !strings.Contains(body, `role="alert">`+data.Error) {
				t.Error("consent error is not visible as an alert")
			}
			if state == "no collections" {
				if !strings.Contains(body, "You do not currently have an accessible collection.") ||
					strings.Contains(body, `name="organization_ids"`) {
					t.Error("empty collection state did not render correctly")
				}
			} else if !strings.Contains(body, `name="organization_ids" value="test-collection"`) {
				t.Error("collection choice missing")
			}
		})
	}
}

func consentFormToken(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	match := regexp.MustCompile(`name="consent_token" value="([^"]+)"`).FindStringSubmatch(response.Body.String())
	if len(match) != 2 {
		t.Fatal("consent integrity token missing")
	}
	return match[1]
}

func TestMCPDynamicConsentValidatesRequestBeforeRelaxingCSP(t *testing.T) {
	server := authenticatedTestServerWithMCP(t, false, true, true).(authenticatedBrowserServer)
	session, csrf := registerBrowserUser(t, server, "dynamic-consent@example.com", "Dynamic Consent")
	register := func(name, callback string) string {
		t.Helper()
		body, err := json.Marshal(map[string]any{
			"client_name": name, "redirect_uris": []string{callback}, "token_endpoint_auth_method": "none",
			"scope": "identity:read organizations:read",
		})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		server.ServeHTTP(response, request)
		if response.Code != http.StatusCreated {
			t.Fatalf("DCR: status=%d body=%s", response.Code, response.Body.String())
		}
		var result struct {
			ID string `json:"client_id"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result.ID
	}
	callbackA := "https://claude.ai/api/mcp/auth_callback"
	callbackB := "https://vscode.dev/redirect"
	clientA := register("Unverified <client>", callbackA)
	clientB := register("Other client", callbackB)
	digest := sha256.Sum256([]byte(strings.Repeat("v", 43)))
	query := url.Values{
		"client_id": {clientA}, "redirect_uri": {callbackA}, "response_type": {"code"},
		"scope": {"identity:read"}, "state": {"private-state"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(digest[:])},
		"code_challenge_method": {"S256"}, "resource": {"http://example.com/mcp"},
	}
	page := performRequest(t, server, http.MethodGet, "/oauth/authorize?"+query.Encode(), nil, []*http.Cookie{session, csrf})
	if page.Code != 200 || !strings.Contains(page.Body.String(), "Unverified &lt;client&gt;") || !strings.Contains(page.Body.String(), "not a verified vendor identity") {
		t.Fatal("dynamic client identity was not displayed safely")
	}
	if policy := page.Header().Get("Content-Security-Policy"); !strings.HasSuffix(policy, "form-action 'self' "+callbackA) || strings.Contains(policy, callbackB) {
		t.Fatal("consent allowed callbacks other than this request's validated destination")
	}
	query.Set("csrf_token", formToken(t, page))
	query.Set("consent_token", consentFormToken(t, page))
	query.Set("requested_scope", "identity:read")
	query.Set("client_id", clientB)
	query.Set("redirect_uri", callbackB)
	query.Set("reauth_password", "correct horse battery staple")
	forged := performRequest(t, server, http.MethodPost, "/oauth/authorize", query, []*http.Cookie{session, csrf})
	if forged.Code != 400 || forged.Header().Get("Location") != "" || forged.Header().Get("Content-Security-Policy") != defaultSecurityPolicy {
		t.Fatal("forged client/redirect was authorized or relaxed CSP")
	}
	query.Set("client_id", clientA)
	query.Set("redirect_uri", callbackA)
	query.Set("decision", "deny")
	query.Del("reauth_password")
	denied := performRequest(t, server, http.MethodPost, "/oauth/authorize", query, []*http.Cookie{session, csrf})
	location, err := url.Parse(denied.Header().Get("Location"))
	if denied.Code != http.StatusSeeOther || err != nil || location.Query().Get("error") != "access_denied" || location.Query().Get("iss") != "http://example.com" {
		t.Fatal("valid denial did not return OAuth issuer/error to the requesting client")
	}
	var grants int
	if err := server.manager.Control().QueryRow(`SELECT COUNT(*) FROM mcp_oauth_grants`).Scan(&grants); err != nil || grants != 0 {
		t.Fatal("invalid or denied consent created a grant")
	}
	help := performRequest(t, server, http.MethodGet, "/help/mcp", nil, nil)
	if help.Code != 200 || !strings.Contains(help.Body.String(), "Automatic registration is enabled.") {
		t.Fatal("help availability did not reflect the DCR flag")
	}
}

func TestMCPConsentOffersDiscoveredInventoryWriteScope(t *testing.T) {
	server := authenticatedMCPTestServer(t)
	sessionCookie, csrfCookie := registerBrowserUser(t, server, "mcp-discovery@example.com", "Discovery User")
	metadata := performRequest(t, server, http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil, nil)
	if metadata.Code != http.StatusOK {
		t.Fatalf("resource discovery status=%d, want 200", metadata.Code)
	}
	var resource struct {
		ScopesSupported []string `json:"scopes_supported"`
	}
	if err := json.Unmarshal(metadata.Body.Bytes(), &resource); err != nil {
		t.Fatalf("decode resource discovery: %v", err)
	}
	if !slices.Contains(resource.ScopesSupported, "inventory:write") {
		t.Fatal("resource discovery omitted inventory:write")
	}
	digest := sha256.Sum256([]byte(strings.Repeat("v", 43)))
	query := url.Values{
		"client_id": {"test-client"}, "response_type": {"code"},
		"redirect_uri":          {"http://127.0.0.1:8765/callback"},
		"scope":                 {strings.Join(resource.ScopesSupported, " ")},
		"state":                 {"discovery-consent"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(digest[:])},
		"code_challenge_method": {"S256"},
		"resource":              {"http://example.com/mcp"},
	}
	response := performRequest(t, server, http.MethodGet, "/oauth/authorize?"+query.Encode(), nil, []*http.Cookie{sessionCookie, csrfCookie})
	if response.Code != http.StatusOK {
		t.Fatalf("discovered scope consent status=%d body=%q", response.Code, response.Body.String())
	}
	for _, expected := range []string{
		`name="scope" value="inventory:write"`,
		`name="requested_scope" value="inventory:write"`,
		"Inventory changes",
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("discovered scope consent missing %q", expected)
		}
	}
}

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
	const consentFormAction = "form-action 'self' http://127.0.0.1:8765/callback"
	if policy := consentPage.Header().Get("Content-Security-Policy"); !strings.HasSuffix(policy, consentFormAction) {
		t.Fatalf("consent page cannot redirect form submission to registered client: %q", policy)
	}
	if consentPage.Code != http.StatusOK || !strings.Contains(consentPage.Body.String(), "Authorize Test MCP Client") ||
		!strings.Contains(consentPage.Body.String(), "Confirm your identity") ||
		!strings.Contains(consentPage.Body.String(), `name="requested_scope" value="inventory:read"`) ||
		strings.Contains(consentPage.Body.String(), "Connected client list") {
		t.Fatalf("expected authenticated consent page, status=%d body=%q", consentPage.Code, consentPage.Body.String())
	}

	badPassword := performRequest(t, server, http.MethodPost, "/oauth/authorize", url.Values{
		"consent_token":         {consentFormToken(t, consentPage)},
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
	if policy := badPassword.Header().Get("Content-Security-Policy"); !strings.HasSuffix(policy, consentFormAction) {
		t.Fatalf("consent retry lost the registered client form-action: %q", policy)
	}
	var grantCount int
	if err := server.manager.Control().QueryRow(`SELECT COUNT(*) FROM mcp_oauth_grants`).Scan(&grantCount); err != nil || grantCount != 0 {
		t.Fatalf("bad password created an OAuth grant: count=%d error=%v", grantCount, err)
	}

	forgedCollection := uuid.NewString()
	forged := performRequest(t, server, http.MethodPost, "/oauth/authorize", url.Values{
		"consent_token":         {consentFormToken(t, consentPage)},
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
		"consent_token":         {consentFormToken(t, consentPage)},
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
	if policy := authorized.Header().Get("Content-Security-Policy"); !strings.HasSuffix(policy, consentFormAction) {
		t.Fatalf("authorization redirect lost the registered client form-action: %q", policy)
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

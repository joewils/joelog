package web

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/joewils/joeffl/internal/delegation"
	"github.com/joewils/joeffl/internal/organizations"
)

type mcpScopeOption struct {
	Name        string
	Label       string
	Description string
}

type mcpConsentPageData struct {
	ClientID         string
	ClientName       string
	RedirectURI      string
	CallbackHost     string
	ClientUnverified bool
	ConsentToken     string
	State            string
	CodeChallenge    string
	Resource         string
	CSRFToken        string
	Error            string
	RequestedScopes  []string
	Scopes           []mcpScopeOption
	Organizations    []mcpConsentOrganization
}

type mcpConsentOrganization struct {
	ID   string
	Name string
	Role string
}

func (handlers *authHandlers) registerMCP(mux *http.ServeMux) {
	guard := delegation.NewRequestGuard(15, 8)
	mux.Handle("GET /oauth/authorize", handlers.requireCanonicalMCPHost(guard.Handler(handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.showMCPConsent))), delegation.PeerIdentity)))
	mux.Handle("POST /oauth/authorize", handlers.requireCanonicalMCPHost(guard.Handler(handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.authorizeMCP))), delegation.PeerIdentity)))
	mux.Handle("GET /account/connections", handlers.requireCanonicalMCPHost(handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.showMCPConnections)))))
	mux.Handle("POST /account/connections/{grantID}/revoke", handlers.requireCanonicalMCPHost(handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.revokeMCPConnection)))))
	mux.Handle("POST /account/connections/revoke-all", handlers.requireCanonicalMCPHost(handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.revokeAllMCPConnections)))))
}

func (handlers *authHandlers) showMCPConsent(response http.ResponseWriter, request *http.Request) {
	if handlers.mcpOAuth == nil {
		http.NotFound(response, request)
		return
	}
	if len(request.URL.RequestURI()) > 8192 {
		http.Error(response, "authorization request is too large", http.StatusBadRequest)
		return
	}
	requestedScopes, err := handlers.mcpOAuth.ValidateAuthorizationRequest(request)
	if err != nil {
		http.Error(response, "invalid authorization request", http.StatusBadRequest)
		return
	}
	client, err := handlers.mcpOAuth.AuthorizationClient(request)
	if err != nil {
		http.Error(response, "requesting client is unavailable", http.StatusBadRequest)
		return
	}
	setMCPConsentPolicy(response, request.FormValue("redirect_uri"))
	user := currentUser(request.Context())
	consentToken, err := handlers.mcpOAuth.SignConsent(request, user.ID)
	if err != nil {
		http.Error(response, "unable to bind authorization request", http.StatusServiceUnavailable)
		return
	}
	organizations, err := handlers.listMCPConsentOrganizations(request, user.ID)
	if err != nil {
		handlers.logger.Error("list collections for OAuth consent", "request_id", RequestID(request.Context()), "error", err)
		http.Error(response, "unable to load a bounded collection list for consent", http.StatusServiceUnavailable)
		return
	}
	csrf, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "unable to prepare authorization", http.StatusInternalServerError)
		return
	}
	data := mcpConsentPageData{
		ClientID:         client.ID,
		ClientName:       client.Name,
		RedirectURI:      request.FormValue("redirect_uri"),
		CallbackHost:     callbackHostname(request.FormValue("redirect_uri")),
		ClientUnverified: client.Source == "dcr",
		ConsentToken:     consentToken,
		State:            request.FormValue("state"),
		CodeChallenge:    request.FormValue("code_challenge"),
		Resource:         handlers.mcpOAuth.Resource(),
		CSRFToken:        csrf,
		RequestedScopes:  requestedScopes,
		Scopes:           mcpScopeOptions(requestedScopes),
	}
	for _, org := range organizations {
		data.Organizations = append(data.Organizations, mcpConsentOrganization{
			ID: org.ID, Name: org.Label(), Role: org.Role,
		})
	}
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := handlers.templates.ExecuteTemplate(response, "mcp_consent", data); err != nil {
		http.Error(response, "unable to render authorization", http.StatusInternalServerError)
	}
}

func (handlers *authHandlers) authorizeMCP(response http.ResponseWriter, request *http.Request) {
	if handlers.mcpOAuth == nil {
		http.NotFound(response, request)
		return
	}
	request.Body = http.MaxBytesReader(response, request.Body, 32<<10)
	if err := request.ParseForm(); err != nil {
		http.Error(response, "invalid authorization form", http.StatusBadRequest)
		return
	}
	if request.URL.RawQuery != "" {
		http.Error(response, "authorization form must not include query parameters", http.StatusBadRequest)
		return
	}
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	if _, err := handlers.mcpOAuth.ValidateAuthorizationRequest(request); err != nil {
		http.Error(response, "invalid authorization request", http.StatusBadRequest)
		return
	}
	user := currentUser(request.Context())
	if !handlers.mcpOAuth.ValidateConsent(request, user.ID) {
		http.Error(response, "authorization details changed or expired; restart the client connection", http.StatusBadRequest)
		return
	}
	setMCPConsentPolicy(response, request.FormValue("redirect_uri"))
	if request.PostFormValue("decision") == "deny" {
		if err := handlers.mcpOAuth.Deny(response, request); err != nil {
			http.Error(response, "unable to decline authorization", http.StatusBadRequest)
		}
		return
	}
	reauthenticated, err := handlers.auth.AuthenticateWithMFA(
		request.Context(), user.Email,
		request.PostFormValue("reauth_password"),
		request.PostFormValue("reauth_mfa"),
	)
	if err != nil || reauthenticated.ID != user.ID {
		handlers.renderMCPConsentError(response, request, "The password or MFA code was not accepted.")
		return
	}

	scopes := canonicalFormValues(request.PostForm["scope"])
	requestedScopes := canonicalFormValues(request.PostForm["requested_scope"])
	if len(scopes) == 0 {
		handlers.renderMCPConsentError(response, request, "Select at least one capability.")
		return
	}
	for _, scope := range scopes {
		if !slices.Contains(delegation.SupportedScopes, scope) || !slices.Contains(requestedScopes, scope) {
			handlers.renderMCPConsentError(response, request, "One or more selected capabilities are not supported.")
			return
		}
	}
	organizationIDs := canonicalFormValues(request.PostForm["organization_ids"])
	for _, organizationID := range organizationIDs {
		if _, err := handlers.organizations.ForUser(request.Context(), user.ID, organizationID); err != nil {
			handlers.renderMCPConsentError(response, request, "One or more selected collections are unavailable.")
			return
		}
	}
	grant, err := handlers.mcpOAuth.CreateClientGrant(request.Context(), request.FormValue("client_id"), user.ID, scopes, organizationIDs)
	if err != nil {
		handlers.logger.Warn("OAuth consent grant could not be created", "request_id", RequestID(request.Context()), "error_type", fmt.Sprintf("%T", err))
		handlers.renderMCPConsentError(response, request, "Unable to authorize those capabilities and collections. Check your selection and retry.")
		return
	}
	request.PostForm.Set("scope", strings.Join(scopes, " "))
	request.Form = request.PostForm
	if err := handlers.mcpOAuth.Authorize(response, request, user.ID, grant.ID); err != nil {
		if revokeErr := handlers.mcpOAuth.RevokeGrant(request.Context(), user.ID, grant.ID); revokeErr != nil {
			handlers.logger.Error("revoke incomplete OAuth consent", "request_id", RequestID(request.Context()), "error_type", fmt.Sprintf("%T", revokeErr))
		}
		handlers.logger.Warn("OAuth authorization request rejected", "request_id", RequestID(request.Context()), "client_id", grant.ClientID)
		http.Error(response, "authorization request could not be completed", http.StatusBadRequest)
		return
	}
}

func (handlers *authHandlers) renderMCPConsentError(response http.ResponseWriter, request *http.Request, message string) {
	user := currentUser(request.Context())
	organizations, err := handlers.listMCPConsentOrganizations(request, user.ID)
	if err != nil {
		http.Error(response, "unable to load a bounded collection list for consent", http.StatusServiceUnavailable)
		return
	}
	csrf := request.PostFormValue("csrf_token")
	requestedScopes := canonicalFormValues(request.PostForm["requested_scope"])
	client, err := handlers.mcpOAuth.AuthorizationClient(request)
	if err != nil {
		http.Error(response, "requesting client is unavailable; restart the connection", http.StatusBadRequest)
		return
	}
	data := mcpConsentPageData{
		ClientID:         client.ID,
		ClientName:       client.Name,
		RedirectURI:      request.FormValue("redirect_uri"),
		CallbackHost:     callbackHostname(request.FormValue("redirect_uri")),
		ClientUnverified: client.Source == "dcr",
		ConsentToken:     request.PostFormValue("consent_token"),
		State:            request.FormValue("state"),
		CodeChallenge:    request.FormValue("code_challenge"),
		Resource:         handlers.mcpOAuth.Resource(),
		CSRFToken:        csrf,
		Error:            message,
		RequestedScopes:  requestedScopes,
		Scopes:           mcpScopeOptions(requestedScopes),
	}
	for _, org := range organizations {
		data.Organizations = append(data.Organizations, mcpConsentOrganization{
			ID: org.ID, Name: org.Label(), Role: org.Role,
		})
	}
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	response.WriteHeader(http.StatusBadRequest)
	if err := handlers.templates.ExecuteTemplate(response, "mcp_consent", data); err != nil {
		http.Error(response, "unable to render authorization", http.StatusInternalServerError)
	}
}

func callbackHostname(raw string) string {
	callback, err := delegation.ParseCallback(raw)
	if err != nil {
		panic("validated OAuth callback could not be parsed")
	}
	return callback.Host
}

func (handlers *authHandlers) listMCPConsentOrganizations(request *http.Request, userID string) ([]organizations.Organization, error) {
	page, err := handlers.organizations.ListForUserPage(request.Context(), userID, 1, 100)
	if err != nil {
		return nil, err
	}
	if page.TotalItems > int64(len(page.Organizations)) {
		return nil, errors.New("MCP consent is limited to accounts with at most 100 accessible collections")
	}
	return page.Organizations, nil
}

type mcpConnectionsPageData struct {
	CSRFToken    string
	Message      string
	Connections  []mcpConnectionPageEntry
	Page         int
	TotalPages   int64
	PreviousPage int
	NextPage     int
	HasPrevious  bool
	HasNext      bool
}

type mcpConnectionPageEntry struct {
	ID              string
	ClientName      string
	Scopes          []string
	OrganizationIDs []string
	CreatedAt       string
	ExpiresAt       string
	Revoked         bool
	Expired         bool
	ClientID        string
	ClientDisabled  bool
}

func (handlers *authHandlers) showMCPConnections(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	if handlers.mcpOAuth == nil {
		http.NotFound(response, request)
		return
	}
	user := currentUser(request.Context())
	pageNumber := 1
	if rawPage := request.URL.Query().Get("page"); rawPage != "" {
		var err error
		pageNumber, err = strconv.Atoi(rawPage)
		if err != nil || pageNumber < 1 || pageNumber > 100000 {
			http.Error(response, "invalid connection page", http.StatusBadRequest)
			return
		}
	}
	page, err := handlers.mcpOAuth.ListGrantsPage(request.Context(), user.ID, pageNumber, 25)
	if err != nil {
		handlers.logger.Error("list MCP connections", "request_id", RequestID(request.Context()), "error", err)
		http.Error(response, "load connected clients", http.StatusServiceUnavailable)
		return
	}
	csrf, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	data := mcpConnectionsPageData{
		CSRFToken: csrf, Page: page.Page, TotalPages: page.TotalPages,
		PreviousPage: page.Page - 1, NextPage: page.Page + 1,
		HasPrevious: page.Page > 1, HasNext: int64(page.Page) < page.TotalPages,
	}
	if request.URL.Query().Get("revoked") == "1" {
		data.Message = "The selected connection has been revoked."
	} else if request.URL.Query().Get("revoked") == "all" {
		data.Message = "All delegated connections have been revoked."
	}
	now := time.Now().UTC()
	for _, grant := range page.Grants {
		data.Connections = append(data.Connections, mcpConnectionPageEntry{
			ID: grant.ID, ClientName: grant.ClientName, Scopes: grant.Scopes,
			ClientID: grant.ClientID, ClientDisabled: grant.ClientDisabled,
			OrganizationIDs: grant.OrganizationIDs,
			CreatedAt:       grant.CreatedAt.Format(time.RFC3339),
			ExpiresAt:       grant.ExpiresAt.Format(time.RFC3339),
			Revoked:         grant.RevokedAt.Valid, Expired: !grant.ExpiresAt.After(now),
		})
	}
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := handlers.templates.ExecuteTemplate(response, "mcp_connections", data); err != nil {
		http.Error(response, "render connected clients", http.StatusInternalServerError)
	}
}

func (handlers *authHandlers) revokeMCPConnection(response http.ResponseWriter, request *http.Request) {
	if handlers.mcpOAuth == nil {
		http.NotFound(response, request)
		return
	}
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if err := request.ParseForm(); err != nil {
		http.Error(response, "invalid revocation form", http.StatusBadRequest)
		return
	}
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	user := currentUser(request.Context())
	reauthenticated, err := handlers.auth.AuthenticateWithMFA(
		request.Context(), user.Email,
		request.PostFormValue("reauth_password"),
		request.PostFormValue("reauth_mfa"),
	)
	if err != nil || reauthenticated.ID != user.ID {
		http.Error(response, "password or MFA code was not accepted", http.StatusForbidden)
		return
	}
	if err := handlers.mcpOAuth.RevokeGrant(request.Context(), user.ID, request.PathValue("grantID")); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			handlers.logger.Error("revoke MCP connection", "request_id", RequestID(request.Context()), "error", err)
			http.Error(response, "revoke connected client", http.StatusServiceUnavailable)
			return
		}
		http.NotFound(response, request)
		return
	}
	http.Redirect(response, request, "/account/connections?revoked=1", http.StatusSeeOther)
}

func (handlers *authHandlers) revokeAllMCPConnections(response http.ResponseWriter, request *http.Request) {
	if handlers.mcpOAuth == nil {
		http.NotFound(response, request)
		return
	}
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if err := request.ParseForm(); err != nil {
		http.Error(response, "invalid revocation form", http.StatusBadRequest)
		return
	}
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	user := currentUser(request.Context())
	reauthenticated, err := handlers.auth.AuthenticateWithMFA(
		request.Context(), user.Email,
		request.PostFormValue("reauth_password"),
		request.PostFormValue("reauth_mfa"),
	)
	if err != nil || reauthenticated.ID != user.ID {
		http.Error(response, "password or MFA code was not accepted", http.StatusForbidden)
		return
	}
	if err := handlers.mcpOAuth.RevokeAllGrants(request.Context(), user.ID); err != nil {
		handlers.logger.Error("revoke all MCP connections", "request_id", RequestID(request.Context()), "error", err)
		http.Error(response, "revoke connected clients", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(response, request, "/account/connections?revoked=all", http.StatusSeeOther)
}

func mcpScopeOptions(requestedScopes []string) []mcpScopeOption {
	all := []mcpScopeOption{
		{Name: "identity:read", Label: "Account identity", Description: "Read your user ID and the selected connection's status."},
		{Name: "connections:read", Label: "Connected client list", Description: "List connection metadata for your own JoeLog account; no tokens or credentials are returned."},
		{Name: "organizations:read", Label: "Collection access", Description: "List and inspect only collections you select below."},
		{Name: "inventory:read", Label: "Inventory reads", Description: "Search, view current records, dashboard totals, and managed values."},
		{Name: "history:read", Label: "Record history", Description: "Read paginated, role-redacted record versions."},
		{Name: "organizations:create", Label: "Create collections", Description: "Create collections as you. New collections are not automatically added to this connection."},
		{Name: "connections:revoke", Label: "Revoke connections", Description: "Revoke your own delegated connections."},
		{Name: "inventory:write", Label: "Inventory changes", Description: "Create licenses, books and contacts; acquire, dispose and correct records."},
		{Name: "locations:read", Label: "Location access", Description: "Read storage and possession information allowed by your role."},
		{Name: "locations:manage", Label: "Location changes", Description: "Create, update and deactivate storage locations."},
		{Name: "possession:write", Label: "Possession changes", Description: "Record movements, returns, incidents and corrections allowed by your role."},
		{Name: "documents:read", Label: "Private attachments", Description: "Read metadata and download private collection documents."},
		{Name: "documents:upload", Label: "Attachment uploads", Description: "Upload documents and media subject to the collection quota."},
		{Name: "reports:read", Label: "Report access", Description: "Read report status and download exports allowed by your role."},
		{Name: "reports:write", Label: "Generate reports", Description: "Request collection reports, bound-book exports and barcode labels."},
		{Name: "audits:read", Label: "Physical audit access", Description: "Read physical inventory audits and their item snapshots."},
		{Name: "audits:write", Label: "Physical audit changes", Description: "Create and complete inventory audits and mark or reset items."},
		{Name: "team:read", Label: "Team access", Description: "View collection members and pending invitations."},
		{Name: "team:manage", Label: "Team changes", Description: "Invite or remove members and revoke invitations, subject to your role."},
		{Name: "invitations:accept", Label: "Accept invitations", Description: "Accept an invitation addressed to your verified account."},
		{Name: "inspectors:manage", Label: "Inspector access changes", Description: "Create and revoke book-scoped inspector grants."},
		{Name: "forms:read", Label: "Sensitive Form 4473 reads", Description: "Read sensitive draft form information. This is not approved compliant recordkeeping."},
		{Name: "forms:write", Label: "Sensitive Form 4473 changes", Description: "Edit drafts, record supplied NICS results, link documents, correct or void. Never automatically sign."},
	}
	var selected []mcpScopeOption
	for _, scope := range all {
		if slices.Contains(requestedScopes, scope.Name) {
			selected = append(selected, scope)
		}
	}
	return selected
}

func canonicalFormValues(values []string) []string {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			set[value] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	slices.Sort(out)
	return out
}

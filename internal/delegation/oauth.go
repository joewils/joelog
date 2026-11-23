package delegation

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	oauth2 "github.com/go-oauth2/oauth2/v4"
	oautherrors "github.com/go-oauth2/oauth2/v4/errors"
	"github.com/go-oauth2/oauth2/v4/generates"
	"github.com/go-oauth2/oauth2/v4/manage"
	"github.com/go-oauth2/oauth2/v4/models"
	oauthserver "github.com/go-oauth2/oauth2/v4/server"
	"github.com/google/uuid"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/modelcontextprotocol/go-sdk/auth"
)

const (
	grantScopePrefix = "mcpgrant:"
	resourceScope    = "mcp:resource"
	grantLifetime    = 30 * 24 * time.Hour
	accessLifetime   = 15 * time.Minute
	refreshLifetime  = 30 * 24 * time.Hour
	codeLifetime     = 5 * time.Minute
)

var SupportedScopes = []string{
	"identity:read",
	"connections:read",
	"organizations:read",
	"inventory:read",
	"history:read",
	"organizations:create",
	"connections:revoke",
	"inventory:write",
	"locations:read",
	"locations:manage",
	"possession:write",
	"documents:read",
	"documents:upload",
	"reports:read",
	"reports:write",
	"audits:read",
	"audits:write",
	"team:read",
	"team:manage",
	"invitations:accept",
	"inspectors:manage",
	"forms:read",
	"forms:write",
}

type Grant struct {
	ID              string
	UserID          string
	ClientID        string
	ClientName      string
	Scopes          []string
	OrganizationIDs []string
	CreatedAt       time.Time
	ExpiresAt       time.Time
	RevokedAt       sql.NullInt64
	ClientDisabled  bool
}

type GrantPage struct {
	Grants     []Grant
	Page       int
	PageSize   int
	TotalItems int64
	TotalPages int64
}

type OAuthServer struct {
	db         *sql.DB
	provider   *oauthserver.Server
	manager    *manage.Manager
	clientID   string
	clientName string
	redirect   string
	resource   string
	issuer     string
	options    OAuthOptions
	consentKey [32]byte
	dcrGuard   *RequestGuard
}

type OAuthOptions struct {
	DCREnabled         bool
	DCRMaxClients      int
	DCRGlobalPerMinute int
}

type grantContextKey struct{}
type userContextKey struct{}

// WithAuthorizedUser binds a web-authenticated user to the OAuth authorization
// request. The caller must enforce login, verified email, MFA, and CSRF.
func WithAuthorizedUser(ctx context.Context, userID, grantID string) context.Context {
	ctx = context.WithValue(ctx, userContextKey{}, userID)
	return context.WithValue(ctx, grantContextKey{}, grantID)
}

func NewOAuthServer(db *sql.DB, issuer, resource, clientID, clientName, redirectURI string, options ...OAuthOptions) (*OAuthServer, error) {
	if db == nil {
		return nil, errors.New("OAuth database must not be nil")
	}
	origin, err := url.Parse(issuer)
	if err != nil || origin.Host == "" || (origin.Scheme != "https" && origin.Scheme != "http") ||
		origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" ||
		resource != issuer+"/mcp" {
		return nil, errors.New("OAuth issuer and canonical MCP resource are required")
	}
	opts := OAuthOptions{DCRMaxClients: 10000, DCRGlobalPerMinute: 120}
	if len(options) > 1 {
		return nil, errors.New("only one OAuth options value is permitted")
	}
	if len(options) == 1 {
		opts = options[0]
		if opts.DCRMaxClients == 0 {
			opts.DCRMaxClients = 10000
		}
		if opts.DCRGlobalPerMinute == 0 {
			opts.DCRGlobalPerMinute = 120
		}
	}
	if opts.DCRMaxClients < 1 || opts.DCRGlobalPerMinute < 1 {
		return nil, errors.New("OAuth registration budgets must be positive")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if clientID != "" || clientName != "" || redirectURI != "" {
		client, err := LoadClient(ctx, db, clientID)
		if err != nil {
			return nil, fmt.Errorf("legacy OAuth registration missing; run joeffl-admin import-mcp-client before startup: %w", err)
		}
		if client.Source != "legacy" || client.Name != clientName || !slicesEqualRedirect(client.RedirectURIs, redirectURI) {
			return nil, errors.New("legacy OAuth configuration conflicts with the persistent registration")
		}
	}
	if !opts.DCREnabled {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_oauth_clients WHERE disabled_at IS NULL`).Scan(&count); err != nil {
			return nil, fmt.Errorf("check enabled OAuth registrations: %w", err)
		}
		if count == 0 {
			return nil, errors.New("MCP requires an enabled registered OAuth client when DCR is disabled")
		}
	}
	manager := manage.NewManager()
	manager.MapClientStorage(clientStore{db: db})
	store := &sqlTokenStore{db: db, resource: resource}
	manager.MapTokenStorage(store)
	manager.MapAuthorizeGenerate(generates.NewAuthorizeGenerate())
	manager.MapAccessGenerate(generates.NewAccessGenerate())
	manager.SetAuthorizeCodeExp(codeLifetime)
	manager.SetAuthorizeCodeTokenCfg(&manage.Config{
		AccessTokenExp: accessLifetime, RefreshTokenExp: refreshLifetime, IsGenerateRefresh: true,
	})
	manager.SetRefreshTokenCfg(&manage.RefreshingConfig{
		AccessTokenExp: accessLifetime, RefreshTokenExp: refreshLifetime,
		IsGenerateRefresh: true, IsResetRefreshTime: false,
		// Revoking the refresh row also revokes its associated access digest.
		// Raw access credentials are deliberately not recoverable from storage.
		IsRemoveAccess: false, IsRemoveRefreshing: true,
	})
	manager.SetValidateURIHandler(func(baseURI, redirectURI string) error {
		var client Client
		if err := json.Unmarshal([]byte(baseURI), &client); err != nil || !client.AllowsRedirect(redirectURI) {
			return oautherrors.ErrInvalidRedirectURI
		}
		return nil
	})

	cfg := oauthserver.NewConfig()
	cfg.AllowedResponseTypes = []oauth2.ResponseType{oauth2.Code}
	cfg.AllowedGrantTypes = []oauth2.GrantType{oauth2.AuthorizationCode, oauth2.Refreshing}
	cfg.AllowedCodeChallengeMethods = []oauth2.CodeChallengeMethod{oauth2.CodeChallengeS256}
	cfg.ForcePKCE = true
	provider := oauthserver.NewServer(cfg, manager)
	provider.SetInternalErrorHandler(func(ctx context.Context, err error) *oautherrors.Response {
		slog.ErrorContext(ctx, "OAuth operation failed", "error_type", fmt.Sprintf("%T", err))
		return nil
	})
	provider.ClientInfoHandler = func(r *http.Request) (string, string, error) {
		client, err := LoadClient(r.Context(), db, r.FormValue("client_id"))
		if err != nil || client.DisabledAt.Valid || client.AuthMethod != "none" ||
			r.Header.Get("Authorization") != "" || r.FormValue("client_secret") != "" {
			return "", "", oautherrors.ErrInvalidClient
		}
		return client.ID, "", nil
	}
	provider.ClientAuthorizedHandler = func(id string, grant oauth2.GrantType) (bool, error) {
		return grant == oauth2.AuthorizationCode || grant == oauth2.Refreshing, nil
	}
	provider.UserAuthorizationHandler = func(_ http.ResponseWriter, r *http.Request) (string, error) {
		userID, _ := r.Context().Value(userContextKey{}).(string)
		if userID == "" {
			return "", oautherrors.ErrAccessDenied
		}
		return userID, nil
	}
	provider.AuthorizeScopeHandler = func(_ http.ResponseWriter, r *http.Request) (string, error) {
		grantID, _ := r.Context().Value(grantContextKey{}).(string)
		if grantID == "" {
			return "", oautherrors.ErrInvalidScope
		}
		grant, err := loadActiveGrant(r.Context(), db, grantID)
		if err != nil {
			return "", oautherrors.ErrInvalidScope
		}
		return strings.Join(scopeSet(grant.Scopes, grantID), " "), nil
	}
	provider.ClientScopeHandler = func(tgr *oauth2.TokenGenerateRequest) (bool, error) {
		client, err := LoadClient(tgr.Request.Context(), db, tgr.ClientID)
		if err != nil || client.DisabledAt.Valid {
			return false, err
		}
		var scopes []string
		for _, scope := range strings.Fields(tgr.Scope) {
			if scope != resourceScope && !strings.HasPrefix(scope, grantScopePrefix) {
				scopes = append(scopes, scope)
			}
		}
		return client.AllowsScopes(scopes), nil
	}
	provider.RefreshingScopeHandler = func(tgr *oauth2.TokenGenerateRequest, oldScope string) (bool, error) {
		if tgr.Scope == "" {
			return true, nil
		}
		return tgr.Scope == oldScope, nil
	}

	s := &OAuthServer{
		db: db, provider: provider, manager: manager,
		clientID: clientID, clientName: clientName, redirect: redirectURI,
		resource: resource, issuer: issuer,
		options: opts, dcrGuard: NewRequestGuard(30, 8),
	}
	if _, err := rand.Read(s.consentKey[:]); err != nil {
		return nil, fmt.Errorf("generate OAuth consent integrity key: %w", err)
	}
	return s, nil
}

func slicesEqualRedirect(redirects []string, redirect string) bool {
	return len(redirects) == 1 && redirects[0] == redirect
}

func (s *OAuthServer) ClientID() string    { return s.clientID }
func (s *OAuthServer) ClientName() string  { return s.clientName }
func (s *OAuthServer) RedirectURI() string { return s.redirect }
func (s *OAuthServer) Resource() string    { return s.resource }
func (s *OAuthServer) Issuer() string      { return s.issuer }
func (s *OAuthServer) DCREnabled() bool    { return s.options.DCREnabled }

// ValidateAuthorizationRequest verifies all client-controlled authorization
// parameters before the consent screen renders them.
func (s *OAuthServer) ValidateAuthorizationRequest(r *http.Request) ([]string, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return nil, oautherrors.ErrInvalidRequest
	}
	if err := r.ParseForm(); err != nil {
		return nil, oautherrors.ErrInvalidRequest
	}
	for _, field := range []string{"client_id", "redirect_uri", "response_type", "state", "resource", "code_challenge", "code_challenge_method"} {
		if len(r.Form[field]) != 1 {
			return nil, oautherrors.ErrInvalidRequest
		}
	}
	if r.Method == http.MethodGet && len(r.Form["scope"]) > 1 {
		return nil, oautherrors.ErrInvalidRequest
	}
	req, err := s.provider.ValidationAuthorizeRequest(r)
	if err != nil {
		return nil, err
	}
	client, err := s.AuthorizationClient(r)
	if err != nil {
		return nil, err
	}
	challenge, challengeErr := base64.RawURLEncoding.DecodeString(req.CodeChallenge)
	if req.ResponseType != oauth2.Code || req.CodeChallengeMethod != oauth2.CodeChallengeS256 ||
		challengeErr != nil || len(challenge) != sha256.Size ||
		r.FormValue("resource") != s.resource || req.State == "" || len(req.State) > 1024 {
		return nil, oautherrors.ErrInvalidRequest
	}
	requested := strings.Fields(req.Scope)
	if r.Method == http.MethodPost && len(r.PostForm["requested_scope"]) != 0 {
		requested = canonicalSet(r.PostForm["requested_scope"])
	}
	if len(requested) == 0 {
		for _, scope := range []string{"identity:read", "organizations:read", "inventory:read"} {
			if client.AllowsScopes([]string{scope}) {
				requested = append(requested, scope)
			}
		}
	}
	if len(requested) == 0 || !client.AllowsScopes(requested) {
		return nil, oautherrors.ErrInvalidScope
	}
	return canonicalSet(requested), nil
}

func (s *OAuthServer) AuthorizationClient(r *http.Request) (Client, error) {
	client, err := LoadClient(r.Context(), s.db, r.FormValue("client_id"))
	if err != nil || client.DisabledAt.Valid || !client.AllowsRedirect(r.FormValue("redirect_uri")) {
		return Client{}, oautherrors.ErrInvalidClient
	}
	return client, nil
}

func (s *OAuthServer) consentSignature(r *http.Request, userID, expires string) ([]byte, error) {
	scopes, err := s.ValidateAuthorizationRequest(r)
	if err != nil {
		return nil, err
	}
	values := url.Values{"user": {userID}, "expires": {expires}, "scope": {strings.Join(scopes, " ")}}
	for _, key := range []string{"client_id", "redirect_uri", "state", "code_challenge", "resource", "response_type", "code_challenge_method"} {
		values.Set(key, r.FormValue(key))
	}
	mac := hmac.New(sha256.New, s.consentKey[:])
	_, _ = mac.Write([]byte(values.Encode()))
	return mac.Sum(nil), nil
}

func (s *OAuthServer) SignConsent(r *http.Request, userID string) (string, error) {
	expires := strconv.FormatInt(time.Now().Add(codeLifetime).Unix(), 10)
	signature, err := s.consentSignature(r, userID, expires)
	if err != nil {
		return "", err
	}
	return expires + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func (s *OAuthServer) ValidateConsent(r *http.Request, userID string) bool {
	parts := strings.Split(r.PostFormValue("consent_token"), ".")
	if len(parts) != 2 {
		return false
	}
	expires, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || expires <= time.Now().Unix() || expires > time.Now().Add(codeLifetime).Unix() {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	expected, err := s.consentSignature(r, userID, parts[0])
	return err == nil && hmac.Equal(signature, expected)
}

// CreateGrant persists the user's explicit consent before issuing an
// authorization code. The returned scope set is server-generated.
func (s *OAuthServer) CreateGrant(ctx context.Context, userID string, scopes, organizationIDs []string) (Grant, error) {
	return s.CreateClientGrant(ctx, s.clientID, userID, scopes, organizationIDs)
}

func (s *OAuthServer) CreateClientGrant(ctx context.Context, clientID, userID string, scopes, organizationIDs []string) (Grant, error) {
	if userID == "" {
		return Grant{}, errors.New("authenticated user is required")
	}
	scopes = canonicalSet(scopes)
	client, err := LoadClient(ctx, s.db, clientID)
	if err != nil || client.DisabledAt.Valid || !client.AllowsScopes(scopes) {
		return Grant{}, errors.New("OAuth client is unavailable or does not permit the selected scopes")
	}
	if len(scopes) == 0 {
		return Grant{}, errors.New("at least one capability must be selected")
	}
	for _, scope := range scopes {
		if !isSupportedScope(scope) {
			return Grant{}, errors.New("unsupported OAuth scope")
		}
	}
	organizationIDs = canonicalSet(organizationIDs)
	if len(organizationIDs) > 100 {
		return Grant{}, errors.New("a delegated grant may include at most 100 collections")
	}
	for _, organizationID := range organizationIDs {
		id, err := uuid.Parse(organizationID)
		if err != nil || id.String() != organizationID {
			return Grant{}, errors.New("organization IDs must be canonical UUIDs")
		}
	}
	if scopesRequireOrganization(scopes) && len(organizationIDs) == 0 {
		return Grant{}, errors.New("select at least one collection for collection capabilities")
	}

	id, err := uuid.NewV7()
	if err != nil {
		return Grant{}, fmt.Errorf("generate OAuth grant ID: %w", err)
	}
	now := time.Now().UTC()
	expires := now.Add(grantLifetime)
	encodedOrganizations, err := json.Marshal(organizationIDs)
	if err != nil {
		return Grant{}, fmt.Errorf("encode grant collections: %w", err)
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, s.db, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Grant{}, fmt.Errorf("begin OAuth consent grant: %w", err)
	}
	defer rollback()
	var lockedClient string
	if err := tx.QueryRowContext(ctx, `SELECT client_id FROM mcp_oauth_clients WHERE client_id = ? AND disabled_at IS NULL FOR UPDATE`, client.ID).Scan(&lockedClient); err != nil {
		return Grant{}, fmt.Errorf("lock OAuth grant client: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO mcp_oauth_grants
		    (id, user_id, client_id, client_name, scopes, organization_ids, created_at, expires_at)
		SELECT ?, u.id, ?, ?, ?, ?, ?, ?
		FROM users u
		WHERE u.id = ? AND u.status = 'active' AND u.email_verified_at IS NOT NULL
	`, id.String(), client.ID, client.Name, strings.Join(scopes, " "), encodedOrganizations,
		now.Unix(), expires.Unix(), userID)
	if err != nil {
		return Grant{}, fmt.Errorf("create OAuth grant: %w", err)
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return Grant{}, errors.New("authenticated account is not eligible for an OAuth grant")
	}
	if err := commit(); err != nil {
		return Grant{}, fmt.Errorf("commit OAuth consent grant: %w", err)
	}
	return Grant{
		ID: id.String(), UserID: userID, ClientID: client.ID, ClientName: client.Name,
		Scopes: scopes, OrganizationIDs: organizationIDs, CreatedAt: now, ExpiresAt: expires,
	}, nil
}

// Authorize issues the authorization code only after the web layer has
// authenticated and verified the user, checked CSRF, and persisted consent.
func (s *OAuthServer) Authorize(w http.ResponseWriter, r *http.Request, userID, grantID string) error {
	requested, err := s.ValidateAuthorizationRequest(r)
	if err != nil {
		return err
	}
	grant, err := loadActiveGrant(r.Context(), s.db, grantID)
	if err != nil || grant.UserID != userID || grant.ClientID != r.FormValue("client_id") {
		return oautherrors.ErrAccessDenied
	}
	for _, scope := range grant.Scopes {
		found := false
		for _, permitted := range requested {
			if scope == permitted {
				found = true
				break
			}
		}
		if !found {
			return oautherrors.ErrInvalidScope
		}
	}
	ctx := WithAuthorizedUser(r.Context(), userID, grantID)
	writer := authorizationResponseWriter{ResponseWriter: w, issuer: s.issuer, redirectURI: r.FormValue("redirect_uri"), seeOther: r.Method == http.MethodPost}
	if err := s.provider.HandleAuthorizeRequest(&writer, r.WithContext(ctx)); err != nil {
		return err
	}
	if writer.invalidRedirect {
		return errors.New("OAuth library returned an unexpected authorization redirect")
	}
	return nil
}

func (s *OAuthServer) Deny(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.ValidateAuthorizationRequest(r); err != nil {
		return err
	}
	redirect, err := url.Parse(r.FormValue("redirect_uri"))
	if err != nil {
		return err
	}
	query := redirect.Query()
	query.Set("error", "access_denied")
	query.Set("state", r.FormValue("state"))
	query.Set("iss", s.issuer)
	redirect.RawQuery = query.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusSeeOther)
	return nil
}

type authorizationResponseWriter struct {
	http.ResponseWriter
	issuer          string
	redirectURI     string
	invalidRedirect bool
	seeOther        bool
}

func (writer *authorizationResponseWriter) WriteHeader(statusCode int) {
	if statusCode == http.StatusFound {
		location, err := url.Parse(writer.Header().Get("Location"))
		redirect, redirectErr := url.Parse(writer.redirectURI)
		if err != nil || redirectErr != nil || location.Scheme != redirect.Scheme ||
			!strings.EqualFold(location.Host, redirect.Host) || location.EscapedPath() != redirect.EscapedPath() || location.Fragment != "" {
			writer.invalidRedirect = true
			writer.Header().Del("Location")
			return
		}
		query := location.Query()
		for key, values := range redirect.Query() {
			if strings.Join(query[key], "\x00") != strings.Join(values, "\x00") {
				writer.invalidRedirect = true
				writer.Header().Del("Location")
				return
			}
		}
		query.Set("iss", writer.issuer)
		location.RawQuery = query.Encode()
		writer.Header().Set("Location", location.String())
		if writer.seeOther {
			statusCode = http.StatusSeeOther
		}
	}
	writer.ResponseWriter.WriteHeader(statusCode)
}

func (s *OAuthServer) HandleToken(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, "invalid_request", "POST is required.", http.StatusMethodNotAllowed)
		return nil
	}
	mediaType, _, mediaTypeErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.URL.RawQuery != "" || mediaTypeErr != nil || !strings.EqualFold(mediaType, "application/x-www-form-urlencoded") {
		writeOAuthError(w, "invalid_request", "A token form body without query parameters is required.", http.StatusBadRequest)
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, "invalid_request", "A bounded token form body is required.", http.StatusBadRequest)
		return nil
	}
	for _, values := range r.PostForm {
		if len(values) != 1 {
			writeOAuthError(w, "invalid_request", "Duplicate parameters are not supported.", http.StatusBadRequest)
			return nil
		}
	}
	if r.FormValue("resource") != s.resource {
		writeOAuthError(w, "invalid_target", "The canonical MCP resource is required.", http.StatusBadRequest)
		return nil
	}
	if r.FormValue("grant_type") == string(oauth2.AuthorizationCode) {
		verifier := r.FormValue("code_verifier")
		if len(verifier) < 43 || len(verifier) > 128 || strings.ContainsFunc(verifier, func(c rune) bool {
			return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", c))
		}) {
			writeOAuthError(w, "invalid_grant", "A valid PKCE verifier is required.", http.StatusBadRequest)
			return nil
		}
	}
	clientID, _, err := s.provider.ClientInfoHandler(r)
	if err != nil {
		writeOAuthError(w, "invalid_client", "An enabled public client using token_endpoint_auth_method none is required.", http.StatusUnauthorized)
		return nil
	}
	if r.FormValue("grant_type") == string(oauth2.Refreshing) {
		refresh := r.FormValue("refresh_token")
		// The upstream refresh implementation resolves the token's client rather
		// than binding it to the request. Check ownership before replay detection.
		var owned bool
		if err := s.db.QueryRowContext(r.Context(), `
			SELECT EXISTS (SELECT 1 FROM mcp_oauth_tokens t
			JOIN mcp_oauth_grants g ON g.id = t.grant_id
			WHERE t.refresh_digest = ? AND g.client_id = ?)
		`, credentialDigest(refresh), clientID).Scan(&owned); err != nil {
			return fmt.Errorf("check refresh client binding: %w", err)
		}
		if !owned {
			writeOAuthError(w, "invalid_grant", "The refresh credential is invalid.", http.StatusBadRequest)
			return nil
		}
	}
	return s.provider.HandleTokenRequest(w, r)
}

func (s *OAuthServer) VerifyToken(ctx context.Context, raw string, request *http.Request) (*auth.TokenInfo, error) {
	if raw == "" || len(raw) > 4096 {
		return nil, auth.ErrInvalidToken
	}
	token, err := s.manager.LoadAccessToken(ctx, raw)
	if err != nil || token == nil {
		return nil, auth.ErrInvalidToken
	}
	grantID := grantIDFromScope(token.GetScope())
	if grantID == "" || !strings.Contains(" "+token.GetScope()+" ", " "+resourceScope+" ") {
		return nil, auth.ErrInvalidToken
	}
	grant, err := loadActiveGrant(ctx, s.db, grantID)
	if err != nil || grant.UserID != token.GetUserID() || grant.ClientID != token.GetClientID() {
		return nil, auth.ErrInvalidToken
	}
	var verified bool
	err = s.db.QueryRowContext(ctx, `
		SELECT email_verified_at IS NOT NULL
		FROM users WHERE id = ? AND status = 'active'
	`, token.GetUserID()).Scan(&verified)
	if err != nil || !verified {
		return nil, auth.ErrInvalidToken
	}
	issuer, _ := url.Parse(s.issuer)
	if request == nil || request.URL == nil ||
		(request.URL.Path != "/mcp" && !strings.HasPrefix(request.URL.Path, "/mcp/")) ||
		!strings.EqualFold(request.Host, issuer.Host) || s.resource != s.issuer+"/mcp" {
		return nil, auth.ErrInvalidToken
	}
	if err := s.touchGrant(ctx, grant.ID); err != nil {
		return nil, fmt.Errorf("record OAuth connection usage: %w", err)
	}
	expiration := token.GetAccessCreateAt().Add(token.GetAccessExpiresIn())
	return &auth.TokenInfo{
		UserID:     token.GetUserID(),
		Scopes:     grant.Scopes,
		Expiration: expiration,
		Extra: map[string]any{
			"grant_id":         grant.ID,
			"client_id":        grant.ClientID,
			"organization_ids": grant.OrganizationIDs,
		},
	}, nil
}

func (s *OAuthServer) RevokeGrant(ctx context.Context, userID, grantID string) error {
	result, err := platformdb.Executor(ctx, s.db).ExecContext(ctx, `
		UPDATE mcp_oauth_grants
		SET revoked_at = COALESCE(revoked_at, ?)
		WHERE id = ? AND user_id = ?
	`, time.Now().UTC().Unix(), grantID, userID)
	if err != nil {
		return fmt.Errorf("revoke OAuth grant: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check OAuth grant revocation: %w", err)
	}
	if count == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *OAuthServer) RevokeAllGrants(ctx context.Context, userID string) error {
	parsedUserID, err := uuid.Parse(userID)
	if err != nil || parsedUserID.String() != userID {
		return errors.New("invalid user ID")
	}
	_, err = platformdb.Executor(ctx, s.db).ExecContext(ctx, `
		UPDATE mcp_oauth_grants
		SET revoked_at = COALESCE(revoked_at, ?)
		WHERE user_id = ? AND revoked_at IS NULL
	`, time.Now().UTC().Unix(), userID)
	if err != nil {
		return fmt.Errorf("revoke all OAuth grants: %w", err)
	}
	return nil
}

func (s *OAuthServer) ListGrantsPage(ctx context.Context, userID string, page, pageSize int) (GrantPage, error) {
	if page == 0 {
		page = 1
	}
	if pageSize == 0 {
		pageSize = 25
	}
	if page < 1 || page > 100000 || pageSize < 1 || pageSize > 100 {
		return GrantPage{}, errors.New("connection page must be between 1 and 100000 and page size between 1 and 100")
	}
	parsedUserID, err := uuid.Parse(userID)
	if err != nil || parsedUserID.String() != userID {
		return GrantPage{}, errors.New("invalid user ID")
	}
	var totalItems int64
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM mcp_oauth_grants WHERE user_id = ?
	`, userID).Scan(&totalItems); err != nil {
		return GrantPage{}, fmt.Errorf("count OAuth grants: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT g.id, g.user_id, g.client_id, g.client_name, g.scopes, g.organization_ids,
		       g.created_at, g.expires_at, g.revoked_at, c.client_id IS NULL OR c.disabled_at IS NOT NULL
		FROM mcp_oauth_grants g LEFT JOIN mcp_oauth_clients c ON c.client_id = g.client_id
		WHERE g.user_id = ?
		ORDER BY g.created_at DESC, g.id DESC
		LIMIT ? OFFSET ?
	`, userID, pageSize, (page-1)*pageSize)
	if err != nil {
		return GrantPage{}, fmt.Errorf("list OAuth grants: %w", err)
	}
	defer rows.Close()
	result := GrantPage{
		Grants: make([]Grant, 0, pageSize), Page: page, PageSize: pageSize,
		TotalItems: totalItems,
		TotalPages: (totalItems + int64(pageSize) - 1) / int64(pageSize),
	}
	for rows.Next() {
		var grant Grant
		var scopes string
		var organizationJSON []byte
		var createdAt, expiresAt int64
		if err := rows.Scan(
			&grant.ID, &grant.UserID, &grant.ClientID, &grant.ClientName, &scopes,
			&organizationJSON, &createdAt, &expiresAt, &grant.RevokedAt, &grant.ClientDisabled,
		); err != nil {
			return GrantPage{}, fmt.Errorf("scan OAuth grant: %w", err)
		}
		grant.Scopes = strings.Fields(scopes)
		grant.CreatedAt = time.Unix(createdAt, 0).UTC()
		grant.ExpiresAt = time.Unix(expiresAt, 0).UTC()
		if err := json.Unmarshal(organizationJSON, &grant.OrganizationIDs); err != nil {
			return GrantPage{}, fmt.Errorf("decode grant organizations: %w", err)
		}
		result.Grants = append(result.Grants, grant)
	}
	if err := rows.Err(); err != nil {
		return GrantPage{}, fmt.Errorf("iterate OAuth grants: %w", err)
	}
	return result, nil
}

func (s *OAuthServer) touchGrant(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE mcp_oauth_grants g JOIN mcp_oauth_clients c ON c.client_id = g.client_id
		SET g.last_used_at = ?, c.last_used_at = ?
		WHERE g.id = ? AND g.revoked_at IS NULL AND g.expires_at > ? AND c.disabled_at IS NULL
	`, time.Now().UTC().Unix(), time.Now().UTC().Unix(), id, time.Now().UTC().Unix())
	return err
}

func loadActiveGrant(ctx context.Context, db *sql.DB, id string) (Grant, error) {
	var grant Grant
	var scopes string
	var organizationJSON []byte
	var createdAt, expiresAt int64
	err := db.QueryRowContext(ctx, `
		SELECT g.id, g.user_id, g.client_id, g.client_name, g.scopes, g.organization_ids,
		       g.created_at, g.expires_at, g.revoked_at
		FROM mcp_oauth_grants g
		JOIN users u ON u.id = g.user_id
		JOIN mcp_oauth_clients c ON c.client_id = g.client_id AND c.disabled_at IS NULL
		WHERE g.id = ? AND g.revoked_at IS NULL AND g.expires_at > ?
		  AND u.status = 'active' AND u.email_verified_at IS NOT NULL
	`, id, time.Now().UTC().Unix()).Scan(
		&grant.ID, &grant.UserID, &grant.ClientID, &grant.ClientName,
		&scopes, &organizationJSON, &createdAt, &expiresAt, &grant.RevokedAt,
	)
	if err != nil {
		return Grant{}, err
	}
	grant.Scopes = strings.Fields(scopes)
	grant.CreatedAt = time.Unix(createdAt, 0).UTC()
	grant.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	if err := json.Unmarshal(organizationJSON, &grant.OrganizationIDs); err != nil {
		return Grant{}, err
	}
	return grant, nil
}

func grantIsActive(ctx context.Context, db *sql.DB, id, userID, clientID string) (bool, error) {
	var active bool
	err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM mcp_oauth_grants g
			JOIN users u ON u.id = g.user_id
			JOIN mcp_oauth_clients c ON c.client_id = g.client_id AND c.disabled_at IS NULL
			WHERE g.id = ? AND g.user_id = ? AND g.client_id = ?
			  AND g.revoked_at IS NULL AND g.expires_at > ?
			  AND u.status = 'active' AND u.email_verified_at IS NOT NULL
		)
	`, id, userID, clientID, time.Now().UTC().Unix()).Scan(&active)
	return active, err
}

func scopeSet(scopes []string, grantID string) []string {
	out := canonicalSet(scopes)
	out = append(out, grantScopePrefix+grantID, resourceScope)
	sort.Strings(out)
	return out
}

func canonicalSet(values []string) []string {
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
	sort.Strings(out)
	return out
}

func isSupportedScope(scope string) bool {
	for _, supported := range SupportedScopes {
		if scope == supported {
			return true
		}
	}
	return false
}

func scopesRequireOrganization(scopes []string) bool {
	for _, scope := range scopes {
		if scope != "identity:read" && scope != "connections:read" && scope != "connections:revoke" &&
			scope != "organizations:read" && scope != "organizations:create" && scope != "invitations:accept" {
			return true
		}
	}
	return false
}

func grantIDFromScope(scope string) string {
	for _, value := range strings.Fields(scope) {
		if strings.HasPrefix(value, grantScopePrefix) {
			id := strings.TrimPrefix(value, grantScopePrefix)
			if parsed, err := uuid.Parse(id); err == nil && parsed.String() == id {
				return id
			}
		}
	}
	return ""
}

func credentialDigest(value string) []byte {
	if value == "" || len(value) > 4096 {
		return nil
	}
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}

type tokenRecord struct {
	Resource            string        `json:"resource,omitempty"`
	ClientID            string        `json:"client_id"`
	UserID              string        `json:"user_id"`
	RedirectURI         string        `json:"redirect_uri"`
	Scope               string        `json:"scope"`
	CodeChallenge       string        `json:"code_challenge"`
	CodeChallengeMethod string        `json:"code_challenge_method"`
	CodeCreateAt        time.Time     `json:"code_create_at"`
	CodeExpiresIn       time.Duration `json:"code_expires_in"`
	AccessCreateAt      time.Time     `json:"access_create_at"`
	AccessExpiresIn     time.Duration `json:"access_expires_in"`
	RefreshCreateAt     time.Time     `json:"refresh_create_at"`
	RefreshExpiresIn    time.Duration `json:"refresh_expires_in"`
	Extension           url.Values    `json:"extension,omitempty"`
}

type sqlTokenStore struct {
	db       *sql.DB
	resource string
}

func (store *sqlTokenStore) Create(ctx context.Context, info oauth2.TokenInfo) error {
	if info == nil || store.db == nil {
		return errors.New("invalid OAuth token information")
	}
	record := tokenRecord{
		Resource: store.resource,
		ClientID: info.GetClientID(), UserID: info.GetUserID(), RedirectURI: info.GetRedirectURI(),
		Scope: info.GetScope(), CodeChallenge: info.GetCodeChallenge(),
		CodeChallengeMethod: string(info.GetCodeChallengeMethod()),
		CodeCreateAt:        info.GetCodeCreateAt(), CodeExpiresIn: info.GetCodeExpiresIn(),
		AccessCreateAt: info.GetAccessCreateAt(), AccessExpiresIn: info.GetAccessExpiresIn(),
		RefreshCreateAt: info.GetRefreshCreateAt(), RefreshExpiresIn: info.GetRefreshExpiresIn(),
	}
	if extended, ok := info.(oauth2.ExtendableTokenInfo); ok {
		record.Extension = extended.GetExtension()
	}
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode OAuth token metadata: %w", err)
	}
	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generate OAuth token ID: %w", err)
	}
	grantID := grantIDFromScope(info.GetScope())
	if grantID == "" {
		return errors.New("OAuth token is missing its consent grant")
	}
	codeDigest := credentialDigest(info.GetCode())
	accessDigest := credentialDigest(info.GetAccess())
	refreshDigest := credentialDigest(info.GetRefresh())
	expiresAt := time.Now().UTC().Add(codeLifetime).Unix()
	if info.GetAccess() != "" {
		expiresAt = info.GetAccessCreateAt().Add(info.GetAccessExpiresIn()).Unix()
	}
	if info.GetRefresh() != "" {
		refreshExpiry := info.GetRefreshCreateAt().Add(info.GetRefreshExpiresIn()).Unix()
		if refreshExpiry > expiresAt {
			expiresAt = refreshExpiry
		}
	}
	now := time.Now().UTC().Unix()
	_, err = store.db.ExecContext(ctx, `
		DELETE FROM mcp_oauth_tokens WHERE expires_at < ?
	`, now-24*60*60)
	if err != nil {
		return fmt.Errorf("expire old OAuth credentials: %w", err)
	}
	_, err = store.db.ExecContext(ctx, `
		INSERT INTO mcp_oauth_tokens
		    (id, grant_id, code_digest, access_digest, refresh_digest, token_data, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, id.String(), grantID, nullableDigest(codeDigest), nullableDigest(accessDigest),
		nullableDigest(refreshDigest), data, expiresAt, now)
	if err != nil {
		return fmt.Errorf("store hashed OAuth credentials: %w", err)
	}
	return nil
}

func (store *sqlTokenStore) RemoveByCode(ctx context.Context, code string) error {
	digest := credentialDigest(code)
	if digest == nil {
		return oautherrors.ErrInvalidAuthorizeCode
	}
	result, err := store.db.ExecContext(ctx, `DELETE FROM mcp_oauth_tokens WHERE code_digest = ?`, digest)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return oautherrors.ErrInvalidAuthorizeCode
	}
	return nil
}

func (store *sqlTokenStore) RemoveByAccess(ctx context.Context, access string) error {
	return store.revokeByDigest(ctx, "access_digest", access)
}

func (store *sqlTokenStore) RemoveByRefresh(ctx context.Context, refresh string) error {
	digest := credentialDigest(refresh)
	if digest == nil || store.db == nil {
		return oautherrors.ErrInvalidRefreshToken
	}
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin OAuth refresh rotation: %w", err)
	}
	defer tx.Rollback()

	var grantID string
	var revokedAt sql.NullInt64
	err = tx.QueryRowContext(ctx, `
		SELECT grant_id, revoked_at FROM mcp_oauth_tokens
		WHERE refresh_digest = ? AND expires_at > ?
		FOR UPDATE
	`, digest, time.Now().UTC().Unix()).Scan(&grantID, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return oautherrors.ErrInvalidRefreshToken
	}
	if err != nil {
		return fmt.Errorf("lock OAuth refresh credential: %w", err)
	}
	if revokedAt.Valid {
		// A second redemption, including a concurrent one, is evidence that the
		// refresh-token family may have been copied. Revoke its delegated grant.
		if _, err := tx.ExecContext(ctx, `
			UPDATE mcp_oauth_grants SET revoked_at = COALESCE(revoked_at, ?)
			WHERE id = ?
		`, time.Now().UTC().Unix(), grantID); err != nil {
			return fmt.Errorf("revoke replayed OAuth grant: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit OAuth refresh replay revocation: %w", err)
		}
		return oautherrors.ErrInvalidRefreshToken
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE mcp_oauth_tokens SET revoked_at = ?
		WHERE refresh_digest = ? AND revoked_at IS NULL
	`, time.Now().UTC().Unix(), digest); err != nil {
		return fmt.Errorf("consume OAuth refresh credential: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit OAuth refresh rotation: %w", err)
	}
	return nil
}

func (store *sqlTokenStore) revokeByDigest(ctx context.Context, column, value string) error {
	digest := credentialDigest(value)
	if digest == nil {
		return oautherrors.ErrInvalidAccessToken
	}
	// column is selected only from the fixed internal call sites above.
	query := `UPDATE mcp_oauth_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE ` + column + ` = ?`
	_, err := store.db.ExecContext(ctx, query, time.Now().UTC().Unix(), digest)
	return err
}

func (store *sqlTokenStore) GetByCode(ctx context.Context, code string) (oauth2.TokenInfo, error) {
	return store.get(ctx, "code_digest", code, oautherrors.ErrInvalidAuthorizeCode, "code")
}

func (store *sqlTokenStore) GetByAccess(ctx context.Context, access string) (oauth2.TokenInfo, error) {
	return store.get(ctx, "access_digest", access, oautherrors.ErrInvalidAccessToken, "access")
}

func (store *sqlTokenStore) GetByRefresh(ctx context.Context, refresh string) (oauth2.TokenInfo, error) {
	return store.get(ctx, "refresh_digest", refresh, oautherrors.ErrInvalidRefreshToken, "refresh")
}

func (store *sqlTokenStore) get(ctx context.Context, column, value string, invalid error, kind string) (oauth2.TokenInfo, error) {
	digest := credentialDigest(value)
	if digest == nil {
		return nil, invalid
	}
	query := `SELECT token_data, revoked_at, grant_id FROM mcp_oauth_tokens WHERE ` + column + ` = ? AND expires_at > ?`
	var data []byte
	var revokedAt sql.NullInt64
	var grantID sql.NullString
	err := store.db.QueryRowContext(ctx, query, digest, time.Now().UTC().Unix()).Scan(&data, &revokedAt, &grantID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, invalid
		}
		return nil, err
	}
	var record tokenRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, fmt.Errorf("decode OAuth token metadata: %w", err)
	}
	// Legacy credentials predate explicit resource metadata and retain their
	// original deployment's compatibility until their absolute grant expiry.
	if record.Resource != "" && record.Resource != store.resource {
		return nil, invalid
	}
	if revokedAt.Valid {
		if kind == "refresh" && grantID.Valid {
			if _, err := store.db.ExecContext(ctx, `
				UPDATE mcp_oauth_grants SET revoked_at = COALESCE(revoked_at, ?)
				WHERE id = ?
			`, time.Now().UTC().Unix(), grantID.String); err != nil {
				return nil, fmt.Errorf("revoke OAuth grant after refresh replay: %w", err)
			}
		}
		return nil, invalid
	}
	active, err := grantIsActive(ctx, store.db, grantID.String, record.UserID, record.ClientID)
	if err != nil {
		return nil, fmt.Errorf("check OAuth token grant: %w", err)
	}
	if !active {
		return nil, invalid
	}
	token := models.NewToken()
	token.SetClientID(record.ClientID)
	token.SetUserID(record.UserID)
	token.SetRedirectURI(record.RedirectURI)
	token.SetScope(record.Scope)
	token.SetCodeChallenge(record.CodeChallenge)
	token.SetCodeChallengeMethod(oauth2.CodeChallengeMethod(record.CodeChallengeMethod))
	token.SetCodeCreateAt(record.CodeCreateAt)
	token.SetCodeExpiresIn(record.CodeExpiresIn)
	token.SetAccessCreateAt(record.AccessCreateAt)
	token.SetAccessExpiresIn(record.AccessExpiresIn)
	token.SetRefreshCreateAt(record.RefreshCreateAt)
	token.SetRefreshExpiresIn(record.RefreshExpiresIn)
	token.SetExtension(record.Extension)
	switch kind {
	case "code":
		token.SetCode(value)
	case "access":
		token.SetAccess(value)
	case "refresh":
		token.SetRefresh(value)
	}
	return token, nil
}

func nullableDigest(digest []byte) any {
	if len(digest) == 0 {
		return nil
	}
	return digest
}

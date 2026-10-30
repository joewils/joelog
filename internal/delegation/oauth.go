package delegation

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"sort"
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
}

type grantContextKey struct{}
type userContextKey struct{}

// WithAuthorizedUser binds a web-authenticated user to the OAuth authorization
// request. The caller must enforce login, verified email, MFA, and CSRF.
func WithAuthorizedUser(ctx context.Context, userID, grantID string) context.Context {
	ctx = context.WithValue(ctx, userContextKey{}, userID)
	return context.WithValue(ctx, grantContextKey{}, grantID)
}

func NewOAuthServer(db *sql.DB, issuer, resource, clientID, clientName, redirectURI string) (*OAuthServer, error) {
	if db == nil {
		return nil, errors.New("OAuth database must not be nil")
	}
	if issuer == "" || resource == "" || clientID == "" || clientName == "" || redirectURI == "" {
		return nil, errors.New("OAuth issuer, resource, client, and redirect URI are required")
	}

	manager := manage.NewManager()
	manager.MapClientStorage(clientStore{client: &models.Client{
		ID: clientID, Domain: redirectURI, Public: true,
	}})
	store := &sqlTokenStore{db: db}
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
		if baseURI != redirectURI {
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
		client := r.FormValue("client_id")
		if client != clientID {
			return "", "", oautherrors.ErrInvalidClient
		}
		return client, "", nil
	}
	provider.ClientAuthorizedHandler = func(id string, grant oauth2.GrantType) (bool, error) {
		return id == clientID && (grant == oauth2.AuthorizationCode || grant == oauth2.Refreshing), nil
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
		return tgr.ClientID == clientID, nil
	}
	provider.RefreshingValidationHandler = func(ti oauth2.TokenInfo) (bool, error) {
		grantID := grantIDFromScope(ti.GetScope())
		if grantID == "" {
			return false, nil
		}
		return grantIsActive(context.Background(), db, grantID, ti.GetUserID(), ti.GetClientID())
	}
	provider.RefreshingScopeHandler = func(tgr *oauth2.TokenGenerateRequest, oldScope string) (bool, error) {
		if tgr.Scope == "" {
			return true, nil
		}
		return tgr.Scope == oldScope, nil
	}

	return &OAuthServer{
		db: db, provider: provider, manager: manager,
		clientID: clientID, clientName: clientName, redirect: redirectURI,
		resource: resource, issuer: issuer,
	}, nil
}

func (s *OAuthServer) ClientID() string    { return s.clientID }
func (s *OAuthServer) ClientName() string  { return s.clientName }
func (s *OAuthServer) RedirectURI() string { return s.redirect }
func (s *OAuthServer) Resource() string    { return s.resource }
func (s *OAuthServer) Issuer() string      { return s.issuer }

// ValidateAuthorizationRequest verifies all client-controlled authorization
// parameters before the consent screen renders them.
func (s *OAuthServer) ValidateAuthorizationRequest(r *http.Request) ([]string, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return nil, oautherrors.ErrInvalidRequest
	}
	req, err := s.provider.ValidationAuthorizeRequest(r)
	if err != nil {
		return nil, err
	}
	if req.ClientID != s.clientID || req.ResponseType != oauth2.Code ||
		req.RedirectURI != s.redirect || req.CodeChallengeMethod != oauth2.CodeChallengeS256 ||
		r.FormValue("resource") != s.resource || req.State == "" || len(req.State) > 1024 {
		return nil, oautherrors.ErrInvalidRequest
	}
	requested := strings.Fields(req.Scope)
	for _, scope := range requested {
		if !isSupportedScope(scope) {
			return nil, oautherrors.ErrInvalidScope
		}
	}
	return requested, nil
}

// CreateGrant persists the user's explicit consent before issuing an
// authorization code. The returned scope set is server-generated.
func (s *OAuthServer) CreateGrant(ctx context.Context, userID string, scopes, organizationIDs []string) (Grant, error) {
	if userID == "" {
		return Grant{}, errors.New("authenticated user is required")
	}
	scopes = canonicalSet(scopes)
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
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO mcp_oauth_grants
		    (id, user_id, client_id, client_name, scopes, organization_ids, created_at, expires_at)
		SELECT ?, u.id, ?, ?, ?, ?, ?, ?
		FROM users u
		WHERE u.id = ? AND u.status = 'active' AND u.email_verified_at IS NOT NULL
	`, id.String(), s.clientID, s.clientName, strings.Join(scopes, " "), encodedOrganizations,
		now.Unix(), expires.Unix(), userID)
	if err != nil {
		return Grant{}, fmt.Errorf("create OAuth grant: %w", err)
	}
	return Grant{
		ID: id.String(), UserID: userID, ClientID: s.clientID, ClientName: s.clientName,
		Scopes: scopes, OrganizationIDs: organizationIDs, CreatedAt: now, ExpiresAt: expires,
	}, nil
}

// Authorize issues the authorization code only after the web layer has
// authenticated and verified the user, checked CSRF, and persisted consent.
func (s *OAuthServer) Authorize(w http.ResponseWriter, r *http.Request, userID, grantID string) error {
	if _, err := s.ValidateAuthorizationRequest(r); err != nil {
		return err
	}
	grant, err := loadActiveGrant(r.Context(), s.db, grantID)
	if err != nil || grant.UserID != userID || grant.ClientID != s.clientID {
		return oautherrors.ErrAccessDenied
	}
	ctx := WithAuthorizedUser(r.Context(), userID, grantID)
	writer := authorizationResponseWriter{ResponseWriter: w, issuer: s.issuer, redirectURI: s.redirect, seeOther: r.Method == http.MethodPost}
	if err := s.provider.HandleAuthorizeRequest(&writer, r.WithContext(ctx)); err != nil {
		return err
	}
	if writer.invalidRedirect {
		return errors.New("OAuth library returned an unexpected authorization redirect")
	}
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
			!strings.EqualFold(location.Host, redirect.Host) || location.Path != redirect.Path {
			writer.invalidRedirect = true
			return
		}
		query := location.Query()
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
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil
	}
	mediaType, _, mediaTypeErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.URL.RawQuery != "" || mediaTypeErr != nil || !strings.EqualFold(mediaType, "application/x-www-form-urlencoded") {
		http.Error(w, "invalid token request", http.StatusBadRequest)
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid token request", http.StatusBadRequest)
		return nil
	}
	if r.FormValue("resource") != s.resource {
		http.Error(w, "invalid resource", http.StatusBadRequest)
		return nil
	}
	if r.FormValue("grant_type") == string(oauth2.Refreshing) {
		refresh := r.FormValue("refresh_token")
		if grantID := s.revokedRefreshGrantID(r.Context(), refresh); grantID != "" {
			// A previously rotated refresh token was replayed. Revoke the whole
			// delegated grant rather than allowing a stolen token family to live.
			_, _ = s.db.ExecContext(r.Context(), `
				UPDATE mcp_oauth_grants SET revoked_at = COALESCE(revoked_at, ?)
				WHERE id = ?
			`, time.Now().UTC().Unix(), grantID)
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
	_ = s.touchGrant(ctx, grant.ID)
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
		SELECT id, user_id, client_id, client_name, scopes, organization_ids,
		       created_at, expires_at, revoked_at
		FROM mcp_oauth_grants WHERE user_id = ?
		ORDER BY created_at DESC, id DESC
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
			&organizationJSON, &createdAt, &expiresAt, &grant.RevokedAt,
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
		UPDATE mcp_oauth_grants SET last_used_at = ?
		WHERE id = ? AND revoked_at IS NULL AND expires_at > ?
	`, time.Now().UTC().Unix(), id, time.Now().UTC().Unix())
	return err
}

func (s *OAuthServer) revokedRefreshGrantID(ctx context.Context, refresh string) string {
	digest := credentialDigest(refresh)
	if len(digest) == 0 {
		return ""
	}
	var grantID sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT grant_id FROM mcp_oauth_tokens
		WHERE refresh_digest = ? AND revoked_at IS NOT NULL
		LIMIT 1
	`, digest).Scan(&grantID)
	if err != nil || !grantID.Valid {
		return ""
	}
	return grantID.String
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

type clientStore struct{ client *models.Client }

func (store clientStore) GetByID(_ context.Context, id string) (oauth2.ClientInfo, error) {
	if store.client == nil || id != store.client.ID {
		return nil, oautherrors.ErrInvalidClient
	}
	return store.client, nil
}

type tokenRecord struct {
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

type sqlTokenStore struct{ db *sql.DB }

func (store *sqlTokenStore) Create(ctx context.Context, info oauth2.TokenInfo) error {
	if info == nil || store.db == nil {
		return errors.New("invalid OAuth token information")
	}
	record := tokenRecord{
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
	var record tokenRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, fmt.Errorf("decode OAuth token metadata: %w", err)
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

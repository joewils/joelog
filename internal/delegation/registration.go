package delegation

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"
)

type registrationRequest struct {
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
}

var (
	errRegistrationRateLimit = errors.New("global registration rate exceeded")
	errRegistrationCapacity  = errors.New("registration storage capacity reached")
)

func writeOAuthError(w http.ResponseWriter, code, description string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": description})
}

func (s *OAuthServer) RegistrationHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.options.DCREnabled {
			http.NotFound(w, r)
			return
		}
		if !s.dcrGuard.Allow(PeerIdentity(r)) {
			w.Header().Set("Retry-After", "60")
			writeOAuthError(w, "temporarily_unavailable", "Registration rate limit exceeded.", http.StatusTooManyRequests)
			return
		}
		select {
		case s.dcrGuard.inFlight <- struct{}{}:
			defer func() { <-s.dcrGuard.inFlight }()
		default:
			w.Header().Set("Retry-After", "1")
			writeOAuthError(w, "temporarily_unavailable", "Registration concurrency limit reached.", http.StatusTooManyRequests)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		s.registerClient(w, r.WithContext(ctx))
	})
}

func (s *OAuthServer) registerClient(w http.ResponseWriter, r *http.Request) {
	if !s.options.DCREnabled {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, "invalid_request", "POST is required.", http.StatusMethodNotAllowed)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || r.URL.RawQuery != "" {
		writeOAuthError(w, "invalid_client_metadata", "A JSON request body without query parameters is required.", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	// Decode through a map to reject duplicate top-level security metadata.
	var fields map[string]json.RawMessage
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		writeOAuthError(w, "invalid_client_metadata", "A bounded JSON object is required.", http.StatusBadRequest)
		return
	}
	fields = make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			writeOAuthError(w, "invalid_client_metadata", "Malformed registration metadata.", http.StatusBadRequest)
			return
		}
		key, ok := token.(string)
		if !ok {
			writeOAuthError(w, "invalid_client_metadata", "Malformed registration metadata.", http.StatusBadRequest)
			return
		}
		if _, exists := fields[key]; exists {
			writeOAuthError(w, "invalid_client_metadata", "Duplicate metadata is not supported.", http.StatusBadRequest)
			return
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil || string(value) == "null" {
			writeOAuthError(w, "invalid_client_metadata", "Malformed or null metadata.", http.StatusBadRequest)
			return
		}
		fields[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		writeOAuthError(w, "invalid_client_metadata", "Malformed or oversized metadata.", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		writeOAuthError(w, "invalid_client_metadata", "Only one bounded JSON object is permitted.", http.StatusBadRequest)
		return
	}
	data, err := json.Marshal(fields)
	if err != nil {
		writeOAuthError(w, "server_error", "Unable to process registration metadata.", http.StatusInternalServerError)
		return
	}
	var metadata registrationRequest
	if err := json.Unmarshal(data, &metadata); err != nil {
		writeOAuthError(w, "invalid_client_metadata", "Registration metadata has invalid types.", http.StatusBadRequest)
		return
	}
	for _, field := range []string{"client_id", "client_secret", "software_statement"} {
		if _, exists := fields[field]; exists {
			writeOAuthError(w, "invalid_client_metadata", "Client-supplied credentials and software statements are not supported.", http.StatusBadRequest)
			return
		}
	}
	if metadata.TokenEndpointAuthMethod != "none" {
		writeOAuthError(w, "invalid_client_metadata", "Only explicit token_endpoint_auth_method none with PKCE S256 is supported.", http.StatusBadRequest)
		return
	}
	if _, supplied := fields["client_name"]; !supplied {
		metadata.ClientName = "Remote MCP client"
	}
	if !validClientName(metadata.ClientName) || len(metadata.RedirectURIs) < 1 || len(metadata.RedirectURIs) > 8 {
		writeOAuthError(w, "invalid_client_metadata", "Use a client name of at most 160 characters and 1-8 callback URIs.", http.StatusBadRequest)
		return
	}
	for _, redirect := range metadata.RedirectURIs {
		if !approvedDCRCallback(redirect) {
			writeOAuthError(w, "invalid_redirect_uri", "Callback URI does not match an enabled provider profile.", http.StatusBadRequest)
			return
		}
	}
	for _, grant := range metadata.GrantTypes {
		if grant != "authorization_code" && grant != "refresh_token" {
			writeOAuthError(w, "invalid_client_metadata", "Only authorization_code and refresh_token grants are supported.", http.StatusBadRequest)
			return
		}
	}
	if len(metadata.GrantTypes) > 0 && !slices.Contains(metadata.GrantTypes, "authorization_code") {
		writeOAuthError(w, "invalid_client_metadata", "The authorization_code grant is required.", http.StatusBadRequest)
		return
	}
	for _, response := range metadata.ResponseTypes {
		if response != "code" {
			writeOAuthError(w, "invalid_client_metadata", "Only code responses are supported.", http.StatusBadRequest)
			return
		}
	}
	scopes := canonicalSet(strings.Fields(metadata.Scope))
	if _, supplied := fields["scope"]; !supplied {
		scopes = canonicalSet(SupportedScopes)
	}
	if len(scopes) == 0 {
		writeOAuthError(w, "invalid_client_metadata", "At least one supported scope is required.", http.StatusBadRequest)
		return
	}
	for _, scope := range scopes {
		if !isSupportedScope(scope) {
			writeOAuthError(w, "invalid_client_metadata", "Registration requested an unsupported scope.", http.StatusBadRequest)
			return
		}
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		writeOAuthError(w, "server_error", "Unable to generate a client ID.", http.StatusServiceUnavailable)
		return
	}
	client := Client{
		ID: "mcp_" + base64.RawURLEncoding.EncodeToString(random[:]), Name: metadata.ClientName,
		RedirectURIs: canonicalSet(metadata.RedirectURIs), Scopes: scopes, Source: "dcr",
		AuthMethod: "none", CreatedAt: time.Now().UTC().Unix(),
	}
	err = s.persistRegistration(r.Context(), client)
	if errors.Is(err, errRegistrationRateLimit) || errors.Is(err, errRegistrationCapacity) {
		w.Header().Set("Retry-After", "60")
		description := "Global registration rate limit exceeded."
		if errors.Is(err, errRegistrationCapacity) {
			description = "Registration capacity reached; contact the JoeLog operator."
		}
		writeOAuthError(w, "temporarily_unavailable", description, http.StatusTooManyRequests)
		return
	}
	if err != nil {
		writeOAuthError(w, "server_error", "Client registration storage is unavailable.", http.StatusServiceUnavailable)
		// Metadata and request bodies may contain credentials; log only the operation.
		slog.ErrorContext(r.Context(), "OAuth registration storage failed", "error_type", fmt.Sprintf("%T", err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"client_id": client.ID, "client_id_issued_at": client.CreatedAt,
		"client_name": client.Name, "redirect_uris": client.RedirectURIs,
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"}, "scope": strings.Join(client.Scopes, " "),
	})
}

func (s *OAuthServer) persistRegistration(ctx context.Context, client Client) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var start int64
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT window_start, registrations FROM mcp_oauth_registration_budget WHERE singleton_id = 1 FOR UPDATE`).Scan(&start, &count); err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	if now-start >= 60 {
		start, count = now, 0
	}
	if count >= s.options.DCRGlobalPerMinute {
		return errRegistrationRateLimit
	}
	var clients int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_oauth_clients WHERE source = 'dcr'`).Scan(&clients); err != nil {
		return err
	}
	if clients >= s.options.DCRMaxClients {
		return errRegistrationCapacity
	}
	redirects, err := json.Marshal(client.RedirectURIs)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO mcp_oauth_clients (client_id, client_name, redirect_uris, scopes, source, token_endpoint_auth_method, created_at)
		VALUES (?, ?, ?, ?, 'dcr', 'none', ?)
	`, client.ID, client.Name, redirects, strings.Join(client.Scopes, " "), client.CreatedAt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE mcp_oauth_registration_budget SET window_start = ?, registrations = ? WHERE singleton_id = 1`, start, count+1); err != nil {
		return err
	}
	return tx.Commit()
}

// HandleRevocation revokes the whole consent grant, but only for a token owned
// by the authenticated client. Unknown and foreign credentials have identical responses.
func (s *OAuthServer) HandleRevocation(w http.ResponseWriter, r *http.Request) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || err != nil || mediaType != "application/x-www-form-urlencoded" {
		writeOAuthError(w, "invalid_request", "A POST form body without query parameters is required.", http.StatusBadRequest)
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, "invalid_request", "Invalid revocation request.", http.StatusBadRequest)
		return nil
	}
	for _, values := range r.PostForm {
		if len(values) != 1 {
			writeOAuthError(w, "invalid_request", "Duplicate parameters are not supported.", http.StatusBadRequest)
			return nil
		}
	}
	clientID, _, err := s.provider.ClientInfoHandler(r)
	if err != nil {
		writeOAuthError(w, "invalid_client", "An enabled public client using authentication method none is required.", http.StatusUnauthorized)
		return nil
	}
	token := r.PostFormValue("token")
	if token == "" || len(token) > 4096 {
		writeOAuthError(w, "invalid_request", "A bounded token is required.", http.StatusBadRequest)
		return nil
	}
	hint := r.PostFormValue("token_type_hint")
	if hint != "" && hint != "access_token" && hint != "refresh_token" {
		writeOAuthError(w, "unsupported_token_type", "Only access and refresh tokens are supported.", http.StatusBadRequest)
		return nil
	}
	_, err = s.db.ExecContext(r.Context(), `
		UPDATE mcp_oauth_grants g
		JOIN mcp_oauth_tokens t ON t.grant_id = g.id
		SET g.revoked_at = COALESCE(g.revoked_at, ?)
		WHERE g.client_id = ? AND (t.access_digest = ? OR t.refresh_digest = ?)
		AND (JSON_EXTRACT(t.token_data, '$.resource') IS NULL OR JSON_UNQUOTE(JSON_EXTRACT(t.token_data, '$.resource')) = ?)
	`, time.Now().UTC().Unix(), clientID, credentialDigest(token), credentialDigest(token), s.resource)
	if err != nil {
		return fmt.Errorf("revoke client-owned OAuth grant: %w", err)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	return nil
}

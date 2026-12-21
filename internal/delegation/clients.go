package delegation

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	oauth2 "github.com/go-oauth2/oauth2/v4"
	oautherrors "github.com/go-oauth2/oauth2/v4/errors"
	"github.com/go-oauth2/oauth2/v4/models"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

type Client struct {
	ID           string
	Name         string
	RedirectURIs []string
	Scopes       []string
	Source       string
	AuthMethod   string
	CreatedAt    int64
	LastUsedAt   sql.NullInt64
	DisabledAt   sql.NullInt64
}

func validClientID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}

func validClientName(name string) bool {
	return utf8.ValidString(name) && strings.TrimSpace(name) != "" && utf8.RuneCountInString(name) <= 160 &&
		!strings.ContainsFunc(name, unicode.IsControl)
}

// ParseCallback applies shared syntax rules; static registrations are explicitly
// operator-trusted, while DCR additionally requires an approved callback profile.
func ParseCallback(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\\#") {
		return nil, errors.New("invalid callback URI")
	}
	for _, c := range raw {
		if c < 33 || c > 126 {
			return nil, errors.New("callback URI must use printable ASCII without spaces")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" ||
		(u.Scheme != "https" && u.Scheme != "http") || u.Fragment != "" ||
		strings.Contains(u.EscapedPath(), "%") || strings.Contains(u.Path, "//") ||
		(u.Path != "" && path.Clean(u.Path) != u.Path) {
		return nil, errors.New("invalid callback URI")
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid callback port")
		}
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errors.New("invalid callback query")
	}
	for _, key := range []string{"code", "state", "iss", "error", "error_description", "error_uri"} {
		if query.Has(key) {
			return nil, errors.New("callback query contains an OAuth response parameter")
		}
	}
	return u, nil
}

func approvedDCRCallback(raw string) bool {
	u, err := ParseCallback(raw)
	if err != nil {
		return false
	}
	if loopbackCallback(u) {
		// RFC 8252 §7.3: a portless loopback registration means any port.
		// DCR loopback clients already receive port fallback, so this grants
		// no additional callback destinations. VS Code registers this form.
		return true
	}
	if u.Scheme != "https" || u.Port() != "" || u.Host != strings.ToLower(u.Host) {
		return false
	}
	switch u.Host {
	case "vscode.dev", "insiders.vscode.dev":
		return u.Path == "/redirect"
	case "claude.ai":
		return u.Path == "/api/mcp/auth_callback"
	case "chatgpt.com":
		return u.Path == "/connector_platform_oauth_redirect" || callbackSegment(u.Path, "/connector/oauth/")
	case "oauth-redirect.googleusercontent.com":
		return callbackSegment(u.Path, "/r/") || callbackSegment(u.Path, "/a/")
	default:
		return false
	}
}

func callbackSegment(value, prefix string) bool {
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	segment := strings.TrimPrefix(value, prefix)
	if segment == "" || len(segment) > 512 {
		return false
	}
	for _, c := range segment {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return segment != "." && segment != ".."
}

func loopbackCallback(u *url.URL) bool {
	return u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
}

func matchesCallback(registered, actual string, allowPortVariation bool) bool {
	if registered == actual {
		return true
	}
	if !allowPortVariation {
		return false
	}
	base, err := ParseCallback(registered)
	target, targetErr := ParseCallback(actual)
	return err == nil && targetErr == nil && loopbackCallback(base) && loopbackCallback(target) &&
		target.Port() != "" && base.Hostname() == target.Hostname() &&
		base.Path == target.Path && base.RawQuery == target.RawQuery && base.ForceQuery == target.ForceQuery
}

func (c Client) AllowsRedirect(raw string) bool {
	for _, registered := range c.RedirectURIs {
		if matchesCallback(registered, raw, c.Source == "dcr") {
			return true
		}
	}
	return false
}

func (c Client) AllowsScopes(scopes []string) bool {
	for _, scope := range scopes {
		if !isSupportedScope(scope) || !slices.Contains(c.Scopes, scope) {
			return false
		}
	}
	return true
}

func LoadClient(ctx context.Context, db *sql.DB, id string) (Client, error) {
	if !validClientID(id) {
		return Client{}, oautherrors.ErrInvalidClient
	}
	var client Client
	var redirects []byte
	var scopes string
	err := platformdb.Executor(ctx, db).QueryRowContext(ctx, `
		SELECT client_id, client_name, redirect_uris, scopes, source,
		       token_endpoint_auth_method, created_at, last_used_at, disabled_at
		FROM mcp_oauth_clients WHERE client_id = ?
	`, id).Scan(&client.ID, &client.Name, &redirects, &scopes, &client.Source,
		&client.AuthMethod, &client.CreatedAt, &client.LastUsedAt, &client.DisabledAt)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			slog.ErrorContext(ctx, "load registered OAuth client", "error_type", fmt.Sprintf("%T", err))
		}
		return Client{}, err
	}
	if err := json.Unmarshal(redirects, &client.RedirectURIs); err != nil {
		slog.ErrorContext(ctx, "decode registered OAuth callbacks", "error_type", fmt.Sprintf("%T", err))
		return Client{}, fmt.Errorf("decode registered OAuth callbacks: %w", err)
	}
	client.Scopes = strings.Fields(scopes)
	return client, nil
}

// ImportLegacyClient must run explicitly under the administration identity.
// Existing credentials keep their exact client ID; configuration cannot change
// an existing registration or re-enable a disabled one.
func ImportLegacyClient(ctx context.Context, db *sql.DB, id, name, redirect string) error {
	if !validClientID(id) || !validClientName(name) {
		return errors.New("invalid legacy OAuth client ID or name")
	}
	if _, err := ParseCallback(redirect); err != nil {
		return err
	}
	return platformdb.WithTransaction(ctx, db, func(ctx context.Context, tx *sql.Tx) error {
		var singleton int
		if err := tx.QueryRowContext(ctx, `SELECT singleton_id FROM mcp_oauth_registration_budget WHERE singleton_id = 1 FOR UPDATE`).Scan(&singleton); err != nil {
			return fmt.Errorf("lock OAuth registry: %w", err)
		}
		client, err := LoadClient(ctx, db, id)
		if err == nil {
			if client.Source != "legacy" || client.Name != name || !slices.Equal(client.RedirectURIs, []string{redirect}) {
				return errors.New("legacy OAuth configuration conflicts with the persistent registration")
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("look up legacy OAuth client: %w", err)
		}
		redirects, err := json.Marshal([]string{redirect})
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO mcp_oauth_clients
				(client_id, client_name, redirect_uris, scopes, source, token_endpoint_auth_method, created_at)
			VALUES (?, ?, ?, ?, 'legacy', 'none', ?)
		`, id, name, redirects, strings.Join(canonicalSet(SupportedScopes), " "), time.Now().UTC().Unix())
		return err
	})
}

type clientStore struct{ db *sql.DB }

func (store clientStore) GetByID(ctx context.Context, id string) (oauth2.ClientInfo, error) {
	client, err := LoadClient(ctx, store.db, id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && client.DisabledAt.Valid {
		return nil, oautherrors.ErrInvalidClient
	}
	if err != nil {
		return nil, err
	}
	// The library's URI validator receives this serialized allowlist. It still
	// binds the exact requested redirect to the authorization code itself.
	domain, err := json.Marshal(client)
	if err != nil {
		return nil, err
	}
	return &models.Client{ID: client.ID, Domain: string(domain), Public: true}, nil
}

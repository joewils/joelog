package administration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
)

type Session struct {
	Token     string
	ExpiresAt time.Time
	UserID    string
}

type Principal struct {
	Actor                   Actor
	Email                   string
	DisplayName             string
	RecentlyAuthenticatedAt time.Time
}

func (principal Principal) HasRecentAuthentication(now time.Time) bool {
	return !principal.RecentlyAuthenticatedAt.Before(now.UTC().Add(-recentAuthTTL))
}

func (service *Service) StartSession(ctx context.Context, email, password, code, audienceHost string) (Session, error) {
	audienceHost, err := normalizeAudienceHost(audienceHost)
	if err != nil {
		return Session{}, ErrInvalidSession
	}
	user, err := service.auth.AuthenticateWithMFA(ctx, email, password, code)
	if err != nil {
		return Session{}, ErrInvalidSession
	}
	enabled, err := service.auth.MFAEnabled(ctx, user.ID)
	if err != nil || !enabled || !user.EmailVerifiedAt.Valid {
		return Session{}, ErrInvalidSession
	}
	var role Role
	err = service.db.QueryRowContext(ctx, `
		SELECT grants.role
		FROM platform_admin_grants grants
		JOIN users ON users.id = grants.user_id
		WHERE grants.user_id = ? AND grants.revoked_at IS NULL AND users.status = 'active'
	`, user.ID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrInvalidSession
	}
	if err != nil || role != RoleSuperuser {
		return Session{}, ErrInvalidSession
	}
	rawToken := make([]byte, 32)
	if _, err := io.ReadFull(service.random, rawToken); err != nil {
		return Session{}, fmt.Errorf("generate platform administration session: %w", err)
	}
	digest := sha256.Sum256(rawToken)
	sessionID, err := uuid.NewV7()
	if err != nil {
		return Session{}, fmt.Errorf("generate platform administration session ID: %w", err)
	}
	now := service.now().UTC()
	expiresAt := now.Add(adminSessionTTL)
	if _, err := service.db.ExecContext(ctx, `
		INSERT INTO platform_admin_sessions (
			id, user_id, token_digest, audience_host, issued_at, last_seen_at,
			recently_authenticated_at, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, sessionID.String(), user.ID, digest[:], audienceHost, now.Unix(), now.Unix(), now.Unix(), expiresAt.Unix()); err != nil {
		return Session{}, fmt.Errorf("create platform administration session: %w", err)
	}
	return Session{Token: base64.RawURLEncoding.EncodeToString(rawToken), ExpiresAt: expiresAt, UserID: user.ID}, nil
}

func (service *Service) AuthenticateSession(ctx context.Context, token, audienceHost string) (Principal, error) {
	digest, err := adminSessionDigest(token)
	if err != nil {
		return Principal{}, ErrInvalidSession
	}
	audienceHost, err = normalizeAudienceHost(audienceHost)
	if err != nil {
		return Principal{}, ErrInvalidSession
	}
	now := service.now().UTC()
	var principal Principal
	var recentlyAuthenticatedAt int64
	err = service.db.QueryRowContext(ctx, `
		SELECT users.id, users.email, users.display_name, grants.role, sessions.recently_authenticated_at
		FROM platform_admin_sessions sessions
		JOIN users ON users.id = sessions.user_id
		JOIN platform_admin_grants grants ON grants.user_id = users.id AND grants.revoked_at IS NULL
		WHERE sessions.token_digest = ?
		  AND sessions.audience_host = ?
		  AND sessions.revoked_at IS NULL
		  AND sessions.expires_at > ?
		  AND sessions.last_seen_at > ?
		  AND users.status = 'active'
		  AND users.email_verified_at IS NOT NULL
		  AND EXISTS (SELECT 1 FROM mfa_methods WHERE user_id = users.id AND confirmed_at IS NOT NULL)
	`, digest, audienceHost, now.Unix(), now.Add(-adminSessionIdleTTL).Unix()).Scan(
		&principal.Actor.UserID, &principal.Email, &principal.DisplayName, &principal.Actor.Role,
		&recentlyAuthenticatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Principal{}, ErrInvalidSession
	}
	if err != nil {
		return Principal{}, fmt.Errorf("authenticate platform administration session: %w", err)
	}
	if !principal.Actor.Can(CapabilityDashboardRead) {
		return Principal{}, ErrInvalidSession
	}
	principal.RecentlyAuthenticatedAt = time.Unix(recentlyAuthenticatedAt, 0).UTC()
	if _, err := service.db.ExecContext(ctx, `
		UPDATE platform_admin_sessions SET last_seen_at = ?
		WHERE token_digest = ? AND revoked_at IS NULL AND last_seen_at < ?
	`, now.Unix(), digest, now.Add(-time.Minute).Unix()); err != nil {
		return Principal{}, fmt.Errorf("refresh platform administration session: %w", err)
	}
	return principal, nil
}

func (service *Service) Reauthenticate(ctx context.Context, token, audienceHost, password, code string) error {
	principal, err := service.AuthenticateSession(ctx, token, audienceHost)
	if err != nil {
		return ErrInvalidSession
	}
	user, err := service.auth.AuthenticateWithMFA(ctx, principal.Email, password, code)
	if err != nil || user.ID != principal.Actor.UserID {
		return ErrInvalidSession
	}
	enabled, err := service.auth.MFAEnabled(ctx, user.ID)
	if err != nil || !enabled {
		return ErrInvalidSession
	}
	digest, err := adminSessionDigest(token)
	if err != nil {
		return ErrInvalidSession
	}
	result, err := service.db.ExecContext(ctx, `
		UPDATE platform_admin_sessions SET recently_authenticated_at = ?
		WHERE token_digest = ? AND revoked_at IS NULL
	`, service.now().UTC().Unix(), digest)
	if err != nil {
		return fmt.Errorf("refresh platform administration authentication: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return ErrInvalidSession
	}
	return nil
}

func (service *Service) RevokeSession(ctx context.Context, token string) error {
	digest, err := adminSessionDigest(token)
	if err != nil {
		return ErrInvalidSession
	}
	if _, err := service.db.ExecContext(ctx, `
		UPDATE platform_admin_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE token_digest = ?
	`, service.now().UTC().Unix(), digest); err != nil {
		return fmt.Errorf("revoke platform administration session: %w", err)
	}
	return nil
}

func requireRecent(principal Principal, now time.Time) error {
	if !principal.HasRecentAuthentication(now) {
		return ErrRecentAuthRequired
	}
	return nil
}

func (service *Service) RequireRecentAuthentication(principal Principal) error {
	return requireRecent(principal, service.now())
}

func adminSessionDigest(token string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return nil, ErrInvalidSession
	}
	digest := sha256.Sum256(raw)
	return digest[:], nil
}

func normalizeAudienceHost(value string) (string, error) {
	value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if value == "" || len(value) > 253 || strings.ContainsAny(value, "/:@") {
		return "", errors.New("admin session audience must be a hostname")
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("admin session audience must be a hostname")
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return "", errors.New("admin session audience must be a hostname")
			}
		}
	}
	return value, nil
}

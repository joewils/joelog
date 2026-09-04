package administration

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/identity"
)

const (
	adminSessionIdleTTL = 30 * time.Minute
	adminSessionTTL     = 8 * time.Hour
	recentAuthTTL       = 5 * time.Minute
)

type TenantProvisioner interface {
	ProvisionTenant(context.Context, string) error
}

type Service struct {
	db          *sql.DB
	auth        *identity.AuthService
	provisioner TenantProvisioner
	random      io.Reader
	now         func() time.Time
}

func NewService(db *sql.DB, auth *identity.AuthService, provisioner TenantProvisioner) (*Service, error) {
	if db == nil || auth == nil {
		return nil, errors.New("administration database and authentication service are required")
	}
	return &Service{db: db, auth: auth, provisioner: provisioner, random: rand.Reader, now: time.Now}, nil
}

type Grant struct {
	ID           string
	UserID       string
	Email        string
	DisplayName  string
	Role         Role
	GrantReason  string
	GrantedAt    string
	RevokedAt    sql.NullString
	RevokeReason sql.NullString
	Version      int64
}

func (service *Service) GrantSuperuser(ctx context.Context, userID, actorUserID, reason, requestID string) (Grant, error) {
	if err := validateID(userID); err != nil {
		return Grant{}, err
	}
	if actorUserID != "" {
		if err := validateID(actorUserID); err != nil {
			return Grant{}, err
		}
		if actorUserID == userID {
			return Grant{}, errors.New("a super user cannot grant their own access")
		}
	}
	reason, err := normalizeReason(reason)
	if err != nil {
		return Grant{}, err
	}
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Grant{}, fmt.Errorf("begin super-user grant: %w", err)
	}
	defer tx.Rollback()
	var grant Grant
	err = tx.QueryRowContext(ctx, `
		SELECT id, email, display_name FROM users WHERE id = ? AND status = 'active' FOR UPDATE
	`, userID).Scan(&grant.UserID, &grant.Email, &grant.DisplayName)
	if errors.Is(err, sql.ErrNoRows) {
		return Grant{}, ErrNotFound
	}
	if err != nil {
		return Grant{}, fmt.Errorf("load super-user target: %w", err)
	}
	var existing int
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM platform_admin_grants WHERE user_id = ? AND revoked_at IS NULL)
	`, userID).Scan(&existing); err != nil {
		return Grant{}, fmt.Errorf("check existing super-user grant: %w", err)
	}
	if existing == 1 {
		return Grant{}, ErrConflict
	}
	grantID, err := uuid.NewV7()
	if err != nil {
		return Grant{}, fmt.Errorf("generate super-user grant ID: %w", err)
	}
	grant.ID = grantID.String()
	grant.UserID = userID
	grant.Role = RoleSuperuser
	grant.GrantReason = reason
	grant.GrantedAt = formatTime(service.now())
	grant.Version = 1
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO platform_admin_grants (
			id, user_id, role, grant_reason, granted_by_user_id, granted_at
		) VALUES (?, ?, ?, ?, NULLIF(?, ''), ?)
	`, grant.ID, userID, grant.Role, reason, actorUserID, grant.GrantedAt); err != nil {
		return Grant{}, fmt.Errorf("insert super-user grant: %w", err)
	}
	if err := appendAudit(ctx, tx, auditEntry{
		ActorUserID: actorUserID, Action: "platform.superuser.granted", SubjectType: "user",
		SubjectID: userID, Reason: reason, RequestID: requestID, Payload: map[string]any{"role": grant.Role},
		OccurredAt: service.now(),
	}); err != nil {
		return Grant{}, err
	}
	if err := tx.Commit(); err != nil {
		return Grant{}, fmt.Errorf("commit super-user grant: %w", err)
	}
	return grant, nil
}

func (service *Service) RevokeSuperuser(ctx context.Context, userID, actorUserID, reason, requestID string) error {
	if err := validateID(userID); err != nil {
		return err
	}
	if actorUserID != "" {
		if err := validateID(actorUserID); err != nil {
			return err
		}
		if actorUserID == userID {
			return errors.New("a super user cannot revoke their own access")
		}
	}
	reason, err := normalizeReason(reason)
	if err != nil {
		return err
	}
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin super-user revocation: %w", err)
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `
		SELECT id, user_id FROM platform_admin_grants WHERE revoked_at IS NULL FOR UPDATE
	`)
	if err != nil {
		return fmt.Errorf("lock active super-user grants: %w", err)
	}
	var grantID string
	count := 0
	for rows.Next() {
		var id, activeUserID string
		if err := rows.Scan(&id, &activeUserID); err != nil {
			rows.Close()
			return fmt.Errorf("scan active super-user grant: %w", err)
		}
		count++
		if activeUserID == userID {
			grantID = id
		}
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close active super-user grants: %w", err)
	}
	if grantID == "" {
		return ErrNotFound
	}
	if count <= 1 {
		return errors.New("cannot revoke the last active super user")
	}
	now := service.now().UTC()
	if _, err := tx.ExecContext(ctx, `
		UPDATE platform_admin_grants
		SET revoked_at = ?, revoked_by_user_id = NULLIF(?, ''), revoke_reason = ?,
		    active_marker = NULL, version = version + 1
		WHERE id = ? AND revoked_at IS NULL
	`, formatTime(now), actorUserID, reason, grantID); err != nil {
		return fmt.Errorf("revoke super-user grant: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE platform_admin_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?
	`, now.Unix(), userID); err != nil {
		return fmt.Errorf("revoke super-user sessions: %w", err)
	}
	if err := appendAudit(ctx, tx, auditEntry{
		ActorUserID: actorUserID, Action: "platform.superuser.revoked", SubjectType: "user",
		SubjectID: userID, Reason: reason, RequestID: requestID, Payload: map[string]any{}, OccurredAt: now,
	}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit super-user revocation: %w", err)
	}
	return nil
}

func (service *Service) ListGrants(ctx context.Context) ([]Grant, error) {
	rows, err := service.db.QueryContext(ctx, `
		SELECT grants.id, grants.user_id, users.email, users.display_name, grants.role,
		       grants.grant_reason, grants.granted_at, grants.revoked_at, grants.revoke_reason, grants.version
		FROM platform_admin_grants grants
		JOIN users ON users.id = grants.user_id
		ORDER BY grants.granted_at DESC, grants.id DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("list super-user grants: %w", err)
	}
	defer rows.Close()
	var grants []Grant
	for rows.Next() {
		var grant Grant
		if err := rows.Scan(&grant.ID, &grant.UserID, &grant.Email, &grant.DisplayName, &grant.Role,
			&grant.GrantReason, &grant.GrantedAt, &grant.RevokedAt, &grant.RevokeReason, &grant.Version); err != nil {
			return nil, fmt.Errorf("scan super-user grant: %w", err)
		}
		grants = append(grants, grant)
	}
	return grants, rows.Err()
}

func validateID(value string) error {
	parsed, err := uuid.Parse(value)
	if err != nil || parsed.String() != value {
		return errors.New("ID must be a canonical UUID")
	}
	return nil
}

func normalizeReason(value string) (string, error) {
	value = strings.TrimSpace(value)
	if len(value) < 1 || len(value) > 500 {
		return "", errors.New("reason must be between 1 and 500 characters")
	}
	return value, nil
}

func formatTime(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000Z")
}

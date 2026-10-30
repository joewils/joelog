package administration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/joewils/joeffl/internal/auditlog"
)

type SuspendUserInput struct {
	UserID          string
	ExpectedVersion int64
	Reason          string
	RequestID       string
}

type SuspendOrganizationInput struct {
	OrganizationID  string
	ExpectedVersion int64
	Reason          string
	RevokeSessions  bool
	RequestID       string
}

func (service *Service) SuspendUser(ctx context.Context, actor Actor, input SuspendUserInput) error {
	if err := service.authorize(ctx, actor, CapabilityUsersSuspend); err != nil {
		return err
	}
	if actor.UserID == input.UserID {
		return errors.New("a super user cannot suspend their own account")
	}
	return service.changeUserStatus(ctx, actor, input, "active", "suspended")
}

func (service *Service) ReactivateUser(ctx context.Context, actor Actor, input SuspendUserInput) error {
	if err := service.authorize(ctx, actor, CapabilityUsersSuspend); err != nil {
		return err
	}
	return service.changeUserStatus(ctx, actor, input, "suspended", "active")
}

func (service *Service) changeUserStatus(ctx context.Context, actor Actor, input SuspendUserInput, fromStatus, toStatus string) error {
	if err := validateID(actor.UserID); err != nil {
		return ErrForbidden
	}
	if err := validateID(input.UserID); err != nil {
		return err
	}
	if input.ExpectedVersion < 1 {
		return errors.New("expected version must be positive")
	}
	reason, err := normalizeReason(input.Reason)
	if err != nil {
		return err
	}
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin user lifecycle change: %w", err)
	}
	defer tx.Rollback()
	var status string
	var version int64
	if err := tx.QueryRowContext(ctx, `SELECT status, version FROM users WHERE id = ? FOR UPDATE`, input.UserID).Scan(&status, &version); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("lock user lifecycle: %w", err)
	}
	if status != fromStatus || version != input.ExpectedVersion {
		return ErrConflict
	}
	now := service.now().UTC()
	if toStatus == "suspended" {
		if _, err := tx.ExecContext(ctx, `UPDATE mcp_oauth_grants SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?`, now.Unix(), input.UserID); err != nil {
			return fmt.Errorf("revoke suspended user delegated connections: %w", err)
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE users SET status = 'suspended', suspended_at = ?, suspended_by_user_id = ?,
			       suspension_reason = ?, version = version + 1, updated_at = ?
			WHERE id = ? AND version = ?
		`, formatTime(now), actor.UserID, reason, formatTime(now), input.UserID, input.ExpectedVersion)
	} else {
		_, err = tx.ExecContext(ctx, `
			UPDATE users SET status = 'active', suspended_at = NULL, suspended_by_user_id = NULL,
			       suspension_reason = NULL, version = version + 1, updated_at = ?
			WHERE id = ? AND version = ?
		`, formatTime(now), input.UserID, input.ExpectedVersion)
	}
	if err != nil {
		return fmt.Errorf("update user lifecycle: %w", err)
	}
	if toStatus == "suspended" {
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?`, now.Unix(), input.UserID); err != nil {
			return fmt.Errorf("revoke suspended user sessions: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE platform_admin_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?`, now.Unix(), input.UserID); err != nil {
			return fmt.Errorf("revoke suspended user admin sessions: %w", err)
		}
	}
	if err := appendAudit(ctx, tx, auditEntry{
		ActorUserID: actor.UserID, Action: "platform.user." + toStatus, SubjectType: "user",
		SubjectID: input.UserID, Reason: reason, RequestID: input.RequestID,
		Payload: map[string]any{"from_status": fromStatus, "to_status": toStatus}, OccurredAt: now,
	}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit user lifecycle change: %w", err)
	}
	return nil
}

func (service *Service) RevokeUserSessions(ctx context.Context, actor Actor, userID, reason, requestID string) error {
	if err := service.authorize(ctx, actor, CapabilityUsersSessionsRevoke); err != nil {
		return err
	}
	if err := validateID(userID); err != nil {
		return err
	}
	reason, err := normalizeReason(reason)
	if err != nil {
		return err
	}
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin user session revocation: %w", err)
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = ?)`, userID).Scan(&exists); err != nil {
		return fmt.Errorf("load session revocation user: %w", err)
	}
	if exists == 0 {
		return ErrNotFound
	}
	now := service.now().UTC()
	if _, err := tx.ExecContext(ctx, `UPDATE mcp_oauth_grants SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?`, now.Unix(), userID); err != nil {
		return fmt.Errorf("revoke user delegated connections: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?`, now.Unix(), userID); err != nil {
		return fmt.Errorf("revoke user sessions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE platform_admin_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?`, now.Unix(), userID); err != nil {
		return fmt.Errorf("revoke user admin sessions: %w", err)
	}
	if err := appendAudit(ctx, tx, auditEntry{
		ActorUserID: actor.UserID, Action: "platform.user.sessions_revoked", SubjectType: "user",
		SubjectID: userID, Reason: reason, RequestID: requestID, Payload: map[string]any{}, OccurredAt: now,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (service *Service) SuspendOrganization(ctx context.Context, actor Actor, input SuspendOrganizationInput) error {
	if err := service.authorize(ctx, actor, CapabilityOrganizationsSuspend); err != nil {
		return err
	}
	return service.changeOrganizationStatus(ctx, actor, input, "active", "suspended")
}

func (service *Service) ReactivateOrganization(ctx context.Context, actor Actor, input SuspendOrganizationInput) error {
	if err := service.authorize(ctx, actor, CapabilityOrganizationsSuspend); err != nil {
		return err
	}
	return service.changeOrganizationStatus(ctx, actor, input, "suspended", "active")
}

func (service *Service) changeOrganizationStatus(ctx context.Context, actor Actor, input SuspendOrganizationInput, fromStatus, toStatus string) error {
	if err := validateID(actor.UserID); err != nil {
		return ErrForbidden
	}
	if err := validateID(input.OrganizationID); err != nil {
		return err
	}
	if input.ExpectedVersion < 1 {
		return errors.New("expected version must be positive")
	}
	reason, err := normalizeReason(input.Reason)
	if err != nil {
		return err
	}
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin organization lifecycle change: %w", err)
	}
	defer tx.Rollback()
	var status string
	var version int64
	if err := tx.QueryRowContext(ctx, `SELECT status, version FROM organizations WHERE id = ? FOR UPDATE`, input.OrganizationID).Scan(&status, &version); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("lock organization lifecycle: %w", err)
	}
	if status != fromStatus || version != input.ExpectedVersion {
		return ErrConflict
	}
	now := service.now().UTC()
	if toStatus == "suspended" {
		_, err = tx.ExecContext(ctx, `
			UPDATE organizations SET status = 'suspended', suspended_at = ?, suspended_by_user_id = ?,
			       suspension_reason = ?, version = version + 1, updated_at = ?
			WHERE id = ? AND version = ?
		`, formatTime(now), actor.UserID, reason, formatTime(now), input.OrganizationID, input.ExpectedVersion)
	} else {
		_, err = tx.ExecContext(ctx, `
			UPDATE organizations SET status = 'active', suspended_at = NULL, suspended_by_user_id = NULL,
			       suspension_reason = NULL, version = version + 1, updated_at = ?
			WHERE id = ? AND version = ?
		`, formatTime(now), input.OrganizationID, input.ExpectedVersion)
	}
	if err != nil {
		return fmt.Errorf("update organization lifecycle: %w", err)
	}
	if input.RevokeSessions && toStatus == "suspended" {
		if _, err := tx.ExecContext(ctx, `
			UPDATE mcp_oauth_grants SET revoked_at = COALESCE(revoked_at, ?)
			WHERE user_id IN (SELECT user_id FROM memberships WHERE organization_id = ?)
		`, now.Unix(), input.OrganizationID); err != nil {
			return fmt.Errorf("revoke organization member delegated connections: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?)
			WHERE user_id IN (SELECT user_id FROM memberships WHERE organization_id = ?)
		`, now.Unix(), input.OrganizationID); err != nil {
			return fmt.Errorf("revoke organization member sessions: %w", err)
		}
	}
	if err := appendAudit(ctx, tx, auditEntry{
		ActorUserID: actor.UserID, Action: "platform.organization." + toStatus, SubjectType: "organization",
		SubjectID: input.OrganizationID, OrganizationID: input.OrganizationID, Reason: reason,
		RequestID: input.RequestID, Payload: map[string]any{"from_status": fromStatus, "to_status": toStatus, "sessions_revoked": input.RevokeSessions},
		OccurredAt: now,
	}); err != nil {
		return err
	}
	if err := auditlog.Append(ctx, tx, auditlog.Entry{
		OrganizationID: input.OrganizationID, ActorUserID: actor.UserID,
		Action: "platform_support.organization_" + toStatus, SubjectType: "organization",
		SubjectID: input.OrganizationID, Payload: map[string]any{"sessions_revoked": input.RevokeSessions}, OccurredAt: now,
	}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit organization lifecycle change: %w", err)
	}
	return nil
}

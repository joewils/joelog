package administration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/identity"
)

type RecoveryRequest struct {
	UserID string
	Email  string
	Kind   string
	Token  identity.OneTimeToken
}

type MaintenanceInput struct {
	OrganizationID  string
	ExpectedVersion int64
	Reason          string
	RequestID       string
}

type ReconciliationJob struct {
	ID             string
	OrganizationID string
	Status         string
}

func (service *Service) RequestRecovery(ctx context.Context, actor Actor, userID, kind, reason, requestID string) (RecoveryRequest, error) {
	if err := service.authorize(ctx, actor, CapabilityUsersRecoverySend); err != nil {
		return RecoveryRequest{}, err
	}
	if err := validateID(userID); err != nil {
		return RecoveryRequest{}, ErrNotFound
	}
	kind = strings.TrimSpace(kind)
	if kind != "email_verification" && kind != "password_reset" {
		return RecoveryRequest{}, errors.New("recovery kind must be email_verification or password_reset")
	}
	reason, err := normalizeReason(reason)
	if err != nil {
		return RecoveryRequest{}, err
	}
	var email, status string
	if err := service.db.QueryRowContext(ctx, `SELECT email, status FROM users WHERE id = ?`, userID).Scan(&email, &status); errors.Is(err, sql.ErrNoRows) {
		return RecoveryRequest{}, ErrNotFound
	} else if err != nil {
		return RecoveryRequest{}, fmt.Errorf("load recovery user: %w", err)
	}
	if status != "active" {
		return RecoveryRequest{}, errors.New("recovery cannot be sent to a suspended user")
	}
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return RecoveryRequest{}, fmt.Errorf("begin recovery request audit: %w", err)
	}
	defer tx.Rollback()
	if err := appendAudit(ctx, tx, auditEntry{
		ActorUserID: actor.UserID, Action: "platform.user.recovery_requested", SubjectType: "user",
		SubjectID: userID, Reason: reason, RequestID: requestID, Payload: map[string]any{"kind": kind},
		OccurredAt: service.now(),
	}); err != nil {
		return RecoveryRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return RecoveryRequest{}, fmt.Errorf("commit recovery request audit: %w", err)
	}
	var token identity.OneTimeToken
	if kind == "email_verification" {
		token, err = service.auth.IssueEmailVerification(ctx, userID)
	} else {
		token, err = service.auth.IssuePasswordReset(ctx, email)
	}
	if err != nil {
		return RecoveryRequest{}, err
	}
	return RecoveryRequest{UserID: userID, Email: email, Kind: kind, Token: token}, nil
}

func (service *Service) RetryProvisioning(ctx context.Context, actor Actor, input MaintenanceInput) error {
	if err := service.authorize(ctx, actor, CapabilityOrganizationsProvisionRetry); err != nil {
		return err
	}
	if service.provisioner == nil {
		return errors.New("tenant provisioning is unavailable")
	}
	if err := validateID(input.OrganizationID); err != nil {
		return ErrNotFound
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
		return fmt.Errorf("begin provisioning retry: %w", err)
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `
		UPDATE organizations SET status = 'provisioning', version = version + 1, updated_at = ?
		WHERE id = ? AND status = 'failed' AND version = ?
	`, formatTime(service.now()), input.OrganizationID, input.ExpectedVersion)
	if err != nil {
		return fmt.Errorf("start provisioning retry: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return ErrConflict
	}
	if err := appendAudit(ctx, tx, auditEntry{
		ActorUserID: actor.UserID, Action: "platform.organization.provisioning_retried",
		SubjectType: "organization", SubjectID: input.OrganizationID, OrganizationID: input.OrganizationID,
		Reason: reason, RequestID: input.RequestID, Payload: map[string]any{}, OccurredAt: service.now(),
	}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit provisioning retry: %w", err)
	}
	if err := service.provisioner.ProvisionTenant(ctx, input.OrganizationID); err != nil {
		service.recordProvisioningFailure(ctx, actor, input, reason, err)
		return fmt.Errorf("retry tenant provisioning: %w", err)
	}
	finishTx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin provisioning completion: %w", err)
	}
	defer finishTx.Rollback()
	now := service.now().UTC()
	if _, err := finishTx.ExecContext(ctx, `
		UPDATE organizations SET status = 'active', version = version + 1, updated_at = ?
		WHERE id = ? AND status = 'provisioning'
	`, formatTime(now), input.OrganizationID); err != nil {
		return fmt.Errorf("activate provisioned organization: %w", err)
	}
	if err := appendAudit(ctx, finishTx, auditEntry{
		ActorUserID: actor.UserID, Action: "platform.organization.provisioning_completed",
		SubjectType: "organization", SubjectID: input.OrganizationID, OrganizationID: input.OrganizationID,
		Reason: reason, RequestID: input.RequestID, Payload: map[string]any{}, OccurredAt: now,
	}); err != nil {
		return err
	}
	if err := auditlog.Append(ctx, finishTx, auditlog.Entry{
		OrganizationID: input.OrganizationID, ActorUserID: actor.UserID,
		Action: "platform_support.provisioning_completed", SubjectType: "organization",
		SubjectID: input.OrganizationID, Payload: map[string]any{}, OccurredAt: now,
	}); err != nil {
		return err
	}
	return finishTx.Commit()
}

func (service *Service) recordProvisioningFailure(ctx context.Context, actor Actor, input MaintenanceInput, reason string, provisioningErr error) {
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return
	}
	defer tx.Rollback()
	now := service.now().UTC()
	if _, err := tx.ExecContext(ctx, `
		UPDATE organizations SET status = 'failed', version = version + 1, updated_at = ?
		WHERE id = ? AND status = 'provisioning'
	`, formatTime(now), input.OrganizationID); err != nil {
		return
	}
	if err := appendAudit(ctx, tx, auditEntry{
		ActorUserID: actor.UserID, Action: "platform.organization.provisioning_failed",
		SubjectType: "organization", SubjectID: input.OrganizationID, OrganizationID: input.OrganizationID,
		Reason: reason, RequestID: input.RequestID, Payload: map[string]any{"error": "provisioning failed"},
		OccurredAt: now,
	}); err != nil {
		return
	}
	_ = provisioningErr
	_ = tx.Commit()
}

func (service *Service) QueueUsageReconciliation(ctx context.Context, actor Actor, input MaintenanceInput) (ReconciliationJob, error) {
	if err := service.authorize(ctx, actor, CapabilityOrganizationsUsageReconcile); err != nil {
		return ReconciliationJob{}, err
	}
	if err := validateID(input.OrganizationID); err != nil {
		return ReconciliationJob{}, ErrNotFound
	}
	reason, err := normalizeReason(input.Reason)
	if err != nil {
		return ReconciliationJob{}, err
	}
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ReconciliationJob{}, fmt.Errorf("begin usage reconciliation request: %w", err)
	}
	defer tx.Rollback()
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM organizations WHERE id = ? FOR UPDATE`, input.OrganizationID).Scan(&status); errors.Is(err, sql.ErrNoRows) {
		return ReconciliationJob{}, ErrNotFound
	} else if err != nil {
		return ReconciliationJob{}, fmt.Errorf("lock reconciliation organization: %w", err)
	}
	if status != "active" && status != "suspended" {
		return ReconciliationJob{}, errors.New("organization is not provisioned")
	}
	var existingID, existingStatus string
	err = tx.QueryRowContext(ctx, `
		SELECT id, status FROM jobs
		WHERE organization_id = ? AND kind = 'reconcile_usage' AND status IN ('pending', 'running')
		ORDER BY created_at LIMIT 1 FOR UPDATE
	`, input.OrganizationID).Scan(&existingID, &existingStatus)
	if err == nil {
		return ReconciliationJob{ID: existingID, OrganizationID: input.OrganizationID, Status: existingStatus}, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ReconciliationJob{}, fmt.Errorf("find pending usage reconciliation: %w", err)
	}
	jobID, err := uuid.NewV7()
	if err != nil {
		return ReconciliationJob{}, fmt.Errorf("generate usage reconciliation ID: %w", err)
	}
	now := formatTime(service.now())
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO jobs (organization_id, id, kind, payload, available_at)
		VALUES (?, ?, 'reconcile_usage', JSON_OBJECT('requested_by_user_id', ?), ?)
	`, input.OrganizationID, jobID.String(), actor.UserID, now); err != nil {
		return ReconciliationJob{}, fmt.Errorf("queue usage reconciliation: %w", err)
	}
	if err := appendAudit(ctx, tx, auditEntry{
		ActorUserID: actor.UserID, Action: "platform.organization.usage_reconciliation_queued",
		SubjectType: "organization", SubjectID: input.OrganizationID, OrganizationID: input.OrganizationID,
		Reason: reason, RequestID: input.RequestID, Payload: map[string]any{"job_id": jobID.String()}, OccurredAt: service.now(),
	}); err != nil {
		return ReconciliationJob{}, err
	}
	if err := auditlog.Append(ctx, tx, auditlog.Entry{
		OrganizationID: input.OrganizationID, ActorUserID: actor.UserID,
		Action: "platform_support.usage_reconciliation_queued", SubjectType: "job", SubjectID: jobID.String(),
		Payload: map[string]any{}, OccurredAt: service.now(),
	}); err != nil {
		return ReconciliationJob{}, err
	}
	if err := tx.Commit(); err != nil {
		return ReconciliationJob{}, fmt.Errorf("commit usage reconciliation request: %w", err)
	}
	return ReconciliationJob{ID: jobID.String(), OrganizationID: input.OrganizationID, Status: "pending"}, nil
}

func (service *Service) ProcessUsageReconciliation(ctx context.Context, actor Actor, job ReconciliationJob, reason, requestID string) error {
	if err := service.authorize(ctx, actor, CapabilityOrganizationsUsageReconcile); err != nil {
		return err
	}
	if err := validateID(job.ID); err != nil {
		return ErrNotFound
	}
	if err := validateID(job.OrganizationID); err != nil {
		return ErrNotFound
	}
	reason, err := normalizeReason(reason)
	if err != nil {
		return err
	}
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin usage reconciliation: %w", err)
	}
	defer tx.Rollback()
	var status string
	if err := tx.QueryRowContext(ctx, `
		SELECT status FROM jobs WHERE organization_id = ? AND id = ? AND kind = 'reconcile_usage' FOR UPDATE
	`, job.OrganizationID, job.ID).Scan(&status); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("claim usage reconciliation: %w", err)
	}
	if status == "completed" {
		return tx.Commit()
	}
	if status != "pending" && status != "running" {
		return ErrConflict
	}
	now := service.now().UTC()
	if _, err := tx.ExecContext(ctx, `
		UPDATE jobs SET status = 'running', attempts = attempts + 1, locked_at = ?, updated_at = ?
		WHERE organization_id = ? AND id = ?
	`, formatTime(now), formatTime(now), job.OrganizationID, job.ID); err != nil {
		return fmt.Errorf("mark usage reconciliation running: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE organization_usage counters
		SET lifetime_firearm_count = (SELECT COUNT(*) FROM firearm_records WHERE organization_id = counters.organization_id),
		    document_bytes = (SELECT COALESCE(SUM(byte_size), 0) FROM documents WHERE organization_id = counters.organization_id AND deleted_at IS NULL),
		    reserved_document_bytes = (SELECT COALESCE(SUM(byte_size), 0) FROM document_storage_reservations WHERE organization_id = counters.organization_id),
		    updated_at = ?
		WHERE counters.organization_id = ?
	`, formatTime(now), job.OrganizationID); err != nil {
		return fmt.Errorf("reconcile organization usage: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE jobs SET status = 'completed', completed_at = ?, locked_at = NULL, updated_at = ?
		WHERE organization_id = ? AND id = ?
	`, formatTime(now), formatTime(now), job.OrganizationID, job.ID); err != nil {
		return fmt.Errorf("complete usage reconciliation: %w", err)
	}
	if err := appendAudit(ctx, tx, auditEntry{
		ActorUserID: actor.UserID, Action: "platform.organization.usage_reconciled",
		SubjectType: "organization", SubjectID: job.OrganizationID, OrganizationID: job.OrganizationID,
		Reason: reason, RequestID: requestID, Payload: map[string]any{"job_id": job.ID}, OccurredAt: now,
	}); err != nil {
		return err
	}
	if err := auditlog.Append(ctx, tx, auditlog.Entry{
		OrganizationID: job.OrganizationID, ActorUserID: actor.UserID,
		Action: "platform_support.usage_reconciled", SubjectType: "job", SubjectID: job.ID,
		Payload: map[string]any{}, OccurredAt: now,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

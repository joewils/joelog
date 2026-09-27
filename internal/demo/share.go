package demo

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/entitlements"
)

// ShareWithNewUser adds a newly registered user as a hidden collaborator in
// the current demo collections.
func (service *Service) ShareWithNewUser(ctx context.Context, userID string) error {
	tx, err := service.manager.Control().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin demo share: %w", err)
	}
	defer tx.Rollback()
	var personal, family sql.NullString
	// The shared lock serializes with the reset swap so no registration is missed.
	if err := tx.QueryRowContext(ctx, `
		SELECT personal_organization_id, family_organization_id
		FROM demo_state
		WHERE id = 1
		LOCK IN SHARE MODE
	`).Scan(&personal, &family); err != nil {
		return fmt.Errorf("load demo state: %w", err)
	}
	now := service.now().UTC()
	timestamp := formatTime(now)
	for _, organizationID := range []sql.NullString{personal, family} {
		if !organizationID.Valid {
			continue
		}
		plan, err := entitlements.LoadForUpdate(ctx, tx, organizationID.String, now)
		if err != nil {
			return err
		}
		if !plan.CanCollaborate {
			continue
		}
		result, err := tx.ExecContext(ctx, `
			INSERT INTO memberships (organization_id, user_id, role, auto_shared, created_at, updated_at)
			SELECT id, ?, 'collaborator', 1, ?, ?
			FROM organizations
			WHERE id = ? AND status = 'active'
			ON DUPLICATE KEY UPDATE auto_shared = memberships.auto_shared
		`, userID, timestamp, timestamp, organizationID.String)
		if err != nil {
			return fmt.Errorf("share demo collection: %w", err)
		}
		if affected, _ := result.RowsAffected(); affected != 1 {
			continue
		}
		if err := auditlog.Append(ctx, tx, auditlog.Entry{
			OrganizationID: organizationID.String, ActorUserID: userID, Action: "membership.demo_shared",
			SubjectType: "user", SubjectID: userID, OccurredAt: now,
			Payload: map[string]any{"role": "collaborator"},
		}); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit demo share: %w", err)
	}
	return nil
}

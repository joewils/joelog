package administration

import (
	"context"
	"database/sql"
	"fmt"
)

func (service *Service) RevokeAllDelegatedConnections(ctx context.Context, reason, requestID string) (int64, error) {
	reason, err := normalizeReason(reason)
	if err != nil {
		return 0, err
	}
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, fmt.Errorf("begin delegated credential invalidation: %w", err)
	}
	defer tx.Rollback()
	now := service.now().UTC()
	result, err := tx.ExecContext(ctx, `UPDATE mcp_oauth_grants SET revoked_at = ? WHERE revoked_at IS NULL`, now.Unix())
	if err != nil {
		return 0, fmt.Errorf("invalidate delegated credentials: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	for _, statement := range []string{
		`UPDATE mcp_oauth_tokens SET revoked_at = UNIX_TIMESTAMP() WHERE revoked_at IS NULL`,
		`DELETE FROM mcp_mutation_confirmations`,
		`DELETE FROM mcp_artifact_tickets`,
		`DELETE FROM mcp_oauth_authorization_returns`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return 0, fmt.Errorf("invalidate delegated credentials and staging: %w", err)
		}
	}
	if err := appendAudit(ctx, tx, auditEntry{
		Action: "platform.mcp.credentials_invalidated", SubjectType: "platform", SubjectID: "mcp",
		Reason: reason, RequestID: requestID, Payload: map[string]any{"revoked_grants": count}, OccurredAt: now,
	}); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit delegated credential invalidation: %w", err)
	}
	return count, nil
}

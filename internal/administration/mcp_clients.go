package administration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/joewils/joeffl/internal/delegation"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

func (service *Service) ImportMCPClient(ctx context.Context, id, name, redirect, reason, requestID string) error {
	reason, err := normalizeReason(reason)
	if err != nil {
		return err
	}
	return platformdb.WithTransaction(ctx, service.db, func(ctx context.Context, tx *sql.Tx) error {
		if err := delegation.ImportLegacyClient(ctx, service.db, id, name, redirect); err != nil {
			return err
		}
		return appendAudit(ctx, tx, auditEntry{
			Action: "platform.mcp.client_imported", SubjectType: "mcp_client", SubjectID: id,
			Reason: reason, RequestID: requestID, Payload: map[string]any{"source": "legacy"}, OccurredAt: service.now(),
		})
	})
}

func (service *Service) DisableMCPClient(ctx context.Context, id, reason, requestID string) error {
	reason, err := normalizeReason(reason)
	if err != nil {
		return err
	}
	return platformdb.WithTransaction(ctx, service.db, func(ctx context.Context, tx *sql.Tx) error {
		client, err := delegation.LoadClient(ctx, service.db, id)
		if err != nil {
			return fmt.Errorf("load OAuth client to disable: %w", err)
		}
		if client.DisabledAt.Valid {
			return errors.New("OAuth client is already disabled")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE mcp_oauth_clients SET disabled_at = ? WHERE client_id = ?`, service.now().Unix(), id); err != nil {
			return fmt.Errorf("disable OAuth client: %w", err)
		}
		return appendAudit(ctx, tx, auditEntry{
			Action: "platform.mcp.client_disabled", SubjectType: "mcp_client", SubjectID: id,
			Reason: reason, RequestID: requestID, Payload: map[string]any{}, OccurredAt: service.now(),
		})
	})
}

// CleanupMCPClients removes at most 100 unused DCR registrations per invocation.
// Any grant, including expired/revoked history, retains its client registration.
func (service *Service) CleanupMCPClients(ctx context.Context, reason, requestID string) (int64, error) {
	reason, err := normalizeReason(reason)
	if err != nil {
		return 0, err
	}
	var removed int64
	err = platformdb.WithTransaction(ctx, service.db, func(ctx context.Context, tx *sql.Tx) error {
		var singleton int
		if err := tx.QueryRowContext(ctx, `SELECT singleton_id FROM mcp_oauth_registration_budget WHERE singleton_id = 1 FOR UPDATE`).Scan(&singleton); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT c.client_id FROM mcp_oauth_clients c
			WHERE c.source = 'dcr' AND c.created_at < ? AND c.last_used_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM mcp_oauth_grants g WHERE g.client_id = c.client_id)
			ORDER BY c.created_at, c.client_id LIMIT 100 FOR UPDATE
		`, service.now().Add(-30*24*time.Hour).Unix())
		if err != nil {
			return fmt.Errorf("list unused OAuth clients: %w", err)
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		readErr := rows.Err()
		if err := rows.Close(); err != nil {
			return err
		}
		if readErr != nil {
			return readErr
		}
		for _, id := range ids {
			result, err := tx.ExecContext(ctx, `
				DELETE FROM mcp_oauth_clients WHERE client_id = ?
				AND NOT EXISTS (SELECT 1 FROM mcp_oauth_grants g WHERE g.client_id = mcp_oauth_clients.client_id)
			`, id)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			removed += count
		}
		return appendAudit(ctx, tx, auditEntry{
			Action: "platform.mcp.clients_cleaned", SubjectType: "platform", SubjectID: "mcp",
			Reason: reason, RequestID: requestID, Payload: map[string]any{"removed_clients": removed, "client_ids": ids},
			OccurredAt: service.now(),
		})
	})
	return removed, err
}

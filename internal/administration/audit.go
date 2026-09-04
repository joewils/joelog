package administration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

type auditEntry struct {
	ActorUserID    string
	Action         string
	SubjectType    string
	SubjectID      string
	OrganizationID string
	Reason         string
	RequestID      string
	Payload        any
	OccurredAt     time.Time
}

func appendAudit(ctx context.Context, tx *sql.Tx, entry auditEntry) error {
	payload, err := json.Marshal(entry.Payload)
	if err != nil {
		return fmt.Errorf("encode platform audit payload: %w", err)
	}
	var previousHash []byte
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(last_event_hash, X'')
		FROM platform_audit_chain_head
		WHERE singleton_id = 1
		FOR UPDATE
	`).Scan(&previousHash); err != nil {
		return fmt.Errorf("lock platform audit chain: %w", err)
	}
	eventID, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generate platform audit event ID: %w", err)
	}
	occurredAt := entry.OccurredAt.UTC().Format(time.RFC3339Nano)
	hash := sha256.New()
	for _, value := range []string{
		hex.EncodeToString(previousHash), eventID.String(), entry.ActorUserID, entry.Action,
		entry.SubjectType, entry.SubjectID, entry.OrganizationID, entry.Reason, entry.RequestID,
		string(payload), occurredAt,
	} {
		_, _ = hash.Write([]byte(value))
		_, _ = hash.Write([]byte{0})
	}
	eventHash := hash.Sum(nil)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO platform_audit_events (
			id, actor_user_id, action, subject_type, subject_id, organization_id,
			reason, request_id, payload, previous_hash, event_hash, occurred_at
		)
		VALUES (?, NULLIF(?, ''), ?, ?, NULLIF(?, ''), NULLIF(?, ''),
		        NULLIF(?, ''), NULLIF(?, ''), ?, NULLIF(?, X''), ?, ?)
	`, eventID.String(), entry.ActorUserID, entry.Action, entry.SubjectType, entry.SubjectID,
		entry.OrganizationID, entry.Reason, entry.RequestID, string(payload), previousHash,
		eventHash, occurredAt); err != nil {
		return fmt.Errorf("append platform audit event: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE platform_audit_chain_head
		SET last_event_id = ?, last_event_hash = ?, version = version + 1, updated_at = ?
		WHERE singleton_id = 1
	`, eventID.String(), eventHash, occurredAt)
	if err != nil {
		return fmt.Errorf("advance platform audit chain: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return fmt.Errorf("advance platform audit chain: affected=%d error=%w", affected, err)
	}
	return nil
}

func (service *Service) VerifyAudit(ctx context.Context) (int, error) {
	rows, err := service.db.QueryContext(ctx, `
		SELECT id, COALESCE(actor_user_id, ''), action, subject_type, COALESCE(subject_id, ''),
		       COALESCE(organization_id, ''), COALESCE(reason, ''), COALESCE(request_id, ''),
		       payload, COALESCE(previous_hash, X''), event_hash, occurred_at
		FROM platform_audit_events
		ORDER BY occurred_at, id
	`)
	if err != nil {
		return 0, fmt.Errorf("read platform audit chain: %w", err)
	}
	defer rows.Close()
	var previousHash []byte
	count := 0
	for rows.Next() {
		var eventID, actorID, action, subjectType, subjectID, organizationID, reason, requestID, payload, occurredAt string
		var storedPrevious, storedHash []byte
		if err := rows.Scan(&eventID, &actorID, &action, &subjectType, &subjectID, &organizationID,
			&reason, &requestID, &payload, &storedPrevious, &storedHash, &occurredAt); err != nil {
			return count, fmt.Errorf("scan platform audit event: %w", err)
		}
		if !equalHashes(storedPrevious, previousHash) {
			return count, fmt.Errorf("platform audit previous hash mismatch at event %s", eventID)
		}
		hash := sha256.New()
		for _, value := range []string{
			hex.EncodeToString(previousHash), eventID, actorID, action, subjectType, subjectID,
			organizationID, reason, requestID, payload, occurredAt,
		} {
			_, _ = hash.Write([]byte(value))
			_, _ = hash.Write([]byte{0})
		}
		if expected := hash.Sum(nil); !equalHashes(storedHash, expected) {
			return count, fmt.Errorf("platform audit hash mismatch at event %s", eventID)
		}
		previousHash = append(previousHash[:0], storedHash...)
		count++
	}
	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("iterate platform audit events: %w", err)
	}
	return count, nil
}

func (service *Service) RecordAuthenticationFailure(ctx context.Context, requestID string) error {
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin administration authentication audit: %w", err)
	}
	defer tx.Rollback()
	if err := appendAudit(ctx, tx, auditEntry{
		Action: "platform.authentication.failed", SubjectType: "admin_session",
		RequestID: requestID, Payload: map[string]any{}, OccurredAt: service.now(),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func equalHashes(first, second []byte) bool {
	if len(first) != len(second) {
		return false
	}
	var difference byte
	for index := range first {
		difference |= first[index] ^ second[index]
	}
	return difference == 0
}

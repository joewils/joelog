package auditlog

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

type Entry struct {
	OrganizationID string
	ActorUserID    string
	Action         string
	SubjectType    string
	SubjectID      string
	Payload        any
	OccurredAt     time.Time
}

type delegationKey struct{}

type Delegation struct {
	ClientID  string `json:"client_id"`
	GrantID   string `json:"grant_id"`
	RequestID string `json:"request_id"`
}

func WithDelegation(ctx context.Context, metadata Delegation) context.Context {
	return context.WithValue(ctx, delegationKey{}, metadata)
}

func Append(ctx context.Context, tx *sql.Tx, entry Entry) error {
	if entry.OrganizationID == "" {
		return errors.New("organization ID is required")
	}
	payloadJSON, err := json.Marshal(entry.Payload)
	if err != nil {
		return fmt.Errorf("encode audit payload: %w", err)
	}
	if metadata, ok := ctx.Value(delegationKey{}).(Delegation); ok {
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(payloadJSON, &payload); err != nil {
			return fmt.Errorf("decode delegated audit payload: %w", err)
		}
		if payload == nil {
			payload = make(map[string]json.RawMessage)
		}
		encoded, err := json.Marshal(metadata)
		if err != nil {
			return fmt.Errorf("encode audit delegation: %w", err)
		}
		payload["_delegation"] = encoded
		payloadJSON, err = json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("encode delegated audit payload: %w", err)
		}
	}
	var previousHash []byte
	err = tx.QueryRowContext(ctx, `
		SELECT COALESCE(last_event_hash, X'')
		FROM audit_chain_heads
		WHERE organization_id = ?
		FOR UPDATE
	`, entry.OrganizationID).Scan(&previousHash)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("organization audit chain is not initialized")
	}
	if err != nil {
		return fmt.Errorf("lock organization audit chain: %w", err)
	}
	eventID, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generate audit event ID: %w", err)
	}
	occurredAt := entry.OccurredAt.UTC().Format(time.RFC3339Nano)
	hash := sha256.New()
	for _, value := range []string{
		hex.EncodeToString(previousHash), eventID.String(), entry.ActorUserID, entry.Action,
		entry.SubjectType, entry.SubjectID, string(payloadJSON), occurredAt,
	} {
		_, _ = hash.Write([]byte(value))
		_, _ = hash.Write([]byte{0})
	}
	eventHash := hash.Sum(nil)
	insertResult, err := tx.ExecContext(ctx, `
		INSERT INTO audit_events (organization_id, id, actor_user_id, action, subject_type, subject_id, payload, previous_hash, event_hash, occurred_at)
		VALUES (?, ?, NULLIF(?, ''), ?, ?, NULLIF(?, ''), ?, NULLIF(?, X''), ?, ?)
	`, entry.OrganizationID, eventID.String(), entry.ActorUserID, entry.Action, entry.SubjectType,
		entry.SubjectID, string(payloadJSON), previousHash, eventHash, occurredAt)
	if err != nil {
		return fmt.Errorf("append audit event: %w", err)
	}
	if _, err := insertResult.RowsAffected(); err != nil {
		return fmt.Errorf("confirm audit event append: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE audit_chain_heads
		SET last_event_id = ?, last_event_hash = ?, version = version + 1, updated_at = ?
		WHERE organization_id = ?
	`, eventID.String(), eventHash, occurredAt, entry.OrganizationID)
	if err != nil {
		return fmt.Errorf("advance organization audit chain: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return fmt.Errorf("advance organization audit chain: affected=%d error=%w", affected, err)
	}
	return nil
}

func Verify(ctx context.Context, db *sql.DB, organizationID string) (int, error) {
	if organizationID == "" {
		return 0, errors.New("organization ID is required")
	}
	query := `
		SELECT id, COALESCE(actor_user_id, ''), action, subject_type, COALESCE(subject_id, ''),
		       payload, COALESCE(previous_hash, X''), event_hash, occurred_at
		FROM audit_events
	`
	query += " WHERE organization_id = ?"
	query += " ORDER BY occurred_at, id"
	rows, err := db.QueryContext(ctx, query, organizationID)
	if err != nil {
		return 0, fmt.Errorf("read audit chain: %w", err)
	}
	defer rows.Close()
	var previousHash []byte
	count := 0
	for rows.Next() {
		var eventID, actorID, action, subjectType, subjectID, payload, occurredAt string
		var storedPrevious, storedHash []byte
		if err := rows.Scan(&eventID, &actorID, &action, &subjectType, &subjectID, &payload, &storedPrevious, &storedHash, &occurredAt); err != nil {
			return count, fmt.Errorf("scan audit event: %w", err)
		}
		if !equalBytes(storedPrevious, previousHash) {
			return count, fmt.Errorf("audit chain previous hash mismatch at event %s", eventID)
		}
		hash := sha256.New()
		for _, value := range []string{
			hex.EncodeToString(previousHash), eventID, actorID, action, subjectType, subjectID, payload, occurredAt,
		} {
			_, _ = hash.Write([]byte(value))
			_, _ = hash.Write([]byte{0})
		}
		expected := hash.Sum(nil)
		if !equalBytes(storedHash, expected) {
			return count, fmt.Errorf("audit event hash mismatch at event %s", eventID)
		}
		previousHash = append(previousHash[:0], storedHash...)
		count++
	}
	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("iterate audit chain: %w", err)
	}
	return count, nil
}

func equalBytes(first, second []byte) bool {
	if len(first) != len(second) {
		return false
	}
	var difference byte
	for index := range first {
		difference |= first[index] ^ second[index]
	}
	return difference == 0
}

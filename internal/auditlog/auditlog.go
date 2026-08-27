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
	ActorUserID string
	Action      string
	SubjectType string
	SubjectID   string
	Payload     any
	OccurredAt  time.Time
}

func Append(ctx context.Context, tx *sql.Tx, entry Entry) error {
	payloadJSON, err := json.Marshal(entry.Payload)
	if err != nil {
		return fmt.Errorf("encode audit payload: %w", err)
	}
	var previousHash []byte
	err = tx.QueryRowContext(ctx, `SELECT event_hash FROM audit_events ORDER BY occurred_at DESC, id DESC LIMIT 1`).Scan(&previousHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("load previous audit hash: %w", err)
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
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_events (id, actor_user_id, action, subject_type, subject_id, payload, previous_hash, event_hash, occurred_at)
		VALUES (?, ?, ?, ?, ?, ?, NULLIF(?, X''), ?, ?)
	`, eventID.String(), entry.ActorUserID, entry.Action, entry.SubjectType, entry.SubjectID,
		string(payloadJSON), previousHash, hash.Sum(nil), occurredAt); err != nil {
		return fmt.Errorf("append audit event: %w", err)
	}
	return nil
}

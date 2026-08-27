package auditlog

import (
	"context"
	"database/sql"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestVerifyAuditChainDetectsTampering(t *testing.T) {
	db, err := sql.Open("sqlite", "file::memory:?cache=shared")
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`
		CREATE TABLE audit_events (
			id TEXT PRIMARY KEY, actor_user_id TEXT, action TEXT NOT NULL, subject_type TEXT NOT NULL,
			subject_id TEXT, payload TEXT NOT NULL, previous_hash BLOB, event_hash BLOB NOT NULL, occurred_at TEXT NOT NULL
		) STRICT
	`); err != nil {
		t.Fatalf("create audit table: %v", err)
	}
	for index := 0; index < 2; index++ {
		tx, err := db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("begin audit transaction: %v", err)
		}
		err = Append(context.Background(), tx, Entry{
			ActorUserID: "018f47f0-7b5a-7c36-a9a1-ec295b719310", Action: "test.changed",
			SubjectType: "test", SubjectID: "subject", Payload: map[string]any{"index": index},
			OccurredAt: time.Date(2026, 8, 27, 12, index, 0, 0, time.UTC),
		})
		if err != nil {
			t.Fatalf("append audit event: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit audit event: %v", err)
		}
	}
	if count, err := Verify(context.Background(), db); err != nil || count != 2 {
		t.Fatalf("verify valid chain: count=%d error=%v", count, err)
	}
	if _, err := db.Exec(`UPDATE audit_events SET payload = '{"index":99}' WHERE rowid = 1`); err != nil {
		t.Fatalf("tamper audit event: %v", err)
	}
	if _, err := Verify(context.Background(), db); err == nil {
		t.Fatal("expected audit chain tampering to be detected")
	}
}

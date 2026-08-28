package auditlog

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/platform/database/dbtest"
)

const (
	auditOrganizationA = "018f1f70-2e7a-7b24-8b50-aaaaaaaaaaaa"
	auditOrganizationB = "018f1f70-2e7a-7b24-8b50-bbbbbbbbbbbb"
)

func TestMariaDBAuditChainsAreOrganizationScoped(t *testing.T) {
	manager := dbtest.OpenMariaDB(t)
	ctx := context.Background()
	if _, err := manager.DB().ExecContext(ctx, `
		INSERT INTO organizations (id, slug, display_name, status)
		VALUES (?, 'audit-a', 'Audit A', 'active'), (?, 'audit-b', 'Audit B', 'active')
	`, auditOrganizationA, auditOrganizationB); err != nil {
		t.Fatalf("create audit organizations: %v", err)
	}
	for _, organizationID := range []string{auditOrganizationA, auditOrganizationB} {
		if err := manager.ProvisionOrganization(ctx, organizationID); err != nil {
			t.Fatalf("provision audit organization: %v", err)
		}
	}
	appendMariaDBAuditEvent(t, manager.DB(), auditOrganizationA, 0)
	appendMariaDBAuditEvent(t, manager.DB(), auditOrganizationA, 1)
	appendMariaDBAuditEvent(t, manager.DB(), auditOrganizationB, 0)
	if count, err := Verify(ctx, manager.DB(), auditOrganizationA); err != nil || count != 2 {
		t.Fatalf("verify organization A chain: count=%d error=%v", count, err)
	}
	if count, err := Verify(ctx, manager.DB(), auditOrganizationB); err != nil || count != 1 {
		t.Fatalf("verify organization B chain: count=%d error=%v", count, err)
	}
	if _, err := manager.DB().ExecContext(ctx, `
		INSERT INTO audit_events (
			organization_id, id, action, subject_type, payload, event_hash, occurred_at
		) VALUES (?, '018f1f70-2e7a-7b24-8b50-cccccccccccc', 'tampered', 'test', '{}', ?, '2099-01-01T00:00:00Z')
	`, auditOrganizationA, make([]byte, 32)); err != nil {
		t.Fatalf("insert malformed audit event: %v", err)
	}
	if _, err := Verify(ctx, manager.DB(), auditOrganizationA); err == nil {
		t.Fatal("expected malformed organization audit event to fail verification")
	}
}

func appendMariaDBAuditEvent(t *testing.T, db *sql.DB, organizationID string, index int) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		t.Fatalf("begin MariaDB audit transaction: %v", err)
	}
	defer tx.Rollback()
	if err := Append(context.Background(), tx, Entry{
		OrganizationID: organizationID,
		Action:         "test.changed",
		SubjectType:    "test",
		SubjectID:      "subject",
		Payload:        map[string]any{"index": index},
		OccurredAt:     time.Date(2026, 8, 27, 12, index, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("append MariaDB audit event: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit MariaDB audit event: %v", err)
	}
}

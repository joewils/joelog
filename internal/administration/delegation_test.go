package administration

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func TestRestoreInvalidationRevokesAllDelegatedConnectionsAndAudits(t *testing.T) {
	manager, service, _ := administrationFixture(t)
	userID := insertAdministrationUser(t, manager, "restore@example.test")
	grantID, organizationID := uuid.NewString(), uuid.NewString()
	if _, err := manager.Control().Exec(`INSERT INTO mcp_oauth_grants
		(id, user_id, client_id, client_name, scopes, organization_ids, created_at, expires_at)
		VALUES (?, ?, 'restore-client', 'Restore Client', 'identity:read', '[]', UNIX_TIMESTAMP(), UNIX_TIMESTAMP() + 3600)`,
		grantID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Control().Exec(`INSERT INTO mcp_oauth_tokens
		(id, grant_id, access_digest, token_data, created_at, expires_at)
		VALUES (?, ?, UNHEX(SHA2('restored-access', 256)), '{}', UNIX_TIMESTAMP(), UNIX_TIMESTAMP() + 3600)`,
		uuid.NewString(), grantID); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Control().Exec(`INSERT INTO mcp_mutation_confirmations
		(token_digest, actor_user_id, organization_id, operation, input_digest, expires_at)
		VALUES (UNHEX(SHA2('restored-confirmation',256)), ?, ?, 'inventory_dispose', UNHEX(SHA2('{}',256)), UNIX_TIMESTAMP() + 300)`,
		userID, organizationID); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Control().Exec(`INSERT INTO mcp_artifact_tickets
		(id, actor_user_id, grant_id, organization_id, firearm_id, document_id, kind, filename, content_type, byte_size, sha256, staged_content, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, 'upload', 'restored.pdf', 'application/pdf', 1, SHA2('x',256), 'x', UNIX_TIMESTAMP() + 300)`,
		uuid.NewString(), userID, grantID, organizationID, uuid.NewString(), uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	count, err := service.RevokeAllDelegatedConnections(context.Background(), "Restore validation", "restore-test")
	if err != nil || count != 1 {
		t.Fatalf("restore invalidation: count=%d error=%v", count, err)
	}
	for _, query := range []string{
		`SELECT COUNT(*) FROM mcp_oauth_tokens WHERE revoked_at IS NULL`,
		`SELECT COUNT(*) FROM mcp_mutation_confirmations`,
		`SELECT COUNT(*) FROM mcp_artifact_tickets`,
	} {
		var remaining int
		if err := manager.Control().QueryRow(query).Scan(&remaining); err != nil || remaining != 0 {
			t.Fatalf("restore invalidation left capabilities: count=%d err=%v", remaining, err)
		}
	}
	count, err = service.RevokeAllDelegatedConnections(context.Background(), "Repeat restore validation", "restore-test-repeat")
	if err != nil || count != 0 {
		t.Fatalf("repeat invalidation: count=%d error=%v", count, err)
	}
	var events int
	if err := manager.Control().QueryRow(`SELECT COUNT(*) FROM platform_audit_events WHERE action = 'platform.mcp.credentials_invalidated'`).Scan(&events); err != nil || events != 2 {
		t.Fatalf("restore invalidation audit missing: %d %v", events, err)
	}
}

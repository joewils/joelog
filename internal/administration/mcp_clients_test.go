package administration

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/delegation"
)

func TestMCPClientAdministrationIsAuditedAndPreservesGrantHistory(t *testing.T) {
	manager, service, _ := administrationFixture(t)
	ctx := context.Background()
	const callback = "https://claude.ai/api/mcp/auth_callback"
	if err := service.ImportMCPClient(ctx, "claude-desktop", "Claude", callback, "", "cli"); err == nil {
		t.Fatal("import accepted an empty reason")
	}
	for i := 0; i < 2; i++ {
		if err := service.ImportMCPClient(ctx, "claude-desktop", "Claude", callback, "Preserve existing pilot", "cli"); err != nil {
			t.Fatal(err)
		}
	}
	if err := service.DisableMCPClient(ctx, "claude-desktop", "Pilot closed", "cli"); err != nil {
		t.Fatal(err)
	}
	if err := service.ImportMCPClient(ctx, "claude-desktop", "Claude", callback, "Repeat import", "cli"); err != nil {
		t.Fatal(err)
	}
	client, err := delegation.LoadClient(ctx, manager.Control(), "claude-desktop")
	if err != nil || !client.DisabledAt.Valid {
		t.Fatal("import re-enabled a disabled client")
	}
	user := insertAdministrationUser(t, manager, "oauth-admin@example.test")
	ancient := time.Now().Add(-31 * 24 * time.Hour).Unix()
	for _, id := range []string{"unused", "retained", "recent"} {
		created := ancient
		if id == "recent" {
			created = time.Now().Unix()
		}
		if _, err := manager.Control().Exec(`INSERT INTO mcp_oauth_clients
			(client_id, client_name, redirect_uris, scopes, source, token_endpoint_auth_method, created_at)
			VALUES (?, 'Pilot', '["https://claude.ai/api/mcp/auth_callback"]', 'identity:read', 'dcr', 'none', ?)`, id, created); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := manager.Control().Exec(`INSERT INTO mcp_oauth_grants
		(id, user_id, client_id, client_name, scopes, organization_ids, created_at, expires_at, revoked_at)
		VALUES (?, ?, 'retained', 'Pilot', 'identity:read', '[]', ?, ?, ?)`,
		uuid.NewString(), user, ancient, ancient+100, ancient+50); err != nil {
		t.Fatal(err)
	}
	count, err := service.CleanupMCPClients(ctx, "Unused registration retention", "cli")
	if err != nil || count != 1 {
		t.Fatalf("cleanup: removed=%d err=%v", count, err)
	}
	for _, id := range []string{"retained", "recent", "claude-desktop"} {
		if _, err := delegation.LoadClient(ctx, manager.Control(), id); err != nil {
			t.Fatalf("cleanup removed retained client %s", id)
		}
	}
	if _, err := delegation.LoadClient(ctx, manager.Control(), "unused"); err == nil {
		t.Fatal("cleanup retained unused old registration")
	}
	for i := 0; i < 103; i++ {
		if _, err := manager.Control().Exec(`INSERT INTO mcp_oauth_clients
			(client_id, client_name, redirect_uris, scopes, source, token_endpoint_auth_method, created_at)
			VALUES (?, 'Pilot', '["https://claude.ai/api/mcp/auth_callback"]', 'identity:read', 'dcr', 'none', ?)`, uuid.NewString(), ancient); err != nil {
			t.Fatal(err)
		}
	}
	if count, err := service.CleanupMCPClients(ctx, "Bounded retention batch", "cli"); err != nil || count != 100 {
		t.Fatalf("cleanup did not enforce 100-client batch: %d %v", count, err)
	}
	if count, err := service.CleanupMCPClients(ctx, "Remaining retention batch", "cli"); err != nil || count != 3 {
		t.Fatalf("cleanup lost remaining unused clients: %d %v", count, err)
	}
	if count, err := service.VerifyAudit(ctx); err != nil || count < 5 {
		t.Fatalf("client administration audit: count=%d error=%v", count, err)
	}
}

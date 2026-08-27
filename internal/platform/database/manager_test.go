package database

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

const (
	firstOrganizationID  = "018f1f70-2e7a-7b24-8b50-111111111111"
	secondOrganizationID = "018f1f70-2e7a-7b24-8b50-222222222222"
)

func TestOpenConfiguresControlDatabase(t *testing.T) {
	manager := openTestManager(t, 2)

	if err := manager.Health(context.Background()); err != nil {
		t.Fatalf("expected healthy control database: %v", err)
	}

	var tableName string
	if err := manager.Control().QueryRow(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'organizations'`).Scan(&tableName); err != nil {
		t.Fatalf("expected migrated control schema: %v", err)
	}
}

func TestTenantStoresAreIsolatedAndBound(t *testing.T) {
	manager := openTestManager(t, 2)
	createOrganization(t, manager, firstOrganizationID, "first")
	createOrganization(t, manager, secondOrganizationID, "second")

	if err := manager.ProvisionTenant(context.Background(), firstOrganizationID); err != nil {
		t.Fatalf("provision first tenant: %v", err)
	}
	if err := manager.ProvisionTenant(context.Background(), secondOrganizationID); err != nil {
		t.Fatalf("provision second tenant: %v", err)
	}

	first, err := manager.OpenTenant(context.Background(), firstOrganizationID)
	if err != nil {
		t.Fatalf("open first tenant: %v", err)
	}
	defer first.Close()
	second, err := manager.OpenTenant(context.Background(), secondOrganizationID)
	if err != nil {
		t.Fatalf("open second tenant: %v", err)
	}
	defer second.Close()

	if _, err := first.DB().Exec(`INSERT INTO jobs (id, kind, payload) VALUES ('job-1', 'test', '{}')`); err != nil {
		t.Fatalf("insert first tenant job: %v", err)
	}

	var secondCount int
	if err := second.DB().QueryRow(`SELECT count(*) FROM jobs`).Scan(&secondCount); err != nil {
		t.Fatalf("count second tenant jobs: %v", err)
	}
	if secondCount != 0 {
		t.Fatalf("expected isolated tenant database, got %d jobs", secondCount)
	}
	if first.OrganizationID() == second.OrganizationID() {
		t.Fatal("expected stores bound to different organizations")
	}
}

func TestTenantHandleLimitHonorsContext(t *testing.T) {
	manager := openTestManager(t, 1)
	createOrganization(t, manager, firstOrganizationID, "first")
	createOrganization(t, manager, secondOrganizationID, "second")
	if err := manager.ProvisionTenant(context.Background(), firstOrganizationID); err != nil {
		t.Fatalf("provision first tenant: %v", err)
	}
	if err := manager.ProvisionTenant(context.Background(), secondOrganizationID); err != nil {
		t.Fatalf("provision second tenant: %v", err)
	}

	first, err := manager.OpenTenant(context.Background(), firstOrganizationID)
	if err != nil {
		t.Fatalf("open first tenant: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = manager.OpenTenant(ctx, secondOrganizationID)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected handle wait deadline, got %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first tenant: %v", err)
	}

	second, err := manager.OpenTenant(context.Background(), secondOrganizationID)
	if err != nil {
		t.Fatalf("expected released handle slot: %v", err)
	}
	defer second.Close()
}

func TestOpenTenantRejectsInvalidOrganizationID(t *testing.T) {
	manager := openTestManager(t, 1)
	if _, err := manager.OpenTenant(context.Background(), "../../other"); err == nil {
		t.Fatal("expected invalid organization ID to be rejected")
	}
}

func openTestManager(t *testing.T, maxTenantHandles int) *Manager {
	t.Helper()
	manager, err := Open(context.Background(), Options{
		DataDir:          filepath.Join(t.TempDir(), "data"),
		MaxTenantHandles: maxTenantHandles,
		BusyTimeout:      time.Second,
	})
	if err != nil {
		t.Fatalf("open database manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close database manager: %v", err)
		}
	})
	return manager
}

func createOrganization(t *testing.T, manager *Manager, id, slug string) {
	t.Helper()
	if _, err := manager.Control().Exec(`
		INSERT INTO organizations (id, slug, display_name)
		VALUES (?, ?, ?)
	`, id, slug, slug); err != nil {
		t.Fatalf("create organization: %v", err)
	}
}
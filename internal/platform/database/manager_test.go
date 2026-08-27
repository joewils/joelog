package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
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

func TestPossessionMigrationBackfillsAndProtectsEvents(t *testing.T) {
	manager := openTestManager(t, 2)
	createOrganization(t, manager, firstOrganizationID, "possession-migration")
	if err := manager.ProvisionTenant(context.Background(), firstOrganizationID); err != nil {
		t.Fatalf("provision tenant: %v", err)
	}
	store, err := manager.OpenTenant(context.Background(), firstOrganizationID)
	if err != nil {
		t.Fatalf("open tenant: %v", err)
	}
	defer store.Close()

	migrationMu.Lock()
	goose.SetBaseFS(migrationFiles)
	if err := goose.SetDialect("sqlite3"); err != nil {
		migrationMu.Unlock()
		t.Fatalf("set migration dialect: %v", err)
	}
	err = goose.DownToContext(context.Background(), store.DB(), "migrations/tenant", 6)
	migrationMu.Unlock()
	if err != nil {
		t.Fatalf("downgrade tenant schema: %v", err)
	}
	seedPossessionMigrationRecords(t, store.DB())
	if err := migrate(context.Background(), store.DB(), "migrations/tenant"); err != nil {
		t.Fatalf("migrate populated tenant: %v", err)
	}

	rows, err := store.DB().Query(`
		SELECT records.status, states.status, length(events.content_sha256)
		FROM firearm_records records
		JOIN firearm_possession_states states ON states.firearm_id = records.id
		JOIN firearm_possession_events events ON events.id = states.last_event_id
		ORDER BY records.status
	`)
	if err != nil {
		t.Fatalf("query possession backfill: %v", err)
	}
	defer rows.Close()
	want := [][2]string{{"disposed", "disposed"}, {"on_hand", "unknown"}}
	index := 0
	for rows.Next() {
		var regulatoryStatus, possessionStatus string
		var hashLength int
		if err := rows.Scan(&regulatoryStatus, &possessionStatus, &hashLength); err != nil {
			t.Fatalf("scan possession backfill: %v", err)
		}
		if index >= len(want) || regulatoryStatus != want[index][0] || possessionStatus != want[index][1] || hashLength != sha256.Size {
			t.Fatalf("unexpected possession backfill row: regulatory=%q possession=%q hash=%d", regulatoryStatus, possessionStatus, hashLength)
		}
		index++
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate possession backfill: %v", err)
	}
	if index != len(want) {
		t.Fatalf("expected %d possession rows, got %d", len(want), index)
	}
	if _, err := store.DB().Exec(`UPDATE firearm_possession_events SET to_status = 'stored'`); err == nil {
		t.Fatal("expected possession event update to fail")
	}
	if _, err := store.DB().Exec(`DELETE FROM firearm_possession_events`); err == nil {
		t.Fatal("expected possession event deletion to fail")
	}
}

func seedPossessionMigrationRecords(t *testing.T, db *sql.DB) {
	t.Helper()
	const actorID = "018f47f0-7b5a-7c36-a9a1-ec295b719310"
	if _, err := db.Exec(`
		INSERT INTO licenses (id, display_name, license_type, created_by_user_id)
		VALUES ('018f1f70-2e7a-7b24-8b50-333333333333', 'Migration License', 'personal', ?);
		INSERT INTO bound_books (id, license_id, display_name, category, created_by_user_id)
		VALUES ('018f1f70-2e7a-7b24-8b50-444444444444', '018f1f70-2e7a-7b24-8b50-333333333333', 'Migration Book', 'mixed', ?);
		INSERT INTO contacts (id, contact_type, display_name, address_line1, city, state_code, postal_code, created_by_user_id)
		VALUES ('018f1f70-2e7a-7b24-8b50-555555555555', 'person', 'Migration Contact', '1 Main Street', 'Austin', 'TX', '78701', ?);
		INSERT INTO firearm_records (id, book_id, record_number, status, current_version, created_by_user_id)
		VALUES
		('018f1f70-2e7a-7b24-8b50-666666666666', '018f1f70-2e7a-7b24-8b50-444444444444', 1, 'on_hand', 1, ?),
		('018f1f70-2e7a-7b24-8b50-777777777777', '018f1f70-2e7a-7b24-8b50-444444444444', 2, 'disposed', 1, ?);
		INSERT INTO firearm_record_versions (
			firearm_id, version, change_kind, serial_number, manufacturer, model, caliber,
			firearm_type, acquisition_date, acquisition_contact_id, created_by_user_id
		) VALUES
		('018f1f70-2e7a-7b24-8b50-666666666666', 1, 'acquisition', 'MIG-1', 'Maker', 'One', '9mm', 'Pistol', '2026-01-01', '018f1f70-2e7a-7b24-8b50-555555555555', ?),
		('018f1f70-2e7a-7b24-8b50-777777777777', 1, 'acquisition', 'MIG-2', 'Maker', 'Two', '9mm', 'Pistol', '2026-01-02', '018f1f70-2e7a-7b24-8b50-555555555555', ?)
	`, actorID, actorID, actorID, actorID, actorID, actorID, actorID); err != nil {
		t.Fatalf("seed pre-possession records: %v", err)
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

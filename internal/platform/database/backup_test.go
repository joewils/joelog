package database

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const backupOrganizationID = "018f47f0-7b5a-7c36-a9a1-ec295b719410"

func TestBackupVerifyAndRestoreIncludesWALWrites(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "live")
	manager, err := Open(context.Background(), Options{DataDir: dataDir, MaxTenantHandles: 2, BusyTimeout: time.Second})
	if err != nil {
		t.Fatalf("open manager: %v", err)
	}
	if _, err := manager.Control().Exec(`INSERT INTO organizations (id, slug, display_name, status) VALUES (?, 'backup-test', 'Backup Test', 'active')`, backupOrganizationID); err != nil {
		t.Fatalf("create organization: %v", err)
	}
	if err := manager.ProvisionTenant(context.Background(), backupOrganizationID); err != nil {
		t.Fatalf("provision tenant: %v", err)
	}
	store, err := manager.OpenTenant(context.Background(), backupOrganizationID)
	if err != nil {
		t.Fatalf("open tenant: %v", err)
	}
	if _, err := store.DB().Exec(`INSERT INTO outbox_events (id, topic, payload) VALUES ('before-backup', 'test', '{}')`); err != nil {
		t.Fatalf("write tenant WAL data: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close tenant: %v", err)
	}
	backupDirectory, manifest, err := manager.CreateBackup(context.Background(), filepath.Join(root, "backups"))
	if err != nil {
		t.Fatalf("create backup: %v", err)
	}
	if len(manifest.Files) != 2 {
		t.Fatalf("expected control and tenant snapshots, got %#v", manifest.Files)
	}
	if _, err := VerifyBackup(context.Background(), backupDirectory); err != nil {
		t.Fatalf("verify backup: %v", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("close live manager: %v", err)
	}
	restoredDir := filepath.Join(root, "restored")
	if err := RestoreBackup(context.Background(), backupDirectory, restoredDir); err != nil {
		t.Fatalf("restore backup: %v", err)
	}
	restored, err := Open(context.Background(), Options{DataDir: restoredDir, MaxTenantHandles: 2, BusyTimeout: time.Second})
	if err != nil {
		t.Fatalf("open restored manager: %v", err)
	}
	defer restored.Close()
	restoredTenant, err := restored.OpenTenant(context.Background(), backupOrganizationID)
	if err != nil {
		t.Fatalf("open restored tenant: %v", err)
	}
	defer restoredTenant.Close()
	var count int
	if err := restoredTenant.DB().QueryRow(`SELECT COUNT(*) FROM outbox_events WHERE id = 'before-backup'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected WAL write in restored snapshot, count=%d error=%v", count, err)
	}
}

func TestBackupVerificationRejectsInconsistentPossessionProjection(t *testing.T) {
	root := t.TempDir()
	manager, err := Open(context.Background(), Options{DataDir: filepath.Join(root, "live"), MaxTenantHandles: 1, BusyTimeout: time.Second})
	if err != nil {
		t.Fatalf("open manager: %v", err)
	}
	defer manager.Close()
	if _, err := manager.Control().Exec(`INSERT INTO organizations (id, slug, display_name, status) VALUES (?, 'projection-test', 'Projection Test', 'active')`, backupOrganizationID); err != nil {
		t.Fatalf("create organization: %v", err)
	}
	if err := manager.ProvisionTenant(context.Background(), backupOrganizationID); err != nil {
		t.Fatalf("provision tenant: %v", err)
	}
	store, err := manager.OpenTenant(context.Background(), backupOrganizationID)
	if err != nil {
		t.Fatalf("open tenant: %v", err)
	}
	const actorID = "018f47f0-7b5a-7c36-a9a1-ec295b719411"
	if _, err := store.DB().Exec(`
		INSERT INTO licenses (id, display_name, license_type, created_by_user_id)
		VALUES ('018f47f0-7b5a-7c36-a9a1-ec295b719412', 'Backup License', 'personal', ?);
		INSERT INTO bound_books (id, license_id, display_name, category, created_by_user_id)
		VALUES ('018f47f0-7b5a-7c36-a9a1-ec295b719413', '018f47f0-7b5a-7c36-a9a1-ec295b719412', 'Backup Book', 'mixed', ?);
		INSERT INTO contacts (id, contact_type, display_name, address_line1, city, state_code, postal_code, created_by_user_id)
		VALUES ('018f47f0-7b5a-7c36-a9a1-ec295b719414', 'person', 'Backup Contact', '1 Main Street', 'Austin', 'TX', '78701', ?);
		INSERT INTO firearm_records (id, book_id, record_number, status, current_version, created_by_user_id)
		VALUES ('018f47f0-7b5a-7c36-a9a1-ec295b719415', '018f47f0-7b5a-7c36-a9a1-ec295b719413', 1, 'on_hand', 1, ?);
		INSERT INTO firearm_record_versions (
			firearm_id, version, change_kind, serial_number, manufacturer, model, caliber,
			firearm_type, acquisition_date, acquisition_contact_id, created_by_user_id
		) VALUES (
			'018f47f0-7b5a-7c36-a9a1-ec295b719415', 1, 'acquisition', 'BROKEN-PROJECTION',
			'Maker', 'Model', '9mm', 'Pistol', '2026-01-01', '018f47f0-7b5a-7c36-a9a1-ec295b719414', ?
		)
	`, actorID, actorID, actorID, actorID, actorID); err != nil {
		t.Fatalf("seed firearm without possession projection: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close tenant: %v", err)
	}
	backupDirectory, _, err := manager.CreateBackup(context.Background(), filepath.Join(root, "backups"))
	if err != nil {
		t.Fatalf("create inconsistent backup: %v", err)
	}
	if _, err := VerifyBackup(context.Background(), backupDirectory); err == nil || !strings.Contains(err.Error(), "inconsistent possession projections") {
		t.Fatalf("expected possession projection verification failure, got %v", err)
	}
	restoredDir := filepath.Join(root, "restored")
	if err := RestoreBackup(context.Background(), backupDirectory, restoredDir); err == nil || !strings.Contains(err.Error(), "inconsistent possession projections") {
		t.Fatalf("expected restore projection failure, got %v", err)
	}
	if _, err := os.Stat(restoredDir); !os.IsNotExist(err) {
		t.Fatalf("restore published an inconsistent destination: %v", err)
	}
}

func TestBackupVerificationRejectsTamperingAndExistingRestoreTarget(t *testing.T) {
	root := t.TempDir()
	manager, err := Open(context.Background(), Options{DataDir: filepath.Join(root, "live"), MaxTenantHandles: 1, BusyTimeout: time.Second})
	if err != nil {
		t.Fatalf("open manager: %v", err)
	}
	backupDirectory, _, err := manager.CreateBackup(context.Background(), filepath.Join(root, "backups"))
	if err != nil {
		t.Fatalf("create backup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "existing"), []byte("keep"), 0o600); err != nil {
		t.Fatalf("create existing restore target: %v", err)
	}
	if err := RestoreBackup(context.Background(), backupDirectory, filepath.Join(root, "existing")); err == nil {
		t.Fatal("expected existing restore target rejection")
	}
	file, err := os.OpenFile(filepath.Join(backupDirectory, controlDatabaseName), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatalf("open backup for tampering: %v", err)
	}
	_, _ = file.Write([]byte("tampered"))
	_ = file.Close()
	if _, err := VerifyBackup(context.Background(), backupDirectory); err == nil {
		t.Fatal("expected tampered backup rejection")
	}
}

func TestPruneBackupsVerifiesCandidatesAndKeepsNewest(t *testing.T) {
	root := t.TempDir()
	manager, err := Open(context.Background(), Options{DataDir: filepath.Join(root, "live"), MaxTenantHandles: 1, BusyTimeout: time.Second})
	if err != nil {
		t.Fatalf("open manager: %v", err)
	}
	defer manager.Close()
	backupRoot := filepath.Join(root, "backups")
	older, olderManifest, err := manager.CreateBackup(context.Background(), backupRoot)
	if err != nil {
		t.Fatalf("create older backup: %v", err)
	}
	olderManifest.CreatedAt = time.Now().UTC().Add(-48 * time.Hour).Format(time.RFC3339Nano)
	manifestContent, _ := json.MarshalIndent(olderManifest, "", "  ")
	if err := os.WriteFile(filepath.Join(older, "manifest.json"), append(manifestContent, '\n'), 0o600); err != nil {
		t.Fatalf("age older backup: %v", err)
	}
	newer, _, err := manager.CreateBackup(context.Background(), backupRoot)
	if err != nil {
		t.Fatalf("create newer backup: %v", err)
	}
	removed, err := manager.PruneBackups(context.Background(), backupRoot, time.Now().UTC().Add(-24*time.Hour))
	if err != nil || removed != 1 {
		t.Fatalf("prune backups: removed=%d error=%v", removed, err)
	}
	if _, err := os.Stat(older); !os.IsNotExist(err) {
		t.Fatalf("expected older backup removal, got %v", err)
	}
	if _, err := VerifyBackup(context.Background(), newer); err != nil {
		t.Fatalf("expected newest backup preservation: %v", err)
	}
}

package database

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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

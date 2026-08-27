package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

const backupFormatVersion = 1

type BackupManifest struct {
	FormatVersion int          `json:"format_version"`
	CreatedAt     string       `json:"created_at"`
	Files         []BackupFile `json:"files"`
}

type BackupFile struct {
	Path           string `json:"path"`
	OrganizationID string `json:"organization_id,omitempty"`
	ByteSize       int64  `json:"byte_size"`
	SHA256         string `json:"sha256"`
}

func (manager *Manager) CreateBackup(ctx context.Context, backupRoot string) (string, BackupManifest, error) {
	manager.backupMu.Lock()
	defer manager.backupMu.Unlock()
	root, err := secureBackupRoot(backupRoot, manager.dataDir)
	if err != nil {
		return "", BackupManifest{}, err
	}
	backupID, err := uuid.NewV7()
	if err != nil {
		return "", BackupManifest{}, fmt.Errorf("generate backup ID: %w", err)
	}
	name := time.Now().UTC().Format("20060102T150405.000000000Z") + "-" + backupID.String()
	temporary := filepath.Join(root, "."+name+".tmp")
	final := filepath.Join(root, name)
	if err := os.Mkdir(temporary, 0o700); err != nil {
		return "", BackupManifest{}, fmt.Errorf("create backup staging directory: %w", err)
	}
	defer os.RemoveAll(temporary)
	if err := os.Mkdir(filepath.Join(temporary, "tenants"), 0o700); err != nil {
		return "", BackupManifest{}, fmt.Errorf("create tenant backup directory: %w", err)
	}

	type tenantDatabase struct {
		OrganizationID string
		Filename       string
	}
	rows, err := manager.control.QueryContext(ctx, `SELECT organization_id, filename FROM tenant_databases WHERE status = 'active' ORDER BY organization_id`)
	if err != nil {
		return "", BackupManifest{}, fmt.Errorf("list tenant databases for backup: %w", err)
	}
	var tenants []tenantDatabase
	for rows.Next() {
		var tenant tenantDatabase
		if err := rows.Scan(&tenant.OrganizationID, &tenant.Filename); err != nil {
			rows.Close()
			return "", BackupManifest{}, fmt.Errorf("scan tenant database for backup: %w", err)
		}
		if tenant.Filename != tenant.OrganizationID+".sqlite" || !validOrganizationID(tenant.OrganizationID) {
			rows.Close()
			return "", BackupManifest{}, errors.New("tenant database registry contains an invalid backup entry")
		}
		tenants = append(tenants, tenant)
	}
	if err := rows.Close(); err != nil {
		return "", BackupManifest{}, fmt.Errorf("close tenant backup listing: %w", err)
	}

	manifest := BackupManifest{FormatVersion: backupFormatVersion, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	controlPath := filepath.Join(temporary, controlDatabaseName)
	if err := vacuumInto(ctx, manager.control, controlPath); err != nil {
		return "", BackupManifest{}, fmt.Errorf("backup control database: %w", err)
	}
	controlFile, err := describeBackupFile(controlPath, controlDatabaseName, "")
	if err != nil {
		return "", BackupManifest{}, err
	}
	manifest.Files = append(manifest.Files, controlFile)
	for _, tenant := range tenants {
		store, err := manager.OpenTenant(ctx, tenant.OrganizationID)
		if err != nil {
			return "", BackupManifest{}, fmt.Errorf("open tenant %s for backup: %w", tenant.OrganizationID, err)
		}
		relative := filepath.ToSlash(filepath.Join("tenants", tenant.Filename))
		destination := filepath.Join(temporary, filepath.FromSlash(relative))
		backupErr := vacuumInto(ctx, store.DB(), destination)
		closeErr := store.Close()
		if backupErr != nil {
			return "", BackupManifest{}, fmt.Errorf("backup tenant %s: %w", tenant.OrganizationID, backupErr)
		}
		if closeErr != nil {
			return "", BackupManifest{}, fmt.Errorf("close tenant %s after backup: %w", tenant.OrganizationID, closeErr)
		}
		file, err := describeBackupFile(destination, relative, tenant.OrganizationID)
		if err != nil {
			return "", BackupManifest{}, err
		}
		manifest.Files = append(manifest.Files, file)
	}
	manifestContent, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", BackupManifest{}, fmt.Errorf("encode backup manifest: %w", err)
	}
	manifestContent = append(manifestContent, '\n')
	if err := os.WriteFile(filepath.Join(temporary, "manifest.json"), manifestContent, 0o600); err != nil {
		return "", BackupManifest{}, fmt.Errorf("write backup manifest: %w", err)
	}
	if err := os.Rename(temporary, final); err != nil {
		return "", BackupManifest{}, fmt.Errorf("publish backup: %w", err)
	}
	return final, manifest, nil
}

func VerifyBackup(ctx context.Context, backupDirectory string) (BackupManifest, error) {
	directory, err := filepath.Abs(strings.TrimSpace(backupDirectory))
	if err != nil || directory == "" {
		return BackupManifest{}, errors.New("backup directory is invalid")
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return BackupManifest{}, errors.New("backup directory must be a regular directory")
	}
	content, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
	if err != nil {
		return BackupManifest{}, fmt.Errorf("read backup manifest: %w", err)
	}
	var manifest BackupManifest
	decoder := json.NewDecoder(strings.NewReader(string(content)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil || manifest.FormatVersion != backupFormatVersion || len(manifest.Files) == 0 {
		return BackupManifest{}, errors.New("backup manifest is invalid or unsupported")
	}
	seen := make(map[string]struct{}, len(manifest.Files))
	tenantFiles := make(map[string]string)
	controlPath := ""
	for _, file := range manifest.Files {
		path, err := safeManifestPath(directory, file)
		if err != nil {
			return BackupManifest{}, err
		}
		if _, duplicate := seen[file.Path]; duplicate {
			return BackupManifest{}, errors.New("backup manifest contains duplicate files")
		}
		seen[file.Path] = struct{}{}
		description, err := describeBackupFile(path, file.Path, file.OrganizationID)
		if err != nil {
			return BackupManifest{}, err
		}
		if description.ByteSize != file.ByteSize || description.SHA256 != file.SHA256 {
			return BackupManifest{}, fmt.Errorf("backup hash mismatch for %s", file.Path)
		}
		if err := verifySQLiteSnapshot(ctx, path, file.OrganizationID); err != nil {
			return BackupManifest{}, fmt.Errorf("verify %s: %w", file.Path, err)
		}
		if file.Path == controlDatabaseName {
			controlPath = path
		} else {
			tenantFiles[file.OrganizationID] = file.Path
		}
	}
	if controlPath == "" {
		return BackupManifest{}, errors.New("backup does not contain the control database")
	}
	registered, err := activeTenantIDs(ctx, controlPath)
	if err != nil {
		return BackupManifest{}, err
	}
	if len(registered) != len(tenantFiles) {
		return BackupManifest{}, errors.New("backup tenant files do not match the control registry")
	}
	for _, organizationID := range registered {
		if _, exists := tenantFiles[organizationID]; !exists {
			return BackupManifest{}, fmt.Errorf("backup is missing tenant %s", organizationID)
		}
	}
	return manifest, nil
}

func RestoreBackup(ctx context.Context, backupDirectory, destinationDataDir string) error {
	manifest, err := VerifyBackup(ctx, backupDirectory)
	if err != nil {
		return err
	}
	destination, err := filepath.Abs(strings.TrimSpace(destinationDataDir))
	if err != nil || destination == "" {
		return errors.New("restore destination is invalid")
	}
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("restore destination must not already exist")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect restore destination: %w", err)
	}
	parent := filepath.Dir(destination)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("create restore parent: %w", err)
	}
	restoreID, _ := uuid.NewV7()
	staging := destination + ".restore-" + restoreID.String()
	if err := os.MkdirAll(filepath.Join(staging, "tenants"), 0o700); err != nil {
		return fmt.Errorf("create restore staging directory: %w", err)
	}
	defer os.RemoveAll(staging)
	backupRoot, _ := filepath.Abs(backupDirectory)
	for _, file := range manifest.Files {
		source, err := safeManifestPath(backupRoot, file)
		if err != nil {
			return err
		}
		destinationPath := filepath.Join(staging, filepath.FromSlash(file.Path))
		if err := copyPrivateFile(source, destinationPath); err != nil {
			return err
		}
	}
	if err := os.Rename(staging, destination); err != nil {
		return fmt.Errorf("publish restored data directory: %w", err)
	}
	return nil
}

func (manager *Manager) PruneBackups(ctx context.Context, backupRoot string, olderThan time.Time) (int, error) {
	manager.backupMu.Lock()
	defer manager.backupMu.Unlock()
	root, err := secureBackupRoot(backupRoot, manager.dataDir)
	if err != nil {
		return 0, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, fmt.Errorf("list backups for pruning: %w", err)
	}
	type candidate struct {
		path      string
		createdAt time.Time
	}
	var candidates []candidate
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") || !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		path := filepath.Join(root, entry.Name())
		manifest, err := VerifyBackup(ctx, path)
		if err != nil {
			return 0, fmt.Errorf("refuse to prune unverifiable backup %s: %w", entry.Name(), err)
		}
		createdAt, err := time.Parse(time.RFC3339Nano, manifest.CreatedAt)
		if err != nil {
			return 0, fmt.Errorf("backup %s has an invalid creation time", entry.Name())
		}
		candidates = append(candidates, candidate{path: path, createdAt: createdAt})
	}
	sort.Slice(candidates, func(first, second int) bool { return candidates[first].createdAt.After(candidates[second].createdAt) })
	removed := 0
	for index, candidate := range candidates {
		if index == 0 || !candidate.createdAt.Before(olderThan) {
			continue
		}
		if err := os.RemoveAll(candidate.path); err != nil {
			return removed, fmt.Errorf("prune backup %s: %w", filepath.Base(candidate.path), err)
		}
		removed++
	}
	return removed, nil
}

func vacuumInto(ctx context.Context, db *sql.DB, destination string) error {
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("backup destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, err := db.ExecContext(ctx, `VACUUM INTO ?`, destination)
	return err
}

func secureBackupRoot(value, dataDir string) (string, error) {
	root, err := filepath.Abs(strings.TrimSpace(value))
	if err != nil || root == "" {
		return "", errors.New("backup directory must not be empty")
	}
	if root == dataDir || strings.HasPrefix(root, dataDir+string(os.PathSeparator)) {
		return "", errors.New("backup directory must be outside the live data directory")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("create backup directory: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolve backup directory: %w", err)
	}
	return resolved, nil
}

func describeBackupFile(path, relative, organizationID string) (BackupFile, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return BackupFile{}, fmt.Errorf("backup file %s is not a regular file", relative)
	}
	file, err := os.Open(path)
	if err != nil {
		return BackupFile{}, fmt.Errorf("open backup file %s: %w", relative, err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return BackupFile{}, fmt.Errorf("hash backup file %s: %w", relative, err)
	}
	return BackupFile{Path: filepath.ToSlash(relative), OrganizationID: organizationID, ByteSize: info.Size(), SHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

func safeManifestPath(root string, file BackupFile) (string, error) {
	valid := file.Path == controlDatabaseName
	if file.OrganizationID != "" {
		valid = validOrganizationID(file.OrganizationID) && file.Path == "tenants/"+file.OrganizationID+".sqlite"
	}
	if !valid || strings.Contains(file.Path, "\\") {
		return "", errors.New("backup manifest contains an unsafe path")
	}
	path := filepath.Join(root, filepath.FromSlash(file.Path))
	if !strings.HasPrefix(path, root+string(os.PathSeparator)) {
		return "", errors.New("backup manifest path escapes its directory")
	}
	return path, nil
}

func verifySQLiteSnapshot(ctx context.Context, path, organizationID string) error {
	databaseURL := url.URL{Scheme: "file", Path: path}
	query := databaseURL.Query()
	query.Set("mode", "ro")
	databaseURL.RawQuery = query.Encode()
	db, err := sql.Open("sqlite", databaseURL.String())
	if err != nil {
		return err
	}
	defer db.Close()
	if err := quickCheck(ctx, db); err != nil {
		return err
	}
	if organizationID != "" {
		var stored string
		if err := db.QueryRowContext(ctx, `SELECT organization_id FROM tenant_metadata WHERE singleton = 1`).Scan(&stored); err != nil || stored != organizationID {
			return errors.New("tenant backup binding does not match its manifest")
		}
		if err := verifyPossessionProjectionSnapshot(ctx, db); err != nil {
			return err
		}
	}
	return nil
}

func verifyPossessionProjectionSnapshot(ctx context.Context, db *sql.DB) error {
	var hasPossessionSchema int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name IN ('firearm_possession_events', 'firearm_possession_states')
	`).Scan(&hasPossessionSchema); err != nil {
		return fmt.Errorf("inspect possession schema: %w", err)
	}
	if hasPossessionSchema == 0 {
		return nil
	}
	if hasPossessionSchema != 2 {
		return errors.New("tenant backup has an incomplete possession schema")
	}
	var mismatches int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM firearm_records records
		LEFT JOIN firearm_possession_states states ON states.firearm_id = records.id
		LEFT JOIN firearm_possession_events events ON events.id = states.last_event_id
		WHERE states.firearm_id IS NULL
		   OR events.id IS NULL
		   OR states.status != events.to_status
		   OR COALESCE(states.current_location_id, '') != COALESCE(events.to_location_id, '')
		   OR COALESCE(states.current_custodian_contact_id, '') != CASE
		       WHEN events.to_status IN ('with_gunsmith', 'on_consignment') THEN COALESCE(events.custodian_contact_id, '')
		       ELSE ''
		   END
		   OR states.version != (SELECT COUNT(*) FROM firearm_possession_events counted WHERE counted.firearm_id = records.id)
		   OR states.last_event_id != (
		       SELECT latest.id FROM firearm_possession_events latest
		       WHERE latest.firearm_id = records.id
		       ORDER BY latest.recorded_at DESC, latest.id DESC LIMIT 1
		   )
	`).Scan(&mismatches); err != nil {
		return fmt.Errorf("verify possession projection: %w", err)
	}
	if mismatches != 0 {
		return fmt.Errorf("tenant backup has %d inconsistent possession projections", mismatches)
	}
	return nil
}

func activeTenantIDs(ctx context.Context, controlPath string) ([]string, error) {
	databaseURL := url.URL{Scheme: "file", Path: controlPath}
	query := databaseURL.Query()
	query.Set("mode", "ro")
	databaseURL.RawQuery = query.Encode()
	db, err := sql.Open("sqlite", databaseURL.String())
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT organization_id FROM tenant_databases WHERE status = 'active' ORDER BY organization_id`)
	if err != nil {
		return nil, fmt.Errorf("read backup tenant registry: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, rows.Err()
}

func copyPrivateFile(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open restore source: %w", err)
	}
	defer input.Close()
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create restored database: %w", err)
	}
	if _, err := io.Copy(output, input); err != nil {
		_ = output.Close()
		return fmt.Errorf("copy restored database: %w", err)
	}
	if err := output.Sync(); err != nil {
		_ = output.Close()
		return fmt.Errorf("sync restored database: %w", err)
	}
	if err := output.Close(); err != nil {
		return fmt.Errorf("close restored database: %w", err)
	}
	return nil
}

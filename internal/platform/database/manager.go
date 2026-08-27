package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pressly/goose/v3"
	"modernc.org/sqlite"
)

const (
	controlDatabaseName = "control.sqlite"
	defaultBusyTimeout  = 5 * time.Second
)

//go:embed migrations/control/*.sql migrations/tenant/*.sql
var migrationFiles embed.FS

var migrationMu sync.Mutex

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("joeffl_sha256", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		var value []byte
		switch typed := args[0].(type) {
		case string:
			value = []byte(typed)
		case []byte:
			value = typed
		default:
			return nil, fmt.Errorf("joeffl_sha256 requires text or blob input")
		}
		digest := sha256.Sum256(value)
		return digest[:], nil
	})
}

type Options struct {
	DataDir          string
	MaxTenantHandles int
	BusyTimeout      time.Duration
}

type Manager struct {
	control     *sql.DB
	dataDir     string
	tenantDir   string
	busyTimeout time.Duration
	tenantSlots chan struct{}
	backupMu    sync.Mutex
}

type TenantStore struct {
	db             *sql.DB
	organizationID string
	release        func()
	closeOnce      sync.Once
}

func Open(ctx context.Context, options Options) (*Manager, error) {
	if options.DataDir == "" {
		return nil, errors.New("database data directory must not be empty")
	}
	if options.MaxTenantHandles < 1 {
		return nil, errors.New("maximum tenant handles must be at least one")
	}
	if options.BusyTimeout <= 0 {
		options.BusyTimeout = defaultBusyTimeout
	}

	dataDir, err := filepath.Abs(options.DataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve database data directory: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create database data directory: %w", err)
	}

	tenantDir := filepath.Join(dataDir, "tenants")
	if err := os.MkdirAll(tenantDir, 0o700); err != nil {
		return nil, fmt.Errorf("create tenant database directory: %w", err)
	}
	tenantDir, err = filepath.EvalSymlinks(tenantDir)
	if err != nil {
		return nil, fmt.Errorf("resolve tenant database directory: %w", err)
	}

	control, err := openSQLite(ctx, filepath.Join(dataDir, controlDatabaseName), options.BusyTimeout)
	if err != nil {
		return nil, fmt.Errorf("open control database: %w", err)
	}
	if err := migrate(ctx, control, "migrations/control"); err != nil {
		_ = control.Close()
		return nil, fmt.Errorf("migrate control database: %w", err)
	}

	return &Manager{
		control:     control,
		dataDir:     dataDir,
		tenantDir:   tenantDir,
		busyTimeout: options.BusyTimeout,
		tenantSlots: make(chan struct{}, options.MaxTenantHandles),
	}, nil
}

func (manager *Manager) Control() *sql.DB {
	return manager.control
}

func (manager *Manager) ProvisionTenant(ctx context.Context, organizationID string) error {
	if !validOrganizationID(organizationID) {
		return errors.New("organization ID must be a canonical UUID")
	}

	filename := organizationID + ".sqlite"
	_, err := manager.control.ExecContext(ctx, `
		INSERT INTO tenant_databases (organization_id, filename, status)
		VALUES (?, ?, 'provisioning')
		ON CONFLICT (organization_id) DO NOTHING
	`, organizationID, filename)
	if err != nil {
		return fmt.Errorf("register tenant database: %w", err)
	}

	store, err := manager.openTenantFile(ctx, organizationID, filename)
	if err != nil {
		_, _ = manager.control.ExecContext(ctx, `UPDATE tenant_databases SET status = 'failed' WHERE organization_id = ?`, organizationID)
		return err
	}
	if err := store.Close(); err != nil {
		return fmt.Errorf("close provisioned tenant database: %w", err)
	}

	if _, err := manager.control.ExecContext(ctx, `
		UPDATE tenant_databases
		SET status = 'active', updated_at = CURRENT_TIMESTAMP
		WHERE organization_id = ?
	`, organizationID); err != nil {
		return fmt.Errorf("activate tenant database: %w", err)
	}
	return nil
}

func (manager *Manager) OpenTenant(ctx context.Context, organizationID string) (*TenantStore, error) {
	if !validOrganizationID(organizationID) {
		return nil, errors.New("organization ID must be a canonical UUID")
	}

	var filename string
	err := manager.control.QueryRowContext(ctx, `
		SELECT filename
		FROM tenant_databases
		WHERE organization_id = ? AND status = 'active'
	`, organizationID).Scan(&filename)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("active tenant database not found")
	}
	if err != nil {
		return nil, fmt.Errorf("resolve tenant database: %w", err)
	}
	if filename != organizationID+".sqlite" {
		return nil, errors.New("tenant database registry contains an invalid filename")
	}

	return manager.openTenantFile(ctx, organizationID, filename)
}

func (manager *Manager) Health(ctx context.Context) error {
	if err := manager.control.PingContext(ctx); err != nil {
		return fmt.Errorf("ping control database: %w", err)
	}
	return quickCheck(ctx, manager.control)
}

func (manager *Manager) Close() error {
	return manager.control.Close()
}

func (manager *Manager) openTenantFile(ctx context.Context, organizationID, filename string) (*TenantStore, error) {
	select {
	case manager.tenantSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("wait for tenant database handle: %w", ctx.Err())
	}

	release := func() { <-manager.tenantSlots }
	path := filepath.Join(manager.tenantDir, filename)
	if filepath.Dir(path) != manager.tenantDir {
		release()
		return nil, errors.New("tenant database path escapes the data directory")
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		release()
		return nil, errors.New("tenant database must not be a symbolic link")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		release()
		return nil, fmt.Errorf("inspect tenant database path: %w", err)
	}

	db, err := openSQLite(ctx, path, manager.busyTimeout)
	if err != nil {
		release()
		return nil, fmt.Errorf("open tenant database: %w", err)
	}
	if err := migrate(ctx, db, "migrations/tenant"); err != nil {
		_ = db.Close()
		release()
		return nil, fmt.Errorf("migrate tenant database: %w", err)
	}
	if err := bindTenant(ctx, db, organizationID); err != nil {
		_ = db.Close()
		release()
		return nil, err
	}

	return &TenantStore{db: db, organizationID: organizationID, release: release}, nil
}

func (store *TenantStore) DB() *sql.DB {
	return store.db
}

func (store *TenantStore) OrganizationID() string {
	return store.organizationID
}

func (store *TenantStore) Health(ctx context.Context) error {
	if err := store.db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping tenant database: %w", err)
	}
	return quickCheck(ctx, store.db)
}

func (store *TenantStore) Close() error {
	var err error
	store.closeOnce.Do(func() {
		err = store.db.Close()
		store.release()
	})
	return err
}

func openSQLite(ctx context.Context, path string, busyTimeout time.Duration) (*sql.DB, error) {
	databaseURL := url.URL{Scheme: "file", Path: path}
	query := databaseURL.Query()
	query.Add("_pragma", "foreign_keys(1)")
	query.Add("_pragma", "journal_mode(WAL)")
	query.Add("_pragma", "synchronous(FULL)")
	query.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", busyTimeout.Milliseconds()))
	databaseURL.RawQuery = query.Encode()

	db, err := sql.Open("sqlite", databaseURL.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(30 * time.Minute)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := verifyPragmas(ctx, db, busyTimeout); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func verifyPragmas(ctx context.Context, db *sql.DB, busyTimeout time.Duration) error {
	var foreignKeys int
	if err := db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys); err != nil || foreignKeys != 1 {
		return fmt.Errorf("verify foreign_keys pragma: value=%d error=%w", foreignKeys, err)
	}

	var journalMode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil || !strings.EqualFold(journalMode, "wal") {
		return fmt.Errorf("verify journal_mode pragma: value=%q error=%w", journalMode, err)
	}

	var synchronous int
	if err := db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&synchronous); err != nil || synchronous != 2 {
		return fmt.Errorf("verify synchronous pragma: value=%d error=%w", synchronous, err)
	}

	var actualBusyTimeout int
	if err := db.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&actualBusyTimeout); err != nil || actualBusyTimeout != int(busyTimeout.Milliseconds()) {
		return fmt.Errorf("verify busy_timeout pragma: value=%d error=%w", actualBusyTimeout, err)
	}
	return nil
}

func migrate(ctx context.Context, db *sql.DB, directory string) error {
	migrationMu.Lock()
	defer migrationMu.Unlock()

	goose.SetBaseFS(migrationFiles)
	if err := goose.SetDialect("sqlite3"); err != nil {
		return err
	}
	return goose.UpContext(ctx, db, directory)
}

func bindTenant(ctx context.Context, db *sql.DB, organizationID string) error {
	if _, err := db.ExecContext(ctx, `
		INSERT INTO tenant_metadata (singleton, organization_id)
		VALUES (1, ?)
		ON CONFLICT (singleton) DO NOTHING
	`, organizationID); err != nil {
		return fmt.Errorf("bind tenant database: %w", err)
	}

	var storedOrganizationID string
	if err := db.QueryRowContext(ctx, `SELECT organization_id FROM tenant_metadata WHERE singleton = 1`).Scan(&storedOrganizationID); err != nil {
		return fmt.Errorf("read tenant database binding: %w", err)
	}
	if storedOrganizationID != organizationID {
		return errors.New("tenant database is bound to a different organization")
	}
	return nil
}

func quickCheck(ctx context.Context, db *sql.DB) error {
	var result string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&result); err != nil {
		return fmt.Errorf("run SQLite quick check: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("SQLite quick check failed: %s", result)
	}
	return nil
}

func validOrganizationID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if character != '-' {
				return false
			}
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}

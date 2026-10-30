package database

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/pressly/goose/v3"
)

const (
	mariaDBMigrationDirectory = "migrations/mariadb"
	mariaDBStrictSQLMode      = "STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"
)

//go:embed migrations/mariadb/*.sql
var mariaDBMigrationFiles embed.FS
var migrationMu sync.Mutex

type MariaDBOptions struct {
	Address               string
	Database              string
	Username              string
	Password              string
	TLSMode               string
	TLSCAFile             string
	TLSServerName         string
	ConnectTimeout        time.Duration
	ReadTimeout           time.Duration
	WriteTimeout          time.Duration
	MaxOpenConnections    int
	MaxIdleConnections    int
	ConnectionMaxLifetime time.Duration
	Migrate               bool
}

type MariaDBManager struct {
	db *sql.DB
}

type TenantStore struct {
	db             *sql.DB
	organizationID string
}

func OpenMariaDB(ctx context.Context, options MariaDBOptions) (*MariaDBManager, error) {
	if err := validateMariaDBOptions(options); err != nil {
		return nil, err
	}

	tlsConfig, err := buildMariaDBTLSConfig(options)
	if err != nil {
		return nil, err
	}

	driverConfig := mysql.NewConfig()
	driverConfig.User = strings.TrimSpace(options.Username)
	driverConfig.Passwd = options.Password
	driverConfig.Net = "tcp"
	driverConfig.Addr = strings.TrimSpace(options.Address)
	driverConfig.DBName = strings.TrimSpace(options.Database)
	driverConfig.Params = map[string]string{
		"charset":      "utf8mb4",
		"sql_mode":     "'" + mariaDBStrictSQLMode + "'",
		"time_zone":    "'+00:00'",
		"tx_isolation": "'READ-COMMITTED'",
	}
	driverConfig.Collation = "utf8mb4_bin"
	driverConfig.Loc = time.UTC
	driverConfig.TLS = tlsConfig
	driverConfig.Timeout = options.ConnectTimeout
	driverConfig.ReadTimeout = options.ReadTimeout
	driverConfig.WriteTimeout = options.WriteTimeout
	driverConfig.MultiStatements = false
	driverConfig.ParseTime = false
	driverConfig.RejectReadOnly = true

	connector, err := mysql.NewConnector(driverConfig)
	if err != nil {
		return nil, fmt.Errorf("configure MariaDB connection: %w", err)
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(options.MaxOpenConnections)
	db.SetMaxIdleConns(options.MaxIdleConnections)
	db.SetConnMaxLifetime(options.ConnectionMaxLifetime)

	closeWithError := func(openErr error) (*MariaDBManager, error) {
		_ = db.Close()
		return nil, openErr
	}
	if err := db.PingContext(ctx); err != nil {
		return closeWithError(fmt.Errorf("connect to MariaDB: %w", err))
	}
	if err := verifyMariaDBSession(ctx, db); err != nil {
		return closeWithError(err)
	}
	if options.Migrate {
		if err := MigrateMariaDB(ctx, db); err != nil {
			return closeWithError(fmt.Errorf("migrate MariaDB schema: %w", err))
		}
	}
	if err := verifyMariaDBSchema(ctx, db); err != nil {
		return closeWithError(err)
	}

	manager := &MariaDBManager{db: db}
	if err := manager.Health(ctx); err != nil {
		return closeWithError(err)
	}
	return manager, nil
}

func MigrateMariaDB(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("MariaDB database must not be nil")
	}

	migrationMu.Lock()
	defer migrationMu.Unlock()

	goose.SetBaseFS(mariaDBMigrationFiles)
	if err := goose.SetDialect("mysql"); err != nil {
		return fmt.Errorf("set MariaDB migration dialect: %w", err)
	}
	if err := goose.UpContext(ctx, db, mariaDBMigrationDirectory); err != nil {
		return fmt.Errorf("apply MariaDB migrations: %w", err)
	}
	return nil
}

func (manager *MariaDBManager) DB() *sql.DB {
	return manager.db
}

func (manager *MariaDBManager) Control() *sql.DB {
	return manager.db
}

func (store *TenantStore) DB() *sql.DB {
	return store.db
}

func (store *TenantStore) OrganizationID() string {
	return store.organizationID
}

func (store *TenantStore) Health(ctx context.Context) error {
	if err := store.db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping organization database: %w", err)
	}
	var result int
	if err := store.db.QueryRowContext(ctx, `SELECT 1`).Scan(&result); err != nil {
		return fmt.Errorf("query organization database health check: %w", err)
	}
	if result != 1 {
		return fmt.Errorf("organization database health check returned %d", result)
	}
	return nil
}

func (store *TenantStore) Close() error {
	return nil
}

func (manager *MariaDBManager) Health(ctx context.Context) error {
	if err := manager.db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping MariaDB: %w", err)
	}
	var result int
	if err := manager.db.QueryRowContext(ctx, `SELECT 1`).Scan(&result); err != nil {
		return fmt.Errorf("query MariaDB health check: %w", err)
	}
	if result != 1 {
		return fmt.Errorf("MariaDB health check returned %d", result)
	}
	return nil
}

func (manager *MariaDBManager) ForOrganization(ctx context.Context, organizationID string) (*TenantStore, error) {
	if !validOrganizationID(organizationID) {
		return nil, errors.New("organization ID must be a canonical UUID")
	}

	var storedOrganizationID string
	err := manager.db.QueryRowContext(ctx, `
		SELECT id
		FROM organizations
		WHERE id = ? AND status = 'active'
	`, organizationID).Scan(&storedOrganizationID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("active organization not found")
	}
	if err != nil {
		return nil, fmt.Errorf("resolve active organization: %w", err)
	}
	if storedOrganizationID != organizationID {
		return nil, errors.New("resolved organization does not match requested organization")
	}
	return &TenantStore{db: manager.db, organizationID: storedOrganizationID}, nil
}

func (manager *MariaDBManager) OpenTenant(ctx context.Context, organizationID string) (*TenantStore, error) {
	return manager.ForOrganization(ctx, organizationID)
}

func (manager *MariaDBManager) ProvisionOrganization(ctx context.Context, organizationID string) error {
	if !validOrganizationID(organizationID) {
		return errors.New("organization ID must be a canonical UUID")
	}

	transaction, commit, rollback, err := BeginTransaction(ctx, manager.db, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin organization provisioning: %w", err)
	}
	defer rollback()

	var status string
	err = transaction.QueryRowContext(ctx, `
		SELECT status
		FROM organizations
		WHERE id = ?
		FOR UPDATE
	`, organizationID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("organization not found")
	}
	if err != nil {
		return fmt.Errorf("resolve organization for provisioning: %w", err)
	}
	if status != "active" && status != "provisioning" {
		return errors.New("organization is not active or provisioning")
	}

	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO audit_chain_heads (organization_id)
		VALUES (?)
		ON DUPLICATE KEY UPDATE organization_id = VALUES(organization_id)
	`, organizationID); err != nil {
		return fmt.Errorf("initialize organization audit chain: %w", err)
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO organization_subscriptions (organization_id, plan, status)
		VALUES (?, 'starter', 'active')
		ON DUPLICATE KEY UPDATE organization_id = VALUES(organization_id)
	`, organizationID); err != nil {
		return fmt.Errorf("initialize organization subscription: %w", err)
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO organization_usage (organization_id)
		VALUES (?)
		ON DUPLICATE KEY UPDATE organization_id = VALUES(organization_id)
	`, organizationID); err != nil {
		return fmt.Errorf("initialize organization usage: %w", err)
	}
	if err := commit(); err != nil {
		return fmt.Errorf("commit organization provisioning: %w", err)
	}
	return nil
}

func (manager *MariaDBManager) ProvisionTenant(ctx context.Context, organizationID string) error {
	return manager.ProvisionOrganization(ctx, organizationID)
}

func (manager *MariaDBManager) Close() error {
	return manager.db.Close()
}

func validateMariaDBOptions(options MariaDBOptions) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(options.Address))
	if err != nil || host == "" || port == "" {
		return errors.New("MariaDB address must be a host:port pair")
	}
	if strings.TrimSpace(options.Database) == "" {
		return errors.New("MariaDB database must not be empty")
	}
	if strings.TrimSpace(options.Username) == "" {
		return errors.New("MariaDB username must not be empty")
	}
	if options.ConnectTimeout <= 0 || options.ReadTimeout <= 0 || options.WriteTimeout <= 0 {
		return errors.New("MariaDB connect, read, and write timeouts must be positive")
	}
	if options.MaxOpenConnections < 1 || options.MaxIdleConnections < 0 || options.MaxIdleConnections > options.MaxOpenConnections {
		return errors.New("MariaDB pool limits are invalid")
	}
	if options.ConnectionMaxLifetime <= 0 {
		return errors.New("MariaDB connection maximum lifetime must be positive")
	}
	switch options.TLSMode {
	case "", "disabled":
	case "verify-ca", "verify-full":
	}
	if options.TLSMode == "verify-full" {
		if strings.TrimSpace(options.TLSServerName) == "" {
			return errors.New("MariaDB TLS server name must not be empty in verify-full mode")
		}
	} else if options.TLSMode != "" && options.TLSMode != "disabled" && options.TLSMode != "verify-ca" {
		return errors.New("MariaDB TLS mode must be disabled, verify-ca, or verify-full")
	}
	return nil
}

func buildMariaDBTLSConfig(options MariaDBOptions) (*tls.Config, error) {
	if options.TLSMode == "" || options.TLSMode == "disabled" {
		return nil, nil
	}

	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load system certificate roots: %w", err)
	}
	if roots == nil {
		return nil, errors.New("system certificate roots are unavailable")
	}
	if strings.TrimSpace(options.TLSCAFile) != "" {
		caPEM, err := os.ReadFile(filepath.Clean(strings.TrimSpace(options.TLSCAFile)))
		if err != nil {
			return nil, fmt.Errorf("read MariaDB TLS CA file: %w", err)
		}
		if ok := roots.AppendCertsFromPEM(caPEM); !ok {
			return nil, errors.New("MariaDB TLS CA file contains no valid certificates")
		}
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		ServerName: strings.TrimSpace(options.TLSServerName),
	}
	if options.TLSMode == "verify-ca" {
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("MariaDB server provided no TLS certificate")
			}
			intermediates := x509.NewCertPool()
			for _, certificate := range state.PeerCertificates[1:] {
				intermediates.AddCert(certificate)
			}
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
				Roots:         roots,
				Intermediates: intermediates,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return err
		}
	}
	return tlsConfig, nil
}

func verifyMariaDBSession(ctx context.Context, db *sql.DB) error {
	connection, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire MariaDB connection for verification: %w", err)
	}
	defer connection.Close()

	var sqlMode, timeZone, isolation, characterSet, collation string
	if err := connection.QueryRowContext(ctx, `
		SELECT @@SESSION.sql_mode,
		       @@SESSION.time_zone,
		       @@SESSION.tx_isolation,
		       @@SESSION.character_set_connection,
		       @@SESSION.collation_connection
	`).Scan(&sqlMode, &timeZone, &isolation, &characterSet, &collation); err != nil {
		return fmt.Errorf("read MariaDB session settings: %w", err)
	}
	if normalizeSQLMode(sqlMode) != mariaDBStrictSQLMode {
		return fmt.Errorf("verify MariaDB SQL mode: got %q", sqlMode)
	}
	if timeZone != "+00:00" {
		return fmt.Errorf("verify MariaDB time zone: got %q", timeZone)
	}
	if !strings.EqualFold(strings.ReplaceAll(isolation, "_", "-"), "READ-COMMITTED") {
		return fmt.Errorf("verify MariaDB transaction isolation: got %q", isolation)
	}
	if !strings.EqualFold(characterSet, "utf8mb4") || !strings.EqualFold(collation, "utf8mb4_bin") {
		return fmt.Errorf("verify MariaDB character settings: charset=%q collation=%q", characterSet, collation)
	}
	return nil
}

func normalizeSQLMode(value string) string {
	parts := strings.Split(strings.ToUpper(value), ",")
	for index := range parts {
		parts[index] = strings.TrimSpace(parts[index])
	}
	return strings.Join(parts, ",")
}

func verifyMariaDBSchema(ctx context.Context, db *sql.DB) error {
	wantVersion, err := latestEmbeddedMariaDBVersion()
	if err != nil {
		return err
	}

	var version int64
	var applied bool
	err = db.QueryRowContext(ctx, `
		SELECT version_id, is_applied
		FROM goose_db_version
		ORDER BY id DESC
		LIMIT 1
	`).Scan(&version, &applied)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("MariaDB schema version is missing")
	}
	if err != nil {
		return fmt.Errorf("read MariaDB schema version: %w", err)
	}
	if !applied || version != wantVersion {
		return fmt.Errorf("MariaDB schema version is %d (applied=%t), want %d", version, applied, wantVersion)
	}
	return nil
}

func latestEmbeddedMariaDBVersion() (int64, error) {
	entries, err := mariaDBMigrationFiles.ReadDir(mariaDBMigrationDirectory)
	if err != nil {
		return 0, fmt.Errorf("read embedded MariaDB migrations: %w", err)
	}
	var latest int64
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" {
			continue
		}
		prefix, _, ok := strings.Cut(entry.Name(), "_")
		if !ok {
			return 0, fmt.Errorf("invalid MariaDB migration filename %q", entry.Name())
		}
		version, err := strconv.ParseInt(prefix, 10, 64)
		if err != nil || version < 1 {
			return 0, fmt.Errorf("invalid MariaDB migration filename %q", entry.Name())
		}
		if version > latest {
			latest = version
		}
	}
	if latest == 0 {
		return 0, errors.New("no embedded MariaDB migrations found")
	}
	return latest, nil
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

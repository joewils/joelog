package database

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
)

const (
	mariaDBFirstOrganizationID  = "018f1f70-2e7a-7b24-8b50-aaaaaaaaaaaa"
	mariaDBSecondOrganizationID = "018f1f70-2e7a-7b24-8b50-bbbbbbbbbbbb"
	mariaDBInactiveOrganization = "018f1f70-2e7a-7b24-8b50-cccccccccccc"
)

func TestMariaDBTLSVerifyCAAcceptsCertificateWithoutNames(t *testing.T) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	certificateTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "NFSN MariaDB"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, certificateTemplate, certificateTemplate, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		t.Fatalf("parse test certificate: %v", err)
	}
	caFile := t.TempDir() + "/mariadb-ca.pem"
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}), 0o600); err != nil {
		t.Fatalf("write test CA: %v", err)
	}

	options := MariaDBOptions{TLSMode: "verify-ca", TLSCAFile: caFile}
	tlsConfig, err := buildMariaDBTLSConfig(options)
	if err != nil {
		t.Fatalf("build verify-ca TLS config: %v", err)
	}
	if err := tlsConfig.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}}); err != nil {
		t.Fatalf("verify trusted certificate without DNS names: %v", err)
	}

	options.TLSMode = "verify-full"
	options.TLSServerName = "joeffl.db"
	tlsConfig, err = buildMariaDBTLSConfig(options)
	if err != nil {
		t.Fatalf("build verify-full TLS config: %v", err)
	}
	if _, err := certificate.Verify(x509.VerifyOptions{Roots: tlsConfig.RootCAs, DNSName: tlsConfig.ServerName}); err == nil {
		t.Fatal("expected verify-full to reject certificate without DNS names")
	}
}

func TestMariaDBManager(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("MARIADB_TEST_DSN"))
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("MARIADB_SPIKE_DSN"))
	}
	if dsn == "" {
		t.Skip("set MARIADB_TEST_DSN or MARIADB_SPIKE_DSN to root credentials for a disposable MariaDB server")
	}

	rootConfig, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse MariaDB test DSN: %v", err)
	}
	if rootConfig.Net != "tcp" || rootConfig.Addr == "" || rootConfig.User == "" {
		t.Fatal("MariaDB test DSN must provide tcp root credentials")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := openMariaDBTestAdmin(t, ctx, rootConfig)
	databaseName := "joeffl_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.ExecContext(ctx, fmt.Sprintf(
		"CREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin",
		databaseName,
	)); err != nil {
		t.Fatalf("create disposable MariaDB database: %v", err)
	}
	t.Cleanup(func() {
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		if _, err := admin.ExecContext(cleanupContext, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", databaseName)); err != nil {
			t.Errorf("drop disposable MariaDB database: %v", err)
		}
	})

	options := mariaDBTestOptions(t, rootConfig, databaseName)
	if manager, err := OpenMariaDB(ctx, options); err == nil {
		_ = manager.Close()
		t.Fatal("expected startup without migrations to reject an empty database")
	}
	var tableCount int
	if err := admin.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM information_schema.tables
		WHERE table_schema = ?
	`, databaseName).Scan(&tableCount); err != nil {
		t.Fatalf("count tables after migration-disabled startup: %v", err)
	}
	if tableCount != 0 {
		t.Fatalf("migration-disabled startup created %d tables", tableCount)
	}

	options.Migrate = true
	manager, err := OpenMariaDB(ctx, options)
	if err != nil {
		t.Fatalf("open migrated MariaDB manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close MariaDB manager: %v", err)
		}
	})

	if err := manager.Health(ctx); err != nil {
		t.Fatalf("check MariaDB health: %v", err)
	}
	assertMariaDBSchema(t, ctx, manager.DB())
	assertMariaDBPooledSessions(t, ctx, manager.DB(), options.MaxOpenConnections)

	if _, err := manager.DB().ExecContext(ctx, `
		INSERT INTO organizations (id, slug, display_name, status)
		VALUES
			(?, 'mariadb-first', 'MariaDB First', 'active'),
			(?, 'mariadb-second', 'MariaDB Second', 'active'),
			(?, 'mariadb-inactive', 'MariaDB Inactive', 'provisioning')
	`, mariaDBFirstOrganizationID, mariaDBSecondOrganizationID, mariaDBInactiveOrganization); err != nil {
		t.Fatalf("create MariaDB organizations: %v", err)
	}

	for _, organizationID := range []string{mariaDBFirstOrganizationID, mariaDBSecondOrganizationID, mariaDBInactiveOrganization} {
		if err := manager.ProvisionOrganization(ctx, organizationID); err != nil {
			t.Fatalf("provision organization %s: %v", organizationID, err)
		}
	}
	if err := manager.ProvisionOrganization(ctx, mariaDBFirstOrganizationID); err != nil {
		t.Fatalf("provision organization idempotently: %v", err)
	}
	var auditHeadCount int
	if err := manager.DB().QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM audit_chain_heads
		WHERE organization_id IN (?, ?, ?)
	`, mariaDBFirstOrganizationID, mariaDBSecondOrganizationID, mariaDBInactiveOrganization).Scan(&auditHeadCount); err != nil {
		t.Fatalf("count initialized audit chain heads: %v", err)
	}
	if auditHeadCount != 3 {
		t.Fatalf("initialized audit chain heads=%d, want 3", auditHeadCount)
	}
	var entitlementCount int
	if err := manager.DB().QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM organization_subscriptions subscriptions
		JOIN organization_usage counters ON counters.organization_id = subscriptions.organization_id
		WHERE subscriptions.organization_id IN (?, ?, ?)
		  AND subscriptions.plan = 'starter'
		  AND subscriptions.status = 'active'
		  AND counters.lifetime_firearm_count = 0
		  AND counters.document_bytes = 0
		  AND counters.reserved_document_bytes = 0
	`, mariaDBFirstOrganizationID, mariaDBSecondOrganizationID, mariaDBInactiveOrganization).Scan(&entitlementCount); err != nil {
		t.Fatalf("count initialized organization entitlements: %v", err)
	}
	if entitlementCount != 3 {
		t.Fatalf("initialized organization entitlements=%d, want 3", entitlementCount)
	}

	first, err := manager.ForOrganization(ctx, mariaDBFirstOrganizationID)
	if err != nil {
		t.Fatalf("bind first organization: %v", err)
	}
	second, err := manager.ForOrganization(ctx, mariaDBSecondOrganizationID)
	if err != nil {
		t.Fatalf("bind second organization: %v", err)
	}
	if first.OrganizationID() != mariaDBFirstOrganizationID || second.OrganizationID() != mariaDBSecondOrganizationID {
		t.Fatalf("unexpected organization bindings: first=%q second=%q", first.OrganizationID(), second.OrganizationID())
	}
	if first.DB() != manager.DB() || second.DB() != manager.DB() {
		t.Fatal("MariaDB tenant stores should share the manager pool")
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close lightweight MariaDB tenant store: %v", err)
	}
	if err := manager.Health(ctx); err != nil {
		t.Fatalf("tenant store close affected manager health: %v", err)
	}

	if _, err := manager.ForOrganization(ctx, "../../other"); err == nil {
		t.Fatal("expected malformed organization ID to be rejected")
	}
	if _, err := manager.ForOrganization(ctx, mariaDBInactiveOrganization); err == nil {
		t.Fatal("expected inactive organization to be rejected")
	}
	if _, err := manager.ForOrganization(ctx, "018f1f70-2e7a-7b24-8b50-dddddddddddd"); err == nil {
		t.Fatal("expected missing organization to be rejected")
	}
}

func TestMariaDBRemovesDocumentScanningMetadataFromVersionOne(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("MARIADB_TEST_DSN"))
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("MARIADB_SPIKE_DSN"))
	}
	if dsn == "" {
		t.Skip("set MARIADB_TEST_DSN or MARIADB_SPIKE_DSN to root credentials for a disposable MariaDB server")
	}
	rootConfig, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse MariaDB test DSN: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := openMariaDBTestAdmin(t, ctx, rootConfig)
	databaseName := "joeffl_upgrade_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.ExecContext(ctx, fmt.Sprintf("CREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin", databaseName)); err != nil {
		t.Fatalf("create upgrade test database: %v", err)
	}
	t.Cleanup(func() {
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		if _, err := admin.ExecContext(cleanupContext, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", databaseName)); err != nil {
			t.Errorf("drop upgrade test database: %v", err)
		}
	})

	databaseConfig := rootConfig.Clone()
	databaseConfig.DBName = databaseName
	databaseConfig.MultiStatements = false
	connector, err := mysql.NewConnector(databaseConfig)
	if err != nil {
		t.Fatalf("configure upgrade test connection: %v", err)
	}
	db := sql.OpenDB(connector)
	t.Cleanup(func() { _ = db.Close() })

	migrationMu.Lock()
	goose.SetBaseFS(mariaDBMigrationFiles)
	if err := goose.SetDialect("mysql"); err != nil {
		migrationMu.Unlock()
		t.Fatalf("set migration dialect: %v", err)
	}
	err = goose.UpToContext(ctx, db, mariaDBMigrationDirectory, 1)
	migrationMu.Unlock()
	if err != nil {
		t.Fatalf("apply MariaDB schema version 1: %v", err)
	}

	connection, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("acquire upgrade seed connection: %v", err)
	}
	defer connection.Close()
	if _, err := connection.ExecContext(ctx, `SET FOREIGN_KEY_CHECKS = 0`); err != nil {
		t.Fatalf("disable foreign key checks for legacy seed: %v", err)
	}
	_, seedErr := connection.ExecContext(ctx, `
		INSERT INTO documents (
			organization_id, id, firearm_id, original_filename, content_type, byte_size,
			content_sha256, storage_key, scan_engine, scan_result, uploaded_by_user_id, retention_until
		) VALUES (?, ?, ?, 'legacy.pdf', 'application/pdf', 1, UNHEX(REPEAT('00', 32)), ?, 'clamav', 'clean', ?, '9999-12-31T23:59:59Z')
	`, mariaDBFirstOrganizationID, mariaDBSecondOrganizationID, mariaDBInactiveOrganization, "legacy/document", mariaDBFirstOrganizationID)
	if _, err := connection.ExecContext(ctx, `SET FOREIGN_KEY_CHECKS = 1`); err != nil {
		t.Fatalf("restore foreign key checks after legacy seed: %v", err)
	}
	if seedErr != nil {
		t.Fatalf("seed version 1 document: %v", seedErr)
	}

	if err := MigrateMariaDB(ctx, db); err != nil {
		t.Fatalf("upgrade MariaDB schema: %v", err)
	}
	var scannerColumns, documentRows int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM information_schema.columns
		WHERE table_schema = ? AND table_name = 'documents' AND column_name IN ('scan_engine', 'scan_result')
	`, databaseName).Scan(&scannerColumns); err != nil {
		t.Fatalf("count scanner columns after upgrade: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM documents WHERE id = ?`, mariaDBSecondOrganizationID).Scan(&documentRows); err != nil {
		t.Fatalf("count legacy documents after upgrade: %v", err)
	}
	if scannerColumns != 0 || documentRows != 1 {
		t.Fatalf("upgrade left scanner columns=%d document rows=%d", scannerColumns, documentRows)
	}
}

func openMariaDBTestAdmin(t *testing.T, ctx context.Context, rootConfig *mysql.Config) *sql.DB {
	t.Helper()
	adminConfig := rootConfig.Clone()
	adminConfig.DBName = ""
	adminConfig.MultiStatements = false
	connector, err := mysql.NewConnector(adminConfig)
	if err != nil {
		t.Fatalf("configure MariaDB test administration connection: %v", err)
	}
	admin := sql.OpenDB(connector)
	admin.SetMaxOpenConns(2)
	admin.SetMaxIdleConns(2)
	admin.SetConnMaxLifetime(time.Minute)
	if err := admin.PingContext(ctx); err != nil {
		admin.Close()
		t.Fatalf("connect to MariaDB test server: %v", err)
	}
	t.Cleanup(func() {
		if err := admin.Close(); err != nil {
			t.Errorf("close MariaDB test administration connection: %v", err)
		}
	})
	return admin
}

func mariaDBTestOptions(t *testing.T, rootConfig *mysql.Config, databaseName string) MariaDBOptions {
	t.Helper()
	tlsMode := "disabled"
	serverName := ""
	if rootConfig.TLSConfig != "" && rootConfig.TLSConfig != "false" {
		if rootConfig.TLSConfig == "skip-verify" || rootConfig.TLSConfig == "preferred" {
			t.Fatalf("MariaDB test DSN uses insecure TLS mode %q", rootConfig.TLSConfig)
		}
		tlsMode = "verify-full"
		var err error
		serverName, _, err = net.SplitHostPort(rootConfig.Addr)
		if err != nil {
			t.Fatalf("parse MariaDB test address for TLS: %v", err)
		}
	}
	return MariaDBOptions{
		Address:               rootConfig.Addr,
		Database:              databaseName,
		Username:              rootConfig.User,
		Password:              rootConfig.Passwd,
		TLSMode:               tlsMode,
		TLSServerName:         serverName,
		ConnectTimeout:        5 * time.Second,
		ReadTimeout:           15 * time.Second,
		WriteTimeout:          15 * time.Second,
		MaxOpenConnections:    4,
		MaxIdleConnections:    4,
		ConnectionMaxLifetime: time.Minute,
	}
}

func assertMariaDBSchema(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	var version int64
	var applied bool
	if err := db.QueryRowContext(ctx, `
		SELECT version_id, is_applied
		FROM goose_db_version
		ORDER BY id DESC
		LIMIT 1
	`).Scan(&version, &applied); err != nil {
		t.Fatalf("read migrated MariaDB schema version: %v", err)
	}
	wantVersion, err := latestEmbeddedMariaDBVersion()
	if err != nil {
		t.Fatalf("read latest embedded MariaDB version: %v", err)
	}
	if version != wantVersion || !applied {
		t.Fatalf("MariaDB schema version=%d applied=%t, want version=%d applied=true", version, applied, wantVersion)
	}
	var engine, collation string
	if err := db.QueryRowContext(ctx, `
		SELECT ENGINE, TABLE_COLLATION
		FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'organizations'
	`).Scan(&engine, &collation); err != nil {
		t.Fatalf("read MariaDB organizations table metadata: %v", err)
	}
	if !strings.EqualFold(engine, "InnoDB") || !strings.EqualFold(collation, "utf8mb4_bin") {
		t.Fatalf("organizations table engine=%q collation=%q", engine, collation)
	}
}

func assertMariaDBPooledSessions(t *testing.T, ctx context.Context, db *sql.DB, count int) {
	t.Helper()
	connections := make([]*sql.Conn, 0, count)
	for range count {
		connection, err := db.Conn(ctx)
		if err != nil {
			t.Fatalf("acquire pooled MariaDB connection: %v", err)
		}
		connections = append(connections, connection)
	}
	defer func() {
		for _, connection := range connections {
			connection.Close()
		}
	}()

	for index, connection := range connections {
		var sqlMode, timeZone, isolation, characterSet, collation string
		if err := connection.QueryRowContext(ctx, `
			SELECT @@SESSION.sql_mode,
			       @@SESSION.time_zone,
			       @@SESSION.tx_isolation,
			       @@SESSION.character_set_connection,
			       @@SESSION.collation_connection
		`).Scan(&sqlMode, &timeZone, &isolation, &characterSet, &collation); err != nil {
			t.Fatalf("read MariaDB session %d settings: %v", index, err)
		}
		if normalizeSQLMode(sqlMode) != mariaDBStrictSQLMode || timeZone != "+00:00" || !strings.EqualFold(isolation, "READ-COMMITTED") {
			t.Fatalf("MariaDB session %d mode=%q time_zone=%q isolation=%q", index, sqlMode, timeZone, isolation)
		}
		if !strings.EqualFold(characterSet, "utf8mb4") || !strings.EqualFold(collation, "utf8mb4_bin") {
			t.Fatalf("MariaDB session %d charset=%q collation=%q", index, characterSet, collation)
		}
	}
}

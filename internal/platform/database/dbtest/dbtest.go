package dbtest

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

func OpenMariaDB(t testing.TB) *platformdb.MariaDBManager {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("MARIADB_TEST_DSN"))
	if dsn == "" {
		t.Skip("set MARIADB_TEST_DSN or run make test")
	}
	rootConfig, err := mysql.ParseDSN(dsn)
	if err != nil || rootConfig.Net != "tcp" || rootConfig.Addr == "" || rootConfig.User == "" {
		t.Fatal("MARIADB_TEST_DSN must contain valid TCP administration credentials")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	adminConfig := rootConfig.Clone()
	adminConfig.DBName = ""
	adminConfig.MultiStatements = false
	connector, err := mysql.NewConnector(adminConfig)
	if err != nil {
		t.Fatalf("configure MariaDB test administrator: %v", err)
	}
	admin := sql.OpenDB(connector)
	if err := admin.PingContext(ctx); err != nil {
		admin.Close()
		t.Fatalf("connect to MariaDB test server: %v", err)
	}
	databaseName := "joeffl_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.ExecContext(ctx, fmt.Sprintf("CREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin", databaseName)); err != nil {
		admin.Close()
		t.Fatalf("create MariaDB test database: %v", err)
	}
	host, _, err := net.SplitHostPort(rootConfig.Addr)
	if err != nil {
		t.Fatalf("parse MariaDB test address: %v", err)
	}
	tlsMode := "disabled"
	serverName := ""
	if rootConfig.TLSConfig != "" && rootConfig.TLSConfig != "false" {
		if rootConfig.TLSConfig == "skip-verify" || rootConfig.TLSConfig == "preferred" {
			t.Fatalf("MARIADB_TEST_DSN uses insecure TLS mode %q", rootConfig.TLSConfig)
		}
		tlsMode = "verify-full"
		serverName = host
	}
	manager, err := platformdb.OpenMariaDB(ctx, platformdb.MariaDBOptions{
		Address: rootConfig.Addr, Database: databaseName, Username: rootConfig.User, Password: rootConfig.Passwd,
		TLSMode: tlsMode, TLSServerName: serverName, ConnectTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second,
		MaxOpenConnections: 8, MaxIdleConnections: 4, ConnectionMaxLifetime: time.Minute, Migrate: true,
	})
	if err != nil {
		_, _ = admin.ExecContext(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", databaseName))
		admin.Close()
		t.Fatalf("open MariaDB test database: %v", err)
	}
	t.Cleanup(func() {
		_ = manager.Close()
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		if _, err := admin.ExecContext(cleanupContext, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", databaseName)); err != nil {
			t.Errorf("drop MariaDB test database: %v", err)
		}
		if err := admin.Close(); err != nil {
			t.Errorf("close MariaDB test administrator: %v", err)
		}
	})
	return manager
}

package database

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
)

func TestMCPRegistryMigrationPreservesLegacyCredentials(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("MARIADB_TEST_DSN"))
	if dsn == "" {
		t.Skip("set MARIADB_TEST_DSN or run make test")
	}
	root, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := openMariaDBTestAdmin(t, ctx, root)
	name := "joeffl_mcp_upgrade_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.ExecContext(ctx, fmt.Sprintf("CREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin", name)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(cleanup, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", name)); err != nil {
			t.Error(err)
		}
	})
	cfg := root.Clone()
	cfg.DBName, cfg.MultiStatements = name, false
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	migrationMu.Lock()
	goose.SetBaseFS(mariaDBMigrationFiles)
	err = goose.SetDialect("mysql")
	if err == nil {
		err = goose.UpToContext(ctx, db, mariaDBMigrationDirectory, 9)
	}
	migrationMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	user, grant, token := uuid.NewString(), uuid.NewString(), uuid.NewString()
	if _, err := db.ExecContext(ctx, `INSERT INTO users (id, email, display_name) VALUES (?, ?, 'Legacy OAuth')`, user, user+"@example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO mcp_oauth_grants
		(id, user_id, client_id, client_name, scopes, organization_ids, created_at, expires_at)
		VALUES (?, ?, 'claude-desktop', 'Claude', 'identity:read', '[]', 1, 2000000000)`, grant, user); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO mcp_oauth_tokens
		(id, grant_id, access_digest, refresh_digest, token_data, created_at, expires_at)
		VALUES (?, ?, UNHEX(SHA2('legacy-access',256)), UNHEX(SHA2('legacy-refresh',256)), '{"client_id":"claude-desktop"}', 1, 2000000000)`, token, grant); err != nil {
		t.Fatal(err)
	}
	if err := MigrateMariaDB(ctx, db); err != nil {
		t.Fatal(err)
	}
	var kept, clients int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_oauth_tokens t JOIN mcp_oauth_grants g ON g.id = t.grant_id
		WHERE t.id = ? AND g.client_id = 'claude-desktop' AND g.revoked_at IS NULL
		AND t.access_digest = UNHEX(SHA2('legacy-access',256)) AND t.refresh_digest = UNHEX(SHA2('legacy-refresh',256))
		AND t.token_data = '{"client_id":"claude-desktop"}'`, token).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("migration changed legacy credentials: count=%d error=%v", kept, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_oauth_clients`).Scan(&clients); err != nil || clients != 0 {
		t.Fatal("migration invented a callback registration from legacy grants")
	}
	if err := verifyMariaDBSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
}

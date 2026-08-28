package mariadbspike

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

//go:embed schema.sql
var schemaFS embed.FS

const (
	organizationA      = "00000000-0000-0000-0000-000000000001"
	organizationB      = "00000000-0000-0000-0000-000000000002"
	sharedFirearmID    = "00000000-0000-0000-0000-000000000010"
	tenantAOnlyFirearm = "00000000-0000-0000-0000-000000000011"
	committedEventID   = "00000000-0000-0000-0000-000000000020"
	failedEventID      = "00000000-0000-0000-0000-000000000021"
	crossTenantEventID = "00000000-0000-0000-0000-000000000022"
	strictSQLMode      = "STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"
)

var errVersionConflict = errors.New("optimistic version conflict")

func TestTenantSchemaAndTransactions(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("MARIADB_SPIKE_DSN"))
	if dsn == "" {
		t.Skip("set MARIADB_SPIKE_DSN to a disposable MariaDB database or run make mariadb-spike")
	}

	database, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatalf("open MariaDB: %v", err)
	}
	database.SetMaxOpenConns(6)
	database.SetMaxIdleConns(6)
	t.Cleanup(func() { database.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := database.PingContext(ctx); err != nil {
		t.Fatalf("ping MariaDB: %v", err)
	}
	schema, err := schemaFS.ReadFile("schema.sql")
	if err != nil {
		t.Fatalf("read spike schema: %v", err)
	}
	if _, err := database.ExecContext(ctx, string(schema)); err != nil {
		t.Fatalf("apply spike schema (DSN must enable multiStatements): %v", err)
	}
	t.Cleanup(func() {
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_, _ = database.ExecContext(cleanupContext, `
			DROP TABLE IF EXISTS spike_possession_states;
			DROP TABLE IF EXISTS spike_possession_events;
			DROP TABLE IF EXISTS spike_firearms;
			DROP TABLE IF EXISTS spike_organizations;
		`)
	})

	seedSpike(t, ctx, database)
	assertSessionAndEngine(t, ctx, database)

	t.Run("composite foreign key rejects cross-tenant relationship", func(t *testing.T) {
		_, err := database.ExecContext(ctx, `
			INSERT INTO spike_possession_events
			    (organization_id, id, firearm_id, from_version, to_version, to_status)
			VALUES (?, ?, ?, 1, 2, 'in_transit')
		`, organizationB, crossTenantEventID, tenantAOnlyFirearm)
		var databaseError *mysql.MySQLError
		if !errors.As(err, &databaseError) || databaseError.Number != 1452 {
			t.Fatalf("expected foreign-key error 1452, got %v", err)
		}
	})

	t.Run("event and projection commit atomically", func(t *testing.T) {
		if err := applyPossessionChange(ctx, database, organizationA, sharedFirearmID, committedEventID, 1, "in_transit"); err != nil {
			t.Fatalf("apply possession change: %v", err)
		}
		var status, lastEventID string
		var version uint64
		if err := database.QueryRowContext(ctx, `
			SELECT status, version, last_event_id
			FROM spike_possession_states
			WHERE organization_id = ? AND firearm_id = ?
		`, organizationA, sharedFirearmID).Scan(&status, &version, &lastEventID); err != nil {
			t.Fatalf("read committed projection: %v", err)
		}
		if status != "in_transit" || version != 2 || lastEventID != committedEventID {
			t.Fatalf("unexpected projection: status=%q version=%d event=%q", status, version, lastEventID)
		}
		var eventCount int
		if err := database.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM spike_possession_events
			WHERE organization_id = ? AND id = ?
		`, organizationA, committedEventID).Scan(&eventCount); err != nil || eventCount != 1 {
			t.Fatalf("committed event count=%d error=%v", eventCount, err)
		}
	})

	t.Run("stale optimistic update affects zero rows", func(t *testing.T) {
		connection, err := configuredConnection(ctx, database)
		if err != nil {
			t.Fatalf("configure stale update: %v", err)
		}
		defer connection.Close()
		transaction, err := connection.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin stale update: %v", err)
		}
		defer transaction.Rollback()
		result, err := transaction.ExecContext(ctx, `
			UPDATE spike_possession_states
			SET status = 'stored', version = version + 1
			WHERE organization_id = ? AND firearm_id = ? AND version = 1
		`, organizationA, sharedFirearmID)
		if err != nil {
			t.Fatalf("execute stale update: %v", err)
		}
		affected, err := result.RowsAffected()
		if err != nil || affected != 0 {
			t.Fatalf("stale update affected=%d error=%v", affected, err)
		}
	})

	t.Run("failed change rolls back event and projection", func(t *testing.T) {
		err := applyPossessionChange(ctx, database, organizationA, sharedFirearmID, failedEventID, 99, "stored")
		if !errors.Is(err, errVersionConflict) {
			t.Fatalf("expected version conflict, got %v", err)
		}
		var eventCount int
		if err := database.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM spike_possession_events
			WHERE organization_id = ? AND id = ?
		`, organizationA, failedEventID).Scan(&eventCount); err != nil || eventCount != 0 {
			t.Fatalf("rolled-back event count=%d error=%v", eventCount, err)
		}
		var status string
		var version uint64
		if err := database.QueryRowContext(ctx, `
			SELECT status, version FROM spike_possession_states
			WHERE organization_id = ? AND firearm_id = ?
		`, organizationA, sharedFirearmID).Scan(&status, &version); err != nil {
			t.Fatalf("read projection after rollback: %v", err)
		}
		if status != "in_transit" || version != 2 {
			t.Fatalf("projection changed after rollback: status=%q version=%d", status, version)
		}
	})

	t.Run("tenant row locks remain independent", func(t *testing.T) {
		assertIndependentTenantLocks(t, ctx, database)
	})
}

func seedSpike(t *testing.T, ctx context.Context, database *sql.DB) {
	t.Helper()
	statements := []struct {
		query     string
		arguments []any
	}{
		{`INSERT INTO spike_organizations (id, display_name) VALUES (?, ?), (?, ?)`, []any{organizationA, "Tenant A", organizationB, "Tenant B"}},
		{`INSERT INTO spike_firearms (organization_id, id, serial_number) VALUES (?, ?, ?), (?, ?, ?), (?, ?, ?)`, []any{
			organizationA, sharedFirearmID, "A-SHARED", organizationB, sharedFirearmID, "B-SHARED", organizationA, tenantAOnlyFirearm, "A-ONLY",
		}},
		{`INSERT INTO spike_possession_states (organization_id, firearm_id, status, version) VALUES (?, ?, 'stored', 1), (?, ?, 'stored', 1)`, []any{
			organizationA, sharedFirearmID, organizationB, sharedFirearmID,
		}},
	}
	for _, statement := range statements {
		if _, err := database.ExecContext(ctx, statement.query, statement.arguments...); err != nil {
			t.Fatalf("seed spike: %v", err)
		}
	}
}

func assertSessionAndEngine(t *testing.T, ctx context.Context, database *sql.DB) {
	t.Helper()
	connection, err := configuredConnection(ctx, database)
	if err != nil {
		t.Fatalf("configure MariaDB session: %v", err)
	}
	defer connection.Close()
	var isolation, mode, timeZone string
	if err := connection.QueryRowContext(ctx, `SELECT @@SESSION.tx_isolation, @@SESSION.sql_mode, @@SESSION.time_zone`).Scan(&isolation, &mode, &timeZone); err != nil {
		t.Fatalf("read MariaDB session settings: %v", err)
	}
	if !strings.EqualFold(isolation, "READ-COMMITTED") || !strings.Contains(strings.ToUpper(mode), "STRICT_TRANS_TABLES") || timeZone != "+00:00" {
		t.Fatalf("unexpected session settings: isolation=%q mode=%q time_zone=%q", isolation, mode, timeZone)
	}
	var engine string
	if err := connection.QueryRowContext(ctx, `
		SELECT ENGINE FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'spike_possession_states'
	`).Scan(&engine); err != nil {
		t.Fatalf("read spike table engine: %v", err)
	}
	if !strings.EqualFold(engine, "InnoDB") {
		t.Fatalf("spike table engine=%q, want InnoDB", engine)
	}
}

func applyPossessionChange(ctx context.Context, database *sql.DB, organizationID, firearmID, eventID string, expectedVersion uint64, status string) error {
	connection, err := configuredConnection(ctx, database)
	if err != nil {
		return err
	}
	defer connection.Close()
	transaction, err := connection.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin possession change: %w", err)
	}
	defer transaction.Rollback()
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO spike_possession_events
		    (organization_id, id, firearm_id, from_version, to_version, to_status)
		VALUES (?, ?, ?, ?, ?, ?)
	`, organizationID, eventID, firearmID, expectedVersion, expectedVersion+1, status); err != nil {
		return fmt.Errorf("insert possession event: %w", err)
	}
	result, err := transaction.ExecContext(ctx, `
		UPDATE spike_possession_states
		SET status = ?, version = version + 1, last_event_id = ?, updated_at = CURRENT_TIMESTAMP(6)
		WHERE organization_id = ? AND firearm_id = ? AND version = ?
	`, status, eventID, organizationID, firearmID, expectedVersion)
	if err != nil {
		return fmt.Errorf("update possession projection: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read affected projection rows: %w", err)
	}
	if affected != 1 {
		return errVersionConflict
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit possession change: %w", err)
	}
	return nil
}

func assertIndependentTenantLocks(t *testing.T, ctx context.Context, database *sql.DB) {
	t.Helper()
	lockConnection, err := configuredConnection(ctx, database)
	if err != nil {
		t.Fatalf("configure lock holder: %v", err)
	}
	defer lockConnection.Close()
	lockTransaction, err := lockConnection.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin lock holder: %v", err)
	}
	defer lockTransaction.Rollback()
	var version uint64
	if err := lockTransaction.QueryRowContext(ctx, `
		SELECT version FROM spike_possession_states
		WHERE organization_id = ? AND firearm_id = ?
		FOR UPDATE
	`, organizationA, sharedFirearmID).Scan(&version); err != nil {
		t.Fatalf("lock tenant A row: %v", err)
	}

	updateContext, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resultChannel := make(chan error, 1)
	go func() {
		updateConnection, err := configuredConnection(updateContext, database)
		if err != nil {
			resultChannel <- err
			return
		}
		defer updateConnection.Close()
		updateTransaction, err := updateConnection.BeginTx(updateContext, nil)
		if err != nil {
			resultChannel <- err
			return
		}
		defer updateTransaction.Rollback()
		_, err = updateTransaction.ExecContext(updateContext, `
			UPDATE spike_possession_states
			SET updated_at = CURRENT_TIMESTAMP(6)
			WHERE organization_id = ? AND firearm_id = ?
		`, organizationB, sharedFirearmID)
		resultChannel <- err
	}()
	if err := <-resultChannel; err != nil {
		t.Fatalf("tenant B update blocked by tenant A row lock: %v", err)
	}
}

func configuredConnection(ctx context.Context, database *sql.DB) (*sql.Conn, error) {
	connection, err := database.Conn(ctx)
	if err != nil {
		return nil, err
	}
	statements := []string{
		"SET SESSION sql_mode = '" + strictSQLMode + "'",
		"SET SESSION time_zone = '+00:00'",
		"SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED",
	}
	for _, statement := range statements {
		if _, err := connection.ExecContext(ctx, statement); err != nil {
			connection.Close()
			return nil, fmt.Errorf("configure session: %w", err)
		}
	}
	return connection, nil
}

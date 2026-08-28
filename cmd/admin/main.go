package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/config"
	"github.com/joewils/joeffl/internal/development"
	"github.com/joewils/joeffl/internal/platform/database"
)

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, arguments []string) error {
	if len(arguments) == 0 {
		return usageError()
	}
	switch arguments[0] {
	case "seed-development":
		if len(arguments) != 1 {
			return usageError()
		}
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		if cfg.Environment != "development" && cfg.Environment != "test" {
			return errors.New("seed-development is disabled outside development and test")
		}
		manager, err := openManagerWithConfig(ctx, cfg, true)
		if err != nil {
			return err
		}
		defer manager.Close()
		result, err := development.Seed(ctx, cfg.Environment, manager)
		if err != nil {
			return err
		}
		return writeJSON(result)
	case "migrate":
		if len(arguments) != 1 {
			return usageError()
		}
		manager, err := openManager(ctx, true)
		if err != nil {
			return err
		}
		defer manager.Close()
		return writeJSON(map[string]string{"status": "migrated"})
	case "verify-audit":
		if len(arguments) != 2 {
			return usageError()
		}
		manager, err := openManager(ctx, false)
		if err != nil {
			return err
		}
		defer manager.Close()
		store, err := manager.ForOrganization(ctx, arguments[1])
		if err != nil {
			return err
		}
		defer store.Close()
		count, err := auditlog.Verify(ctx, store.DB(), store.OrganizationID())
		if err != nil {
			return err
		}
		return writeJSON(map[string]any{"organization_id": arguments[1], "verified_events": count})
	default:
		return usageError()
	}
}

func openManager(ctx context.Context, migrate bool) (*database.MariaDBManager, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	return openManagerWithConfig(ctx, cfg, migrate)
}

func openManagerWithConfig(ctx context.Context, cfg config.Config, migrate bool) (*database.MariaDBManager, error) {
	openContext, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	manager, err := database.OpenMariaDB(openContext, database.MariaDBOptions{
		Address: cfg.MariaDBAddress, Database: cfg.MariaDBName,
		Username: cfg.MariaDBUsername, Password: cfg.MariaDBPassword,
		TLSMode: cfg.MariaDBTLSMode, TLSCAFile: cfg.MariaDBTLSCAFile, TLSServerName: cfg.MariaDBServerName,
		ConnectTimeout: cfg.MariaDBConnectTime, ReadTimeout: cfg.MariaDBReadTime, WriteTimeout: cfg.MariaDBWriteTime,
		MaxOpenConnections: cfg.MariaDBMaxOpen, MaxIdleConnections: cfg.MariaDBMaxIdle,
		ConnectionMaxLifetime: cfg.MariaDBMaxLifetime,
		Migrate:               migrate,
	})
	return manager, err
}

func writeJSON(value any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func usageError() error {
	return errors.New("usage: joeffl-admin migrate | seed-development | verify-audit <organization-id>")
}

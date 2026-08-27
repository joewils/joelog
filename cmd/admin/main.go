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
	case "backup":
		if len(arguments) != 1 {
			return usageError()
		}
		cfg, manager, err := openManager(ctx)
		if err != nil {
			return err
		}
		defer manager.Close()
		path, manifest, err := manager.CreateBackup(ctx, cfg.BackupDir)
		if err != nil {
			return err
		}
		return writeJSON(map[string]any{"backup_directory": path, "manifest": manifest})
	case "verify-backup":
		if len(arguments) != 2 {
			return usageError()
		}
		manifest, err := database.VerifyBackup(ctx, arguments[1])
		if err != nil {
			return err
		}
		return writeJSON(manifest)
	case "restore-backup":
		if len(arguments) != 3 {
			return usageError()
		}
		if err := database.RestoreBackup(ctx, arguments[1], arguments[2]); err != nil {
			return err
		}
		return writeJSON(map[string]string{"restored_data_directory": arguments[2]})
	case "verify-audit":
		if len(arguments) != 2 {
			return usageError()
		}
		_, manager, err := openManager(ctx)
		if err != nil {
			return err
		}
		defer manager.Close()
		store, err := manager.OpenTenant(ctx, arguments[1])
		if err != nil {
			return err
		}
		defer store.Close()
		count, err := auditlog.Verify(ctx, store.DB())
		if err != nil {
			return err
		}
		return writeJSON(map[string]any{"organization_id": arguments[1], "verified_events": count})
	default:
		return usageError()
	}
}

func openManager(ctx context.Context) (config.Config, *database.Manager, error) {
	cfg, err := config.Load()
	if err != nil {
		return config.Config{}, nil, err
	}
	openContext, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	manager, err := database.Open(openContext, database.Options{
		DataDir: cfg.DatabaseDataDir, MaxTenantHandles: cfg.MaxTenantHandles, BusyTimeout: cfg.DatabaseBusyTime,
	})
	return cfg, manager, err
}

func writeJSON(value any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func usageError() error {
	return errors.New("usage: joeffl-admin backup | verify-backup <directory> | restore-backup <directory> <new-data-directory> | verify-audit <organization-id>")
}

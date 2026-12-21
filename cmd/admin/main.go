package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/joewils/joeffl/internal/administration"
	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/config"
	"github.com/joewils/joeffl/internal/demo"
	"github.com/joewils/joeffl/internal/development"
	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/storage"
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
		objectStore, err := storage.NewLocalStore(cfg.ObjectStorageDir)
		if err != nil {
			return err
		}
		result, err := development.Seed(ctx, cfg.Environment, manager, development.SeedOptions{
			Objects:     objectStore,
			Form4473Key: cfg.Form4473Key,
		})
		if err != nil {
			return err
		}
		return writeJSON(result)
	case "seed-demo", "reset-demo":
		if len(arguments) != 1 {
			return usageError()
		}
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		if !cfg.DemoSiteEnabled {
			return errors.New(arguments[0] + " requires DEMO_SITE_ENABLED=true")
		}
		manager, err := openManagerWithConfig(ctx, cfg, false)
		if err != nil {
			return err
		}
		defer manager.Close()
		auth, err := identity.NewAuthService(manager.Control(), cfg.MFAEncryptionKey)
		if err != nil {
			return err
		}
		objectStore, err := openObjectStore(cfg)
		if err != nil {
			return err
		}
		service, err := demo.NewService(manager, auth, demo.Options{
			OwnerEmail: cfg.DemoOwnerEmail, OwnerPassword: cfg.DemoOwnerPassword, Objects: objectStore,
		})
		if err != nil {
			return err
		}
		var result demo.Result
		if arguments[0] == "seed-demo" {
			result, err = service.Seed(ctx)
		} else {
			result, err = service.Reset(ctx, true)
		}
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
	case "grant-superuser", "revoke-superuser":
		if len(arguments) < 4 || arguments[2] != "--confirm" {
			return usageError()
		}
		manager, service, err := openAdministration(ctx)
		if err != nil {
			return err
		}
		defer manager.Close()
		reason := strings.Join(arguments[3:], " ")
		userID, err := resolveAdministrationUserID(ctx, manager, arguments[1])
		if err != nil {
			return err
		}
		if arguments[0] == "grant-superuser" {
			grant, err := service.GrantSuperuser(ctx, userID, "", reason, "cli")
			if err != nil {
				return err
			}
			return writeJSON(map[string]any{
				"status": "granted", "user_id": grant.UserID, "role": grant.Role, "granted_at": grant.GrantedAt,
			})
		}
		if err := service.RevokeSuperuser(ctx, userID, "", reason, "cli"); err != nil {
			return err
		}
		return writeJSON(map[string]any{"status": "revoked", "user_id": userID})
	case "set-user-plan":
		if len(arguments) < 5 || arguments[3] != "--confirm" {
			return usageError()
		}
		manager, service, err := openAdministration(ctx)
		if err != nil {
			return err
		}
		defer manager.Close()
		userID, err := resolveAdministrationUserID(ctx, manager, arguments[1])
		if err != nil {
			return err
		}
		plan, err := service.SetUserPlanFromConsole(ctx, administration.SetUserPlanInput{
			UserID: userID, Plan: entitlements.Plan(arguments[2]), Status: "active",
			Reason: strings.Join(arguments[4:], " "), RequestID: "cli",
		})
		if err != nil {
			return err
		}
		return writeJSON(map[string]any{
			"status": "updated", "user_id": plan.UserID, "plan": plan.Plan, "plan_status": plan.Status,
			"owned_collections": plan.OwnedCollections,
		})
	case "list-superusers":
		if len(arguments) != 1 {
			return usageError()
		}
		manager, service, err := openAdministration(ctx)
		if err != nil {
			return err
		}
		defer manager.Close()
		grants, err := service.ListGrants(ctx)
		if err != nil {
			return err
		}
		return writeJSON(grants)
	case "revoke-mcp-grants":
		if len(arguments) < 3 || arguments[1] != "--confirm" {
			return usageError()
		}
		manager, service, err := openAdministration(ctx)
		if err != nil {
			return err
		}
		defer manager.Close()
		count, err := service.RevokeAllDelegatedConnections(ctx, strings.Join(arguments[2:], " "), "cli")
		if err != nil {
			return err
		}
		return writeJSON(map[string]any{"status": "revoked", "revoked_grants": count})
	case "import-mcp-client", "disable-mcp-client", "cleanup-mcp-clients":
		confirmIndex := 1
		if arguments[0] == "disable-mcp-client" {
			confirmIndex = 2
		}
		if len(arguments) < confirmIndex+2 || arguments[confirmIndex] != "--confirm" {
			return usageError()
		}
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		manager, service, err := openAdministration(ctx)
		if err != nil {
			return err
		}
		defer manager.Close()
		reason := strings.Join(arguments[confirmIndex+1:], " ")
		switch arguments[0] {
		case "import-mcp-client":
			if err := service.ImportMCPClient(ctx, cfg.MCPClientID, cfg.MCPClientName, cfg.MCPRedirectURI, reason, "cli"); err != nil {
				return err
			}
			return writeJSON(map[string]string{"status": "imported", "client_id": cfg.MCPClientID})
		case "disable-mcp-client":
			if err := service.DisableMCPClient(ctx, arguments[1], reason, "cli"); err != nil {
				return err
			}
			return writeJSON(map[string]string{"status": "disabled", "client_id": arguments[1]})
		default:
			count, err := service.CleanupMCPClients(ctx, reason, "cli")
			if err != nil {
				return err
			}
			return writeJSON(map[string]any{"status": "cleaned", "removed_clients": count})
		}
	case "verify-platform-audit":
		if len(arguments) != 1 {
			return usageError()
		}
		manager, service, err := openAdministration(ctx)
		if err != nil {
			return err
		}
		defer manager.Close()
		count, err := service.VerifyAudit(ctx)
		if err != nil {
			return err
		}
		return writeJSON(map[string]any{"verified_events": count})
	default:
		return usageError()
	}
}

func resolveAdministrationUserID(ctx context.Context, manager *database.MariaDBManager, value string) (string, error) {
	if !strings.Contains(value, "@") {
		return value, nil
	}
	user, err := identity.NewRepository(manager.Control()).UserByEmail(ctx, value)
	if err != nil {
		return "", err
	}
	return user.ID, nil
}

func openAdministration(ctx context.Context) (*database.MariaDBManager, *administration.Service, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, err
	}
	manager, err := openManagerWithConfig(ctx, cfg, false)
	if err != nil {
		return nil, nil, err
	}
	auth, err := identity.NewAuthService(manager.Control(), cfg.MFAEncryptionKey)
	if err != nil {
		manager.Close()
		return nil, nil, err
	}
	service, err := administration.NewService(manager.Control(), auth, manager)
	if err != nil {
		manager.Close()
		return nil, nil, err
	}
	return manager, service, nil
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

func openObjectStore(cfg config.Config) (documents.ObjectStore, error) {
	if cfg.ObjectDriver != "s3" {
		store, err := storage.NewLocalStore(cfg.ObjectStorageDir)
		if err != nil {
			return nil, err
		}
		return store, nil
	}
	store, err := storage.NewS3Store(storage.S3Options{
		Endpoint: cfg.S3Endpoint, Bucket: cfg.S3Bucket, AccessKey: cfg.S3AccessKey,
		SecretKey: cfg.S3SecretKey, Secure: cfg.S3Secure,
	})
	if err != nil {
		return nil, err
	}
	return store, nil
}

func writeJSON(value any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func usageError() error {
	return errors.New("usage: joeffl-admin migrate | seed-development | seed-demo | reset-demo | verify-audit <organization-id> | verify-platform-audit | list-superusers | set-user-plan <user-id-or-email> <starter|collector|collector_plus> --confirm <reason> | grant-superuser <user-id-or-email> --confirm <reason> | revoke-superuser <user-id-or-email> --confirm <reason> | revoke-mcp-grants --confirm <reason> | import-mcp-client --confirm <reason> | disable-mcp-client <client-id> --confirm <reason> | cleanup-mcp-clients --confirm <reason>")
}

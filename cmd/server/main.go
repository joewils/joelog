package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/joewils/joeffl/internal/config"
	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/platform/database"
	platformmail "github.com/joewils/joeffl/internal/platform/mail"
	"github.com/joewils/joeffl/internal/platform/malware"
	"github.com/joewils/joeffl/internal/platform/storage"
	"github.com/joewils/joeffl/internal/web"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("load configuration", "error", err)
		os.Exit(1)
	}

	startupContext, cancelStartup := context.WithTimeout(context.Background(), 15*time.Second)
	databaseManager, err := database.Open(startupContext, database.Options{
		DataDir:          cfg.DatabaseDataDir,
		MaxTenantHandles: cfg.MaxTenantHandles,
		BusyTimeout:      cfg.DatabaseBusyTime,
	})
	cancelStartup()
	if err != nil {
		logger.Error("open database", "error", err)
		os.Exit(1)
	}
	defer func() {
		if err := databaseManager.Close(); err != nil {
			logger.Error("close database", "error", err)
		}
	}()
	authService, err := identity.NewAuthService(databaseManager.Control(), cfg.MFAEncryptionKey)
	if err != nil {
		logger.Error("create authentication service", "error", err)
		os.Exit(1)
	}
	organizationService := organizations.NewService(databaseManager.Control(), databaseManager)
	collaborationService := organizations.NewCollaborationService(databaseManager.Control())
	var objectStore documents.ObjectStore
	if cfg.ObjectDriver == "s3" {
		s3Store, s3Err := storage.NewS3Store(storage.S3Options{
			Endpoint: cfg.S3Endpoint, Bucket: cfg.S3Bucket, AccessKey: cfg.S3AccessKey,
			SecretKey: cfg.S3SecretKey, Secure: cfg.S3Secure,
		})
		if s3Err == nil {
			checkContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			s3Err = s3Store.Check(checkContext)
			cancel()
		}
		objectStore, err = s3Store, s3Err
	} else {
		objectStore, err = storage.NewLocalStore(cfg.ObjectStorageDir)
	}
	if err != nil {
		logger.Error("open private object storage", "driver", cfg.ObjectDriver, "error", err)
		os.Exit(1)
	}
	var malwareScanner malware.Scanner = malware.DevelopmentScanner{}
	if cfg.MalwareScanner != "" {
		malwareScanner, err = malware.NewClamAVScanner(cfg.MalwareScanner)
		if err != nil {
			logger.Error("configure malware scanner", "error", err)
			os.Exit(1)
		}
	}
	var mailer web.MessageSender
	if cfg.SMTPAddress != "" {
		mailer, err = platformmail.NewSMTP(cfg.SMTPAddress, cfg.SMTPUsername, cfg.SMTPPassword, cfg.SMTPFrom)
		if err != nil {
			logger.Error("create SMTP mailer", "error", err)
			os.Exit(1)
		}
	}

	server := &http.Server{
		Addr: cfg.HTTPAddress,
		Handler: web.NewServer(web.Dependencies{
			HealthChecker:   databaseManager,
			Logger:          logger,
			Auth:            authService,
			Organizations:   organizationService,
			Collaboration:   collaborationService,
			Tenants:         databaseManager,
			DocumentObjects: objectStore,
			MalwareScanner:  malwareScanner,
			Mailer:          mailer,
			PublicBaseURL:   cfg.PublicBaseURL,
			Form4473Key:     cfg.Form4473Key,
			ExposeDevTokens: cfg.ExposeDevTokens,
			SecureCookies:   cfg.SecureCookies,
		}),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	shutdownContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	backupContext, stopBackups := context.WithCancel(context.Background())
	defer stopBackups()
	var backupReplicator database.BackupReplicator
	if cfg.S3BackupBucket != "" {
		s3Replicator, replicationErr := database.NewS3BackupReplicator(database.S3BackupOptions{
			Endpoint: cfg.S3Endpoint, Bucket: cfg.S3BackupBucket, AccessKey: cfg.S3AccessKey,
			SecretKey: cfg.S3SecretKey, Secure: cfg.S3Secure,
		})
		if replicationErr != nil {
			logger.Error("configure backup replication", "error", replicationErr)
			os.Exit(1)
		}
		checkContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		replicationErr = s3Replicator.Check(checkContext)
		cancel()
		if replicationErr != nil {
			logger.Error("check backup replication", "error", replicationErr)
			os.Exit(1)
		}
		backupReplicator = s3Replicator
	}
	go runBackupLoop(backupContext, databaseManager, backupReplicator, cfg.BackupDir, cfg.BackupInterval, cfg.BackupRetention, logger)

	serverErrors := make(chan error, 1)
	go func() {
		logger.Info("server started", "address", cfg.HTTPAddress, "environment", cfg.Environment)
		serverErrors <- server.ListenAndServe()
	}()

	select {
	case err := <-serverErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("serve HTTP", "error", err)
		}
		return
	case <-shutdownContext.Done():
	}
	stopBackups()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		logger.Error("shutdown server", "error", err)
	}
}

func runBackupLoop(ctx context.Context, manager *database.Manager, replicator database.BackupReplicator, directory string, interval, retention time.Duration, logger *slog.Logger) {
	run := func() {
		backupDirectory, manifest, err := manager.CreateBackup(ctx, directory)
		if err != nil {
			if ctx.Err() == nil {
				logger.Error("create scheduled backup", "error", err)
			}
			return
		}
		logger.Info("backup completed", "directory", backupDirectory, "files", len(manifest.Files))
		if replicator != nil {
			if err := replicator.Replicate(ctx, backupDirectory); err != nil {
				logger.Error("replicate scheduled backup", "directory", backupDirectory, "error", err)
				return
			}
			logger.Info("backup replication completed", "directory", backupDirectory)
		}
		removed, err := manager.PruneBackups(ctx, directory, time.Now().UTC().Add(-retention))
		if err != nil {
			logger.Error("prune scheduled backups", "error", err)
		} else if removed > 0 {
			logger.Info("old backups pruned", "count", removed)
		}
	}
	run()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/joewils/joeffl/internal/administration"
	"github.com/joewils/joeffl/internal/adminweb"
	"github.com/joewils/joeffl/internal/config"
	"github.com/joewils/joeffl/internal/demo"
	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/geoip"
	platformmail "github.com/joewils/joeffl/internal/platform/mail"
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
	databaseManager, err := database.OpenMariaDB(startupContext, database.MariaDBOptions{
		Address: cfg.MariaDBAddress, Database: cfg.MariaDBName,
		Username: cfg.MariaDBUsername, Password: cfg.MariaDBPassword,
		TLSMode: cfg.MariaDBTLSMode, TLSCAFile: cfg.MariaDBTLSCAFile, TLSServerName: cfg.MariaDBServerName,
		ConnectTimeout: cfg.MariaDBConnectTime, ReadTimeout: cfg.MariaDBReadTime, WriteTimeout: cfg.MariaDBWriteTime,
		MaxOpenConnections: cfg.MariaDBMaxOpen, MaxIdleConnections: cfg.MariaDBMaxIdle,
		ConnectionMaxLifetime: cfg.MariaDBMaxLifetime,
		Migrate:               cfg.Environment == "development" || cfg.Environment == "test",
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
	var mailer web.MessageSender
	if cfg.SMTPAddress != "" {
		mailer, err = platformmail.NewSMTP(cfg.SMTPAddress, cfg.SMTPUsername, cfg.SMTPPassword, cfg.SMTPFrom)
		if err != nil {
			logger.Error("create SMTP mailer", "error", err)
			os.Exit(1)
		}
	}

	var demoSharer web.DemoSharer
	if cfg.DemoSiteEnabled {
		demoService, err := demo.NewService(databaseManager, authService, demo.Options{
			OwnerEmail: cfg.DemoOwnerEmail, OwnerPassword: cfg.DemoOwnerPassword,
			Objects: objectStore, Logger: logger,
		})
		if err != nil {
			logger.Error("create demo service", "error", err)
			os.Exit(1)
		}
		demoSharer = demoService
	}

	shutdownContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var workers sync.WaitGroup
	defer func() {
		stop()
		workers.Wait()
	}()
	publicHandler := web.NewServer(web.Dependencies{
		HealthChecker:   databaseManager,
		Logger:          logger,
		Auth:            authService,
		Organizations:   organizationService,
		Collaboration:   collaborationService,
		Tenants:         databaseManager,
		DocumentObjects: objectStore,
		Mailer:          mailer,
		PublicBaseURL:   cfg.PublicBaseURL,
		Form4473Key:     cfg.Form4473Key,
		ExposeDevTokens: cfg.ExposeDevTokens,
		SecureCookies:   cfg.SecureCookies,
		DemoSharer:      demoSharer,
		StartBackground: func(work func(context.Context)) {
			workers.Add(1)
			go func() {
				defer workers.Done()
				work(shutdownContext)
			}()
		},
		ControlDB:             databaseManager.Control(),
		MCPEnabled:            cfg.MCPEnabled,
		MCPMutationsEnabled:   cfg.MCPMutationsEnabled,
		MCPFormsEnabled:       cfg.MCPFormsEnabled,
		MCPClientID:           cfg.MCPClientID,
		MCPClientName:         cfg.MCPClientName,
		MCPRedirectURI:        cfg.MCPRedirectURI,
		MCPDCREnabled:         cfg.MCPDCREnabled,
		MCPDCRMaxClients:      cfg.MCPDCRMaxClients,
		MCPDCRGlobalPerMinute: cfg.MCPDCRGlobalPerMinute,
	})
	var rootHandler http.Handler = publicHandler
	if cfg.AdminHost != "" {
		administrationService, err := administration.NewService(databaseManager.Control(), authService, databaseManager)
		if err != nil {
			logger.Error("create administration service", "error", err)
			os.Exit(1)
		}
		adminHandler := adminweb.NewServer(adminweb.Dependencies{
			Service: administrationService, Logger: logger, Mailer: mailer,
			PublicBaseURL: cfg.PublicBaseURL, SecureCookies: cfg.SecureCookies,
			MutationsEnabled: cfg.AdminMutations,
		})
		sharedAdminHost := cfg.Environment == "development" || cfg.Environment == "test"
		rootHandler = adminweb.RouteByHost(cfg.AdminHost, sharedAdminHost, adminHandler, publicHandler)
	}

	if cfg.GeoIPBlockingEnabled {
		resolver, err := geoip.NewResolver()
		if err != nil {
			if !cfg.GeoIPFailOpen {
				logger.Error("load geoip database", "error", err)
				os.Exit(1)
			}
			logger.Error("load geoip database; continuing without country blocking", "error", err)
		} else {
			defer func() {
				if err := resolver.Close(); err != nil {
					logger.Error("close geoip database", "error", err)
				}
			}()
			guard := geoip.NewGuard(geoip.GuardOptions{
				Resolver:         resolver,
				AllowedCountries: cfg.GeoIPAllowedCountries,
				TrustedProxies:   cfg.GeoIPTrustedProxies,
				Logger:           logger,
			})
			rootHandler = guard.Middleware(rootHandler)
			logger.Info("geoip country blocking enabled",
				"allowed_countries", cfg.GeoIPAllowedCountries,
				"database_build", resolver.BuildTime().Format(time.RFC3339))
		}
	}

	server := &http.Server{
		Addr:              cfg.HTTPAddress,
		Handler:           rootHandler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		logger.Error("shutdown server", "error", err)
	}
}

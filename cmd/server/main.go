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
	"github.com/joewils/joeffl/internal/platform/database"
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

	server := &http.Server{
		Addr: cfg.HTTPAddress,
		Handler: web.NewServer(web.Dependencies{
			HealthChecker: databaseManager,
			Logger:        logger,
		}),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	shutdownContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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

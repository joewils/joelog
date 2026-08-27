package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

type Config struct {
	Environment      string
	HTTPAddress      string
	DatabaseDataDir  string
	DatabaseBusyTime time.Duration
	MaxTenantHandles int
}

func Load() (Config, error) {
	busyTime, err := time.ParseDuration(envOrDefault("DATABASE_BUSY_TIMEOUT", "5s"))
	if err != nil {
		return Config{}, fmt.Errorf("parse DATABASE_BUSY_TIMEOUT: %w", err)
	}
	maxTenantHandles, err := strconv.Atoi(envOrDefault("DATABASE_MAX_TENANT_HANDLES", "32"))
	if err != nil {
		return Config{}, fmt.Errorf("parse DATABASE_MAX_TENANT_HANDLES: %w", err)
	}

	cfg := Config{
		Environment:      envOrDefault("APP_ENV", "development"),
		HTTPAddress:      envOrDefault("HTTP_ADDRESS", ":8080"),
		DatabaseDataDir:  envOrDefault("DATABASE_DATA_DIR", "var/data"),
		DatabaseBusyTime: busyTime,
		MaxTenantHandles: maxTenantHandles,
	}

	if cfg.HTTPAddress == "" {
		return Config{}, fmt.Errorf("HTTP_ADDRESS must not be empty")
	}
	if cfg.DatabaseDataDir == "" {
		return Config{}, fmt.Errorf("DATABASE_DATA_DIR must not be empty")
	}
	if cfg.DatabaseBusyTime <= 0 {
		return Config{}, fmt.Errorf("DATABASE_BUSY_TIMEOUT must be greater than zero")
	}
	if cfg.MaxTenantHandles < 1 {
		return Config{}, fmt.Errorf("DATABASE_MAX_TENANT_HANDLES must be at least one")
	}

	return cfg, nil
}

func envOrDefault(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

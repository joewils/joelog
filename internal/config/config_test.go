package config

import (
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load default configuration: %v", err)
	}
	if cfg.DatabaseDataDir != "var/data" {
		t.Fatalf("expected default database directory, got %q", cfg.DatabaseDataDir)
	}
	if cfg.DatabaseBusyTime != 5*time.Second {
		t.Fatalf("expected five second busy timeout, got %s", cfg.DatabaseBusyTime)
	}
	if cfg.MaxTenantHandles != 32 {
		t.Fatalf("expected 32 tenant handles, got %d", cfg.MaxTenantHandles)
	}
}

func TestLoadRejectsInvalidDatabaseSettings(t *testing.T) {
	t.Setenv("DATABASE_BUSY_TIMEOUT", "0s")
	if _, err := Load(); err == nil {
		t.Fatal("expected zero busy timeout to be rejected")
	}
}

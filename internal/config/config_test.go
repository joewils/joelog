package config

import (
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("APP_ENV", "development")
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
	if cfg.SecureCookies {
		t.Fatal("expected development cookies to allow local HTTP")
	}
}

func TestLoadRejectsInvalidDatabaseSettings(t *testing.T) {
	t.Setenv("DATABASE_BUSY_TIMEOUT", "0s")
	if _, err := Load(); err == nil {
		t.Fatal("expected zero busy timeout to be rejected")
	}
}

func TestLoadUsesSecureCookiesOutsideDevelopment(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("COOKIE_SECURE", "true")
	t.Setenv("PUBLIC_BASE_URL", "https://app.example.com")
	t.Setenv("MFA_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("SMTP_ADDRESS", "smtp.example.com:587")
	t.Setenv("SMTP_FROM", "security@example.com")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load production configuration: %v", err)
	}
	if !cfg.SecureCookies {
		t.Fatal("expected production cookies to require HTTPS")
	}
}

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
	if cfg.ObjectDriver != "local" || cfg.ObjectStorageDir != "var/objects" || cfg.BackupDir != "var/backups" || cfg.BackupInterval != time.Hour || cfg.BackupRetention != 30*24*time.Hour {
		t.Fatalf("unexpected M4 defaults: %#v", cfg)
	}
	if cfg.SecureCookies {
		t.Fatal("expected development cookies to allow local HTTP")
	}
	if len(cfg.Form4473Key) != 32 {
		t.Fatal("expected development Form 4473 encryption key")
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
	t.Setenv("FORM_4473_ENCRYPTION_KEY", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")
	t.Setenv("SMTP_ADDRESS", "smtp.example.com:587")
	t.Setenv("SMTP_FROM", "security@example.com")
	t.Setenv("MALWARE_SCANNER_ADDRESS", "clamav.internal:3310")
	t.Setenv("OBJECT_STORAGE_DRIVER", "s3")
	t.Setenv("S3_ENDPOINT", "s3.example.com")
	t.Setenv("S3_BUCKET", "joeffl-documents")
	t.Setenv("S3_BACKUP_BUCKET", "joeffl-backups")
	t.Setenv("S3_ACCESS_KEY", "access")
	t.Setenv("S3_SECRET_KEY", "secret")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load production configuration: %v", err)
	}
	if !cfg.SecureCookies {
		t.Fatal("expected production cookies to require HTTPS")
	}
}

func TestLoadRequiresMalwareScannerOutsideDevelopment(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("PUBLIC_BASE_URL", "https://app.example.com")
	t.Setenv("MFA_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("SMTP_ADDRESS", "smtp.example.com:587")
	t.Setenv("SMTP_FROM", "security@example.com")
	t.Setenv("MALWARE_SCANNER_ADDRESS", "")
	if _, err := Load(); err == nil {
		t.Fatal("expected production malware scanner requirement")
	}
}

func TestLoadRequiresS3TLSOutsideDevelopment(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("PUBLIC_BASE_URL", "https://app.example.com")
	t.Setenv("MFA_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("FORM_4473_ENCRYPTION_KEY", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")
	t.Setenv("SMTP_ADDRESS", "smtp.example.com:587")
	t.Setenv("SMTP_FROM", "security@example.com")
	t.Setenv("MALWARE_SCANNER_ADDRESS", "clamav.internal:3310")
	t.Setenv("OBJECT_STORAGE_DRIVER", "s3")
	t.Setenv("S3_ENDPOINT", "s3.example.com")
	t.Setenv("S3_BUCKET", "joeffl-documents")
	t.Setenv("S3_BACKUP_BUCKET", "joeffl-backups")
	t.Setenv("S3_ACCESS_KEY", "access")
	t.Setenv("S3_SECRET_KEY", "secret")
	t.Setenv("S3_USE_TLS", "false")
	if _, err := Load(); err == nil {
		t.Fatal("expected production S3 TLS requirement")
	}
}

func TestLoadRejectsInvalidForm4473EncryptionKey(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("FORM_4473_ENCRYPTION_KEY", "too-short")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid Form 4473 encryption key rejection")
	}
}

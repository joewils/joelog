package config

import (
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("MCP_ENABLED", "false")
	t.Setenv("MCP_MUTATIONS_ENABLED", "false")
	t.Setenv("MCP_SENSITIVE_FORMS_ENABLED", "false")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load default configuration: %v", err)
	}
	if cfg.MariaDBTLSMode != "disabled" || cfg.MariaDBConnectTime != 5*time.Second || cfg.MariaDBReadTime != 15*time.Second || cfg.MariaDBWriteTime != 15*time.Second || cfg.MariaDBMaxOpen != 8 || cfg.MariaDBMaxIdle != 4 || cfg.MariaDBMaxLifetime != 30*time.Minute {
		t.Fatalf("unexpected MariaDB connection defaults: %#v", cfg)
	}
	if cfg.ObjectDriver != "local" || cfg.ObjectStorageDir != "var/objects" {
		t.Fatalf("unexpected M4 defaults: %#v", cfg)
	}
	if cfg.SecureCookies {
		t.Fatal("expected development cookies to allow local HTTP")
	}
	if len(cfg.Form4473Key) != 32 {
		t.Fatal("expected development Form 4473 encryption key")
	}
	if cfg.AdminHost != "localhost" || cfg.AdminMutations {
		t.Fatalf("unexpected administration defaults: %#v", cfg)
	}
	if cfg.MCPEnabled || cfg.MCPMutationsEnabled || cfg.MCPFormsEnabled {
		t.Fatal("expected MCP and its higher-risk capabilities to be disabled by default")
	}
}

func TestLoadMCPSettings(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("MCP_ENABLED", "true")
	t.Setenv("MCP_OAUTH_CLIENT_ID", "vscode")
	t.Setenv("MCP_OAUTH_REDIRECT_URI", "http://127.0.0.1:8765/callback")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load local MCP configuration: %v", err)
	}
	if !cfg.MCPEnabled || cfg.MCPClientID != "vscode" || cfg.MCPRedirectURI != "http://127.0.0.1:8765/callback" || cfg.MCPClientName == "" {
		t.Fatalf("unexpected MCP configuration: %#v", cfg)
	}

	t.Setenv("MCP_OAUTH_REDIRECT_URI", "ftp://example.com/callback")
	if _, err := Load(); err == nil {
		t.Fatal("expected unsupported redirect URI scheme to be rejected")
	}
	t.Setenv("MCP_OAUTH_REDIRECT_URI", "https://example.com/callback")
	t.Setenv("PUBLIC_BASE_URL", "https://example.com/subpath")
	if _, err := Load(); err == nil {
		t.Fatal("expected a path in the canonical MCP issuer to be rejected")
	}
	t.Setenv("PUBLIC_BASE_URL", "https://user:password@example.com")
	if _, err := Load(); err == nil {
		t.Fatal("expected credentials in the canonical issuer to be rejected")
	}
	t.Setenv("PUBLIC_BASE_URL", "https://example.com")
	t.Setenv("MCP_OAUTH_CLIENT_ID", "client\u00e9")
	if _, err := Load(); err == nil {
		t.Fatal("expected a non-ASCII client ID to be rejected")
	}
}

func TestLoadMCPWriteFlagsRequireEndpointAndRemainIndependent(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("MCP_ENABLED", "true")
	t.Setenv("MCP_OAUTH_CLIENT_ID", "vscode")
	t.Setenv("MCP_OAUTH_REDIRECT_URI", "http://127.0.0.1:8765/callback")
	t.Setenv("MCP_MUTATIONS_ENABLED", "true")
	if cfg, err := Load(); err != nil || !cfg.MCPMutationsEnabled || cfg.MCPFormsEnabled {
		t.Fatalf("expected explicitly enabled mutations: %v", err)
	}
	t.Setenv("MCP_MUTATIONS_ENABLED", "false")
	t.Setenv("MCP_SENSITIVE_FORMS_ENABLED", "true")
	if cfg, err := Load(); err != nil || cfg.MCPMutationsEnabled || !cfg.MCPFormsEnabled {
		t.Fatalf("expected independently enabled sensitive form reads: %v", err)
	}
	t.Setenv("MCP_ENABLED", "false")
	if _, err := Load(); err == nil {
		t.Fatal("expected endpoint requirement for sensitive forms")
	}
}

func TestLoadMCPDynamicRegistrationConfiguration(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("MCP_ENABLED", "true")
	t.Setenv("MCP_OAUTH_DCR_ENABLED", "true")
	t.Setenv("MCP_OAUTH_CLIENT_ID", "")
	t.Setenv("MCP_OAUTH_CLIENT_NAME", "")
	t.Setenv("MCP_OAUTH_REDIRECT_URI", "")
	t.Setenv("MCP_MUTATIONS_ENABLED", "false")
	t.Setenv("MCP_SENSITIVE_FORMS_ENABLED", "false")
	cfg, err := Load()
	if err != nil || !cfg.MCPDCREnabled || cfg.MCPClientID != "" || cfg.MCPClientName != "" || cfg.MCPMutationsEnabled || cfg.MCPFormsEnabled {
		t.Fatal("DCR-only deployment unexpectedly requires a legacy client or enables writes")
	}
	if cfg.MCPDCRMaxClients != 10000 || cfg.MCPDCRGlobalPerMinute != 120 {
		t.Fatal("registration budget defaults changed")
	}
	t.Setenv("MCP_OAUTH_CLIENT_ID", "partial-client")
	if _, err := Load(); err == nil {
		t.Fatal("partial legacy registration accepted")
	}
	t.Setenv("MCP_OAUTH_CLIENT_ID", "")
	t.Setenv("MCP_OAUTH_DCR_MAX_CLIENTS", "0")
	if _, err := Load(); err == nil {
		t.Fatal("unbounded registration capacity accepted")
	}
	t.Setenv("MCP_OAUTH_DCR_MAX_CLIENTS", "42")
	t.Setenv("MCP_OAUTH_DCR_GLOBAL_PER_MINUTE", "0")
	if _, err := Load(); err == nil {
		t.Fatal("invalid global rate accepted")
	}
	t.Setenv("MCP_OAUTH_DCR_GLOBAL_PER_MINUTE", "12")
	t.Setenv("MCP_ENABLED", "false")
	if _, err := Load(); err == nil {
		t.Fatal("DCR enabled without MCP endpoint")
	}
}

func TestLoadDemoSiteSettings(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load default configuration: %v", err)
	}
	if cfg.DemoSiteEnabled || cfg.DemoOwnerEmail != "aubergine@joelog.com" {
		t.Fatalf("unexpected demo defaults: enabled=%t email=%q", cfg.DemoSiteEnabled, cfg.DemoOwnerEmail)
	}

	t.Setenv("DEMO_SITE_ENABLED", "true")
	if _, err := Load(); err == nil {
		t.Fatal("expected enabled demo without a password to be rejected")
	}
	t.Setenv("DEMO_OWNER_PASSWORD", "a long demo password")
	t.Setenv("DEMO_OWNER_EMAIL", "Not An Email")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid demo owner email to be rejected")
	}
	t.Setenv("DEMO_OWNER_EMAIL", " Owner@Example.com ")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("load demo configuration: %v", err)
	}
	if !cfg.DemoSiteEnabled || cfg.DemoOwnerEmail != "owner@example.com" || cfg.DemoOwnerPassword != "a long demo password" {
		t.Fatalf("unexpected demo configuration: enabled=%t email=%q", cfg.DemoSiteEnabled, cfg.DemoOwnerEmail)
	}
}

func TestLoadUsesMariaDBSettings(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("MARIADB_ADDRESS", "database.example.com:3307")
	t.Setenv("MARIADB_DATABASE", "records")
	t.Setenv("MARIADB_USERNAME", "application")
	t.Setenv("MARIADB_PASSWORD", "secret")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("load MariaDB configuration: %v", err)
	}
	if cfg.MariaDBAddress != "database.example.com:3307" || cfg.MariaDBName != "records" || cfg.MariaDBUsername != "application" || cfg.MariaDBPassword != "secret" {
		t.Fatalf("unexpected MariaDB configuration: %#v", cfg)
	}
}

func TestLoadRejectsInvalidDatabaseSettings(t *testing.T) {
	t.Setenv("MARIADB_READ_TIMEOUT", "0s")
	if _, err := Load(); err == nil {
		t.Fatal("expected zero MariaDB read timeout to be rejected")
	}
}

func TestLoadUsesSecureCookiesOutsideDevelopment(t *testing.T) {
	setProductionEnvironment(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load production configuration: %v", err)
	}
	if !cfg.SecureCookies {
		t.Fatal("expected production cookies to require HTTPS")
	}
}

func TestLoadRequiresS3TLSOutsideDevelopment(t *testing.T) {
	setProductionEnvironment(t)
	t.Setenv("S3_USE_TLS", "false")
	if _, err := Load(); err == nil {
		t.Fatal("expected production S3 TLS requirement")
	}
}

func TestLoadRequiresVerifiedMariaDBTLSOutsideDevelopment(t *testing.T) {
	setProductionEnvironment(t)
	t.Setenv("MARIADB_TLS_MODE", "disabled")
	if _, err := Load(); err == nil {
		t.Fatal("expected production MariaDB TLS requirement")
	}
	t.Setenv("MARIADB_TLS_MODE", "verify-ca")
	if _, err := Load(); err != nil {
		t.Fatalf("expected verify-ca to satisfy production MariaDB TLS requirement: %v", err)
	}
}

func TestLoadRejectsInvalidForm4473EncryptionKey(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("FORM_4473_ENCRYPTION_KEY", "too-short")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid Form 4473 encryption key rejection")
	}
}

func TestLoadRequiresDedicatedHTTPSAdminHostInProduction(t *testing.T) {
	setProductionEnvironment(t)
	t.Setenv("ADMIN_BASE_URL", "https://app.example.com")
	if _, err := Load(); err == nil {
		t.Fatal("expected shared production admin hostname to be rejected")
	}
	t.Setenv("ADMIN_BASE_URL", "http://admin.example.com")
	if _, err := Load(); err == nil {
		t.Fatal("expected insecure production admin URL to be rejected")
	}
	t.Setenv("ADMIN_BASE_URL", "https://admin.example.com")
	cfg, err := Load()
	if err != nil || cfg.AdminHost != "admin.example.com" {
		t.Fatalf("expected dedicated admin host, config=%#v error=%v", cfg, err)
	}
}

func TestLoadGeoIPDefaults(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load default configuration: %v", err)
	}
	if cfg.GeoIPBlockingEnabled {
		t.Fatal("expected GeoIP blocking disabled in development")
	}
	if !cfg.GeoIPFailOpen {
		t.Fatal("expected GeoIP fail-open default")
	}
	if len(cfg.GeoIPAllowedCountries) != 1 || cfg.GeoIPAllowedCountries[0] != "US" {
		t.Fatalf("expected default allow-list [US], got %v", cfg.GeoIPAllowedCountries)
	}
	if len(cfg.GeoIPTrustedProxies) == 0 {
		t.Fatal("expected default trusted proxies")
	}
}

func TestLoadGeoIPEnabledByDefaultInProduction(t *testing.T) {
	setProductionEnvironment(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load production configuration: %v", err)
	}
	if !cfg.GeoIPBlockingEnabled {
		t.Fatal("expected GeoIP blocking enabled outside development")
	}
}

func TestLoadRejectsInvalidGeoIPCountry(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("GEOIP_ALLOWED_COUNTRIES", "USA")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid ISO country code to be rejected")
	}
}

func TestLoadRejectsInvalidGeoIPTrustedProxy(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("GEOIP_TRUSTED_PROXIES", "not-a-cidr")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid trusted proxy CIDR to be rejected")
	}
}

func setProductionEnvironment(t *testing.T) {
	t.Helper()
	t.Setenv("APP_ENV", "production")
	t.Setenv("COOKIE_SECURE", "true")
	t.Setenv("PUBLIC_BASE_URL", "https://app.example.com")
	t.Setenv("MARIADB_PASSWORD", "database-secret")
	t.Setenv("MARIADB_TLS_MODE", "verify-full")
	t.Setenv("MFA_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("FORM_4473_ENCRYPTION_KEY", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")
	t.Setenv("SMTP_ADDRESS", "smtp.example.com:587")
	t.Setenv("SMTP_FROM", "security@example.com")
	t.Setenv("OBJECT_STORAGE_DRIVER", "s3")
	t.Setenv("S3_ENDPOINT", "s3.example.com")
	t.Setenv("S3_BUCKET", "joeffl-documents")
	t.Setenv("S3_ACCESS_KEY", "access")
	t.Setenv("S3_SECRET_KEY", "secret")
}

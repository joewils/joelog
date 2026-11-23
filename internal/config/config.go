package config

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Environment           string
	HTTPAddress           string
	MariaDBAddress        string
	MariaDBName           string
	MariaDBUsername       string
	MariaDBPassword       string
	MariaDBTLSMode        string
	MariaDBTLSCAFile      string
	MariaDBServerName     string
	MariaDBConnectTime    time.Duration
	MariaDBReadTime       time.Duration
	MariaDBWriteTime      time.Duration
	MariaDBMaxOpen        int
	MariaDBMaxIdle        int
	MariaDBMaxLifetime    time.Duration
	ObjectDriver          string
	ObjectStorageDir      string
	S3Endpoint            string
	S3Bucket              string
	S3AccessKey           string
	S3SecretKey           string
	S3Secure              bool
	SecureCookies         bool
	PublicBaseURL         string
	AdminBaseURL          string
	AdminHost             string
	AdminMutations        bool
	MFAEncryptionKey      []byte
	Form4473Key           []byte
	SMTPAddress           string
	SMTPUsername          string
	SMTPPassword          string
	SMTPFrom              string
	ExposeDevTokens       bool
	GeoIPBlockingEnabled  bool
	GeoIPAllowedCountries []string
	GeoIPTrustedProxies   []*net.IPNet
	GeoIPFailOpen         bool
	DemoSiteEnabled       bool
	DemoOwnerEmail        string
	DemoOwnerPassword     string
	MCPEnabled            bool
	MCPMutationsEnabled   bool
	MCPFormsEnabled       bool
	MCPClientID           string
	MCPClientName         string
	MCPRedirectURI        string
	MCPDCREnabled         bool
	MCPDCRMaxClients      int
	MCPDCRGlobalPerMinute int
}

func Load() (Config, error) {
	environment := envOrDefault("APP_ENV", "development")
	mariaDBConnectTime, err := time.ParseDuration(envOrDefault("MARIADB_CONNECT_TIMEOUT", "5s"))
	if err != nil {
		return Config{}, fmt.Errorf("parse MARIADB_CONNECT_TIMEOUT: %w", err)
	}
	mariaDBReadTime, err := time.ParseDuration(envOrDefault("MARIADB_READ_TIMEOUT", "15s"))
	if err != nil {
		return Config{}, fmt.Errorf("parse MARIADB_READ_TIMEOUT: %w", err)
	}
	mariaDBWriteTime, err := time.ParseDuration(envOrDefault("MARIADB_WRITE_TIMEOUT", "15s"))
	if err != nil {
		return Config{}, fmt.Errorf("parse MARIADB_WRITE_TIMEOUT: %w", err)
	}
	mariaDBMaxOpen, err := strconv.Atoi(envOrDefault("MARIADB_MAX_OPEN_CONNECTIONS", "8"))
	if err != nil {
		return Config{}, fmt.Errorf("parse MARIADB_MAX_OPEN_CONNECTIONS: %w", err)
	}
	mariaDBMaxIdle, err := strconv.Atoi(envOrDefault("MARIADB_MAX_IDLE_CONNECTIONS", "4"))
	if err != nil {
		return Config{}, fmt.Errorf("parse MARIADB_MAX_IDLE_CONNECTIONS: %w", err)
	}
	mariaDBMaxLifetime, err := time.ParseDuration(envOrDefault("MARIADB_CONNECTION_MAX_LIFETIME", "30m"))
	if err != nil {
		return Config{}, fmt.Errorf("parse MARIADB_CONNECTION_MAX_LIFETIME: %w", err)
	}
	s3Secure, err := strconv.ParseBool(envOrDefault("S3_USE_TLS", "true"))
	if err != nil {
		return Config{}, fmt.Errorf("parse S3_USE_TLS: %w", err)
	}
	secureCookieDefault := "true"
	if environment == "development" || environment == "test" {
		secureCookieDefault = "false"
	}
	secureCookies, err := strconv.ParseBool(envOrDefault("COOKIE_SECURE", secureCookieDefault))
	if err != nil {
		return Config{}, fmt.Errorf("parse COOKIE_SECURE: %w", err)
	}
	exposeDevTokens, err := strconv.ParseBool(envOrDefault("EXPOSE_DEVELOPMENT_TOKENS", "true"))
	if err != nil {
		return Config{}, fmt.Errorf("parse EXPOSE_DEVELOPMENT_TOKENS: %w", err)
	}
	mfaEncryptionKey, err := loadMFAEncryptionKey(environment)
	if err != nil {
		return Config{}, err
	}
	form4473Key, err := loadForm4473EncryptionKey(environment)
	if err != nil {
		return Config{}, err
	}

	publicBaseURL := strings.TrimRight(envOrDefault("PUBLIC_BASE_URL", "http://localhost:8080"), "/")
	adminBaseURLDefault := ""
	if environment == "development" || environment == "test" {
		adminBaseURLDefault = publicBaseURL
	}
	adminBaseURL := strings.TrimRight(strings.TrimSpace(envOrDefault("ADMIN_BASE_URL", adminBaseURLDefault)), "/")
	adminMutations, err := strconv.ParseBool(envOrDefault("ADMIN_MUTATIONS_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("parse ADMIN_MUTATIONS_ENABLED: %w", err)
	}

	geoIPEnabledDefault := "true"
	if environment == "development" || environment == "test" {
		geoIPEnabledDefault = "false"
	}
	geoIPBlockingEnabled, err := strconv.ParseBool(envOrDefault("GEOIP_BLOCKING_ENABLED", geoIPEnabledDefault))
	if err != nil {
		return Config{}, fmt.Errorf("parse GEOIP_BLOCKING_ENABLED: %w", err)
	}
	geoIPFailOpen, err := strconv.ParseBool(envOrDefault("GEOIP_FAIL_OPEN", "true"))
	if err != nil {
		return Config{}, fmt.Errorf("parse GEOIP_FAIL_OPEN: %w", err)
	}
	geoIPAllowedCountries, err := parseCountryCodes(envOrDefault("GEOIP_ALLOWED_COUNTRIES", "US"))
	if err != nil {
		return Config{}, err
	}
	geoIPTrustedProxies, err := parseCIDRList(envOrDefault("GEOIP_TRUSTED_PROXIES", "127.0.0.0/8,::1/128"))
	if err != nil {
		return Config{}, err
	}
	demoSiteEnabled, err := strconv.ParseBool(envOrDefault("DEMO_SITE_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("parse DEMO_SITE_ENABLED: %w", err)
	}
	mcpEnabled, err := strconv.ParseBool(envOrDefault("MCP_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("parse MCP_ENABLED: %w", err)
	}
	mcpMutationsEnabled, err := strconv.ParseBool(envOrDefault("MCP_MUTATIONS_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("parse MCP_MUTATIONS_ENABLED: %w", err)
	}
	mcpFormsEnabled, err := strconv.ParseBool(envOrDefault("MCP_SENSITIVE_FORMS_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("parse MCP_SENSITIVE_FORMS_ENABLED: %w", err)
	}
	mcpDCREnabled, err := strconv.ParseBool(envOrDefault("MCP_OAUTH_DCR_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("parse MCP_OAUTH_DCR_ENABLED: %w", err)
	}
	mcpDCRMaxClients, err := strconv.Atoi(envOrDefault("MCP_OAUTH_DCR_MAX_CLIENTS", "10000"))
	if err != nil || mcpDCRMaxClients < 1 || mcpDCRMaxClients > 1000000 {
		return Config{}, fmt.Errorf("MCP_OAUTH_DCR_MAX_CLIENTS must be between 1 and 1000000")
	}
	mcpDCRGlobalPerMinute, err := strconv.Atoi(envOrDefault("MCP_OAUTH_DCR_GLOBAL_PER_MINUTE", "120"))
	if err != nil || mcpDCRGlobalPerMinute < 1 || mcpDCRGlobalPerMinute > 10000 {
		return Config{}, fmt.Errorf("MCP_OAUTH_DCR_GLOBAL_PER_MINUTE must be between 1 and 10000")
	}

	cfg := Config{
		Environment:           environment,
		HTTPAddress:           envOrDefault("HTTP_ADDRESS", ":8080"),
		MariaDBAddress:        strings.TrimSpace(envOrDefault("MARIADB_ADDRESS", "127.0.0.1:3306")),
		MariaDBName:           strings.TrimSpace(envOrDefault("MARIADB_DATABASE", "joeffl")),
		MariaDBUsername:       strings.TrimSpace(envOrDefault("MARIADB_USERNAME", "joeffl")),
		MariaDBPassword:       os.Getenv("MARIADB_PASSWORD"),
		MariaDBTLSMode:        strings.ToLower(strings.TrimSpace(envOrDefault("MARIADB_TLS_MODE", "disabled"))),
		MariaDBTLSCAFile:      strings.TrimSpace(os.Getenv("MARIADB_TLS_CA_FILE")),
		MariaDBServerName:     strings.TrimSpace(os.Getenv("MARIADB_TLS_SERVER_NAME")),
		MariaDBConnectTime:    mariaDBConnectTime,
		MariaDBReadTime:       mariaDBReadTime,
		MariaDBWriteTime:      mariaDBWriteTime,
		MariaDBMaxOpen:        mariaDBMaxOpen,
		MariaDBMaxIdle:        mariaDBMaxIdle,
		MariaDBMaxLifetime:    mariaDBMaxLifetime,
		ObjectDriver:          strings.ToLower(strings.TrimSpace(envOrDefault("OBJECT_STORAGE_DRIVER", "local"))),
		ObjectStorageDir:      envOrDefault("OBJECT_STORAGE_DIR", "var/objects"),
		S3Endpoint:            strings.TrimSpace(os.Getenv("S3_ENDPOINT")),
		S3Bucket:              strings.TrimSpace(os.Getenv("S3_BUCKET")),
		S3AccessKey:           os.Getenv("S3_ACCESS_KEY"),
		S3SecretKey:           os.Getenv("S3_SECRET_KEY"),
		S3Secure:              s3Secure,
		SecureCookies:         secureCookies,
		PublicBaseURL:         publicBaseURL,
		AdminBaseURL:          adminBaseURL,
		AdminMutations:        adminMutations,
		MFAEncryptionKey:      mfaEncryptionKey,
		Form4473Key:           form4473Key,
		SMTPAddress:           strings.TrimSpace(os.Getenv("SMTP_ADDRESS")),
		SMTPUsername:          os.Getenv("SMTP_USERNAME"),
		SMTPPassword:          os.Getenv("SMTP_PASSWORD"),
		SMTPFrom:              strings.TrimSpace(os.Getenv("SMTP_FROM")),
		ExposeDevTokens:       exposeDevTokens && (environment == "development" || environment == "test"),
		GeoIPBlockingEnabled:  geoIPBlockingEnabled,
		GeoIPAllowedCountries: geoIPAllowedCountries,
		GeoIPTrustedProxies:   geoIPTrustedProxies,
		GeoIPFailOpen:         geoIPFailOpen,
		DemoSiteEnabled:       demoSiteEnabled,
		DemoOwnerEmail:        strings.ToLower(strings.TrimSpace(envOrDefault("DEMO_OWNER_EMAIL", "aubergine@joelog.com"))),
		DemoOwnerPassword:     os.Getenv("DEMO_OWNER_PASSWORD"),
		MCPEnabled:            mcpEnabled,
		MCPMutationsEnabled:   mcpMutationsEnabled,
		MCPFormsEnabled:       mcpFormsEnabled,
		MCPClientID:           strings.TrimSpace(os.Getenv("MCP_OAUTH_CLIENT_ID")),
		MCPClientName:         strings.TrimSpace(os.Getenv("MCP_OAUTH_CLIENT_NAME")),
		MCPRedirectURI:        strings.TrimSpace(os.Getenv("MCP_OAUTH_REDIRECT_URI")),
		MCPDCREnabled:         mcpDCREnabled,
		MCPDCRMaxClients:      mcpDCRMaxClients,
		MCPDCRGlobalPerMinute: mcpDCRGlobalPerMinute,
	}

	if cfg.HTTPAddress == "" {
		return Config{}, fmt.Errorf("HTTP_ADDRESS must not be empty")
	}
	mariaDBHost, _, err := net.SplitHostPort(cfg.MariaDBAddress)
	if err != nil || mariaDBHost == "" {
		return Config{}, fmt.Errorf("MARIADB_ADDRESS must be a host:port pair")
	}
	if !validDatabaseIdentifier(cfg.MariaDBName) {
		return Config{}, fmt.Errorf("MARIADB_DATABASE must contain only ASCII letters, digits, and underscores")
	}
	if cfg.MariaDBUsername == "" {
		return Config{}, fmt.Errorf("MARIADB_USERNAME must not be empty")
	}
	if cfg.MariaDBTLSMode != "disabled" && cfg.MariaDBTLSMode != "verify-ca" && cfg.MariaDBTLSMode != "verify-full" {
		return Config{}, fmt.Errorf("MARIADB_TLS_MODE must be disabled, verify-ca, or verify-full")
	}
	if cfg.MariaDBServerName == "" {
		cfg.MariaDBServerName = mariaDBHost
	}
	if cfg.MariaDBConnectTime <= 0 || cfg.MariaDBReadTime <= 0 || cfg.MariaDBWriteTime <= 0 || cfg.MariaDBMaxLifetime <= 0 {
		return Config{}, fmt.Errorf("MariaDB connection timeouts must be positive")
	}
	if cfg.MariaDBMaxOpen < 1 || cfg.MariaDBMaxIdle < 0 || cfg.MariaDBMaxIdle > cfg.MariaDBMaxOpen {
		return Config{}, fmt.Errorf("MariaDB pool limits are invalid")
	}
	if strings.TrimSpace(cfg.ObjectStorageDir) == "" {
		return Config{}, fmt.Errorf("OBJECT_STORAGE_DIR must not be empty")
	}
	if cfg.ObjectDriver != "local" && cfg.ObjectDriver != "s3" {
		return Config{}, fmt.Errorf("OBJECT_STORAGE_DRIVER must be local or s3")
	}
	if cfg.ObjectDriver == "s3" && (cfg.S3Endpoint == "" || cfg.S3Bucket == "" || cfg.S3AccessKey == "" || cfg.S3SecretKey == "") {
		return Config{}, fmt.Errorf("S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY, and S3_SECRET_KEY are required for S3 storage")
	}
	baseURL, err := url.Parse(cfg.PublicBaseURL)
	if err != nil || baseURL.Host == "" || baseURL.User != nil || (baseURL.Scheme != "http" && baseURL.Scheme != "https") || baseURL.RawQuery != "" || baseURL.Fragment != "" {
		return Config{}, fmt.Errorf("PUBLIC_BASE_URL must be an absolute HTTP(S) URL without a query or fragment")
	}
	if cfg.AdminBaseURL != "" {
		adminURL, err := url.Parse(cfg.AdminBaseURL)
		if err != nil || adminURL.Host == "" || (adminURL.Scheme != "http" && adminURL.Scheme != "https") || adminURL.Path != "" || adminURL.RawQuery != "" || adminURL.Fragment != "" {
			return Config{}, fmt.Errorf("ADMIN_BASE_URL must be an absolute HTTP(S) origin without a path, query, or fragment")
		}
		cfg.AdminHost = strings.ToLower(adminURL.Hostname())
		if environment != "development" && environment != "test" {
			if adminURL.Scheme != "https" {
				return Config{}, fmt.Errorf("ADMIN_BASE_URL must use HTTPS outside development and test")
			}
			if strings.EqualFold(adminURL.Hostname(), baseURL.Hostname()) {
				return Config{}, fmt.Errorf("ADMIN_BASE_URL must use a dedicated hostname outside development and test")
			}
		}
	} else if cfg.AdminMutations {
		return Config{}, fmt.Errorf("ADMIN_BASE_URL is required when ADMIN_MUTATIONS_ENABLED is true")
	}
	if cfg.DemoSiteEnabled {
		if address, err := mail.ParseAddress(cfg.DemoOwnerEmail); err != nil || address.Address != cfg.DemoOwnerEmail {
			return Config{}, fmt.Errorf("DEMO_OWNER_EMAIL must be a plain email address")
		}
		if cfg.DemoOwnerPassword == "" {
			return Config{}, fmt.Errorf("DEMO_OWNER_PASSWORD is required when DEMO_SITE_ENABLED is true")
		}
	}
	if cfg.MCPEnabled {
		hasLegacyClient := cfg.MCPClientID != "" || cfg.MCPClientName != "" || cfg.MCPRedirectURI != ""
		if hasLegacyClient {
			if cfg.MCPClientName == "" {
				cfg.MCPClientName = "JoeLog MCP"
			}
			if cfg.MCPClientID == "" || len(cfg.MCPClientID) > 128 {
				return Config{}, fmt.Errorf("MCP_OAUTH_CLIENT_ID must be set to a registered client ID when MCP_ENABLED is true")
			}
			for _, character := range cfg.MCPClientID {
				if character < 33 || character > 126 {
					return Config{}, fmt.Errorf("MCP_OAUTH_CLIENT_ID must contain only printable non-space ASCII characters")
				}
			}
			if cfg.MCPClientName == "" || len(cfg.MCPClientName) > 160 {
				return Config{}, fmt.Errorf("MCP_OAUTH_CLIENT_NAME must be between 1 and 160 characters")
			}
			redirectURI, err := url.Parse(cfg.MCPRedirectURI)
			localEnvironment := environment == "development" || environment == "test"
			validScheme := err == nil && (redirectURI.Scheme == "https" || (localEnvironment && redirectURI.Scheme == "http"))
			if !validScheme || redirectURI.Host == "" || redirectURI.User != nil || redirectURI.Fragment != "" {
				return Config{}, fmt.Errorf("MCP_OAUTH_REDIRECT_URI must be an absolute registered HTTPS URI (HTTP is permitted only in development and test)")
			}
		}
		if baseURL.Path != "" && baseURL.Path != "/" {
			return Config{}, fmt.Errorf("PUBLIC_BASE_URL must not include a path when MCP_ENABLED is true")
		}
	}
	if (cfg.MCPMutationsEnabled || cfg.MCPFormsEnabled || cfg.MCPDCREnabled) && !cfg.MCPEnabled {
		return Config{}, fmt.Errorf("MCP_ENABLED must be true when MCP mutation, sensitive-form, or registration flags are enabled")
	}
	if environment != "development" && environment != "test" {
		if cfg.MariaDBPassword == "" {
			return Config{}, fmt.Errorf("MARIADB_PASSWORD is required outside development and test")
		}
		if cfg.MariaDBTLSMode != "verify-ca" && cfg.MariaDBTLSMode != "verify-full" {
			return Config{}, fmt.Errorf("MARIADB_TLS_MODE must be verify-ca or verify-full outside development and test")
		}
		if baseURL.Scheme != "https" {
			return Config{}, fmt.Errorf("PUBLIC_BASE_URL must use HTTPS outside development and test")
		}
		if cfg.SMTPAddress == "" || cfg.SMTPFrom == "" {
			return Config{}, fmt.Errorf("SMTP_ADDRESS and SMTP_FROM are required outside development and test")
		}
		if cfg.ObjectDriver != "s3" {
			return Config{}, fmt.Errorf("OBJECT_STORAGE_DRIVER must be s3 outside development and test")
		}
		if !cfg.S3Secure {
			return Config{}, fmt.Errorf("S3_USE_TLS must be true outside development and test")
		}
	}

	return cfg, nil
}

func loadMFAEncryptionKey(environment string) ([]byte, error) {
	encoded := strings.TrimSpace(os.Getenv("MFA_ENCRYPTION_KEY"))
	if encoded == "" {
		if environment != "development" && environment != "test" {
			return nil, fmt.Errorf("MFA_ENCRYPTION_KEY is required outside development and test")
		}
		key := sha256.Sum256([]byte("joeffl-development-only-mfa-key"))
		return key[:], nil
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("MFA_ENCRYPTION_KEY must be standard base64 encoding of exactly 32 bytes")
	}
	return key, nil
}

func loadForm4473EncryptionKey(environment string) ([]byte, error) {
	encoded := strings.TrimSpace(os.Getenv("FORM_4473_ENCRYPTION_KEY"))
	if encoded == "" {
		if environment != "development" && environment != "test" {
			return nil, fmt.Errorf("FORM_4473_ENCRYPTION_KEY is required outside development and test")
		}
		key := sha256.Sum256([]byte("joeffl-development-only-form-4473-key"))
		return key[:], nil
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("FORM_4473_ENCRYPTION_KEY must be standard base64 encoding of exactly 32 bytes")
	}
	return key, nil
}

func envOrDefault(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

func validDatabaseIdentifier(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') && character != '_' {
			return false
		}
	}
	return true
}

func parseCountryCodes(raw string) ([]string, error) {
	var codes []string
	for _, token := range strings.Split(raw, ",") {
		code := strings.ToUpper(strings.TrimSpace(token))
		if code == "" {
			continue
		}
		if len(code) != 2 || !isASCIILetters(code) {
			return nil, fmt.Errorf("GEOIP_ALLOWED_COUNTRIES must be a comma-separated list of ISO 3166-1 alpha-2 codes, got %q", token)
		}
		codes = append(codes, code)
	}
	if len(codes) == 0 {
		return nil, fmt.Errorf("GEOIP_ALLOWED_COUNTRIES must contain at least one country code")
	}
	return codes, nil
}

func parseCIDRList(raw string) ([]*net.IPNet, error) {
	var networks []*net.IPNet
	for _, token := range strings.Split(raw, ",") {
		entry := strings.TrimSpace(token)
		if entry == "" {
			continue
		}
		_, network, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("GEOIP_TRUSTED_PROXIES entry %q is not a valid CIDR: %w", entry, err)
		}
		networks = append(networks, network)
	}
	return networks, nil
}

func isASCIILetters(value string) bool {
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') {
			return false
		}
	}
	return true
}

package config

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Environment      string
	HTTPAddress      string
	DatabaseDataDir  string
	DatabaseBusyTime time.Duration
	MaxTenantHandles int
	ObjectDriver     string
	ObjectStorageDir string
	S3Endpoint       string
	S3Bucket         string
	S3BackupBucket   string
	S3AccessKey      string
	S3SecretKey      string
	S3Secure         bool
	MalwareScanner   string
	BackupDir        string
	BackupInterval   time.Duration
	BackupRetention  time.Duration
	SecureCookies    bool
	PublicBaseURL    string
	MFAEncryptionKey []byte
	Form4473Key      []byte
	SMTPAddress      string
	SMTPUsername     string
	SMTPPassword     string
	SMTPFrom         string
	ExposeDevTokens  bool
}

func Load() (Config, error) {
	environment := envOrDefault("APP_ENV", "development")
	busyTime, err := time.ParseDuration(envOrDefault("DATABASE_BUSY_TIMEOUT", "5s"))
	if err != nil {
		return Config{}, fmt.Errorf("parse DATABASE_BUSY_TIMEOUT: %w", err)
	}
	maxTenantHandles, err := strconv.Atoi(envOrDefault("DATABASE_MAX_TENANT_HANDLES", "32"))
	if err != nil {
		return Config{}, fmt.Errorf("parse DATABASE_MAX_TENANT_HANDLES: %w", err)
	}
	backupInterval, err := time.ParseDuration(envOrDefault("BACKUP_INTERVAL", "1h"))
	if err != nil {
		return Config{}, fmt.Errorf("parse BACKUP_INTERVAL: %w", err)
	}
	backupRetention, err := time.ParseDuration(envOrDefault("BACKUP_RETENTION", "720h"))
	if err != nil {
		return Config{}, fmt.Errorf("parse BACKUP_RETENTION: %w", err)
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

	cfg := Config{
		Environment:      environment,
		HTTPAddress:      envOrDefault("HTTP_ADDRESS", ":8080"),
		DatabaseDataDir:  envOrDefault("DATABASE_DATA_DIR", "var/data"),
		DatabaseBusyTime: busyTime,
		MaxTenantHandles: maxTenantHandles,
		ObjectDriver:     strings.ToLower(strings.TrimSpace(envOrDefault("OBJECT_STORAGE_DRIVER", "local"))),
		ObjectStorageDir: envOrDefault("OBJECT_STORAGE_DIR", "var/objects"),
		S3Endpoint:       strings.TrimSpace(os.Getenv("S3_ENDPOINT")),
		S3Bucket:         strings.TrimSpace(os.Getenv("S3_BUCKET")),
		S3BackupBucket:   strings.TrimSpace(os.Getenv("S3_BACKUP_BUCKET")),
		S3AccessKey:      os.Getenv("S3_ACCESS_KEY"),
		S3SecretKey:      os.Getenv("S3_SECRET_KEY"),
		S3Secure:         s3Secure,
		MalwareScanner:   strings.TrimSpace(os.Getenv("MALWARE_SCANNER_ADDRESS")),
		BackupDir:        envOrDefault("BACKUP_DIR", "var/backups"),
		BackupInterval:   backupInterval,
		BackupRetention:  backupRetention,
		SecureCookies:    secureCookies,
		PublicBaseURL:    strings.TrimRight(envOrDefault("PUBLIC_BASE_URL", "http://localhost:8080"), "/"),
		MFAEncryptionKey: mfaEncryptionKey,
		Form4473Key:      form4473Key,
		SMTPAddress:      strings.TrimSpace(os.Getenv("SMTP_ADDRESS")),
		SMTPUsername:     os.Getenv("SMTP_USERNAME"),
		SMTPPassword:     os.Getenv("SMTP_PASSWORD"),
		SMTPFrom:         strings.TrimSpace(os.Getenv("SMTP_FROM")),
		ExposeDevTokens:  exposeDevTokens && (environment == "development" || environment == "test"),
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
	if strings.TrimSpace(cfg.ObjectStorageDir) == "" || strings.TrimSpace(cfg.BackupDir) == "" {
		return Config{}, fmt.Errorf("OBJECT_STORAGE_DIR and BACKUP_DIR must not be empty")
	}
	if cfg.ObjectDriver != "local" && cfg.ObjectDriver != "s3" {
		return Config{}, fmt.Errorf("OBJECT_STORAGE_DRIVER must be local or s3")
	}
	if cfg.ObjectDriver == "s3" && (cfg.S3Endpoint == "" || cfg.S3Bucket == "" || cfg.S3AccessKey == "" || cfg.S3SecretKey == "") {
		return Config{}, fmt.Errorf("S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY, and S3_SECRET_KEY are required for S3 storage")
	}
	if cfg.BackupInterval <= 0 || cfg.BackupRetention < cfg.BackupInterval {
		return Config{}, fmt.Errorf("backup retention must be at least one positive backup interval")
	}
	baseURL, err := url.Parse(cfg.PublicBaseURL)
	if err != nil || baseURL.Host == "" || (baseURL.Scheme != "http" && baseURL.Scheme != "https") || baseURL.RawQuery != "" || baseURL.Fragment != "" {
		return Config{}, fmt.Errorf("PUBLIC_BASE_URL must be an absolute HTTP(S) URL without a query or fragment")
	}
	if environment != "development" && environment != "test" {
		if baseURL.Scheme != "https" {
			return Config{}, fmt.Errorf("PUBLIC_BASE_URL must use HTTPS outside development and test")
		}
		if cfg.SMTPAddress == "" || cfg.SMTPFrom == "" {
			return Config{}, fmt.Errorf("SMTP_ADDRESS and SMTP_FROM are required outside development and test")
		}
		if cfg.MalwareScanner == "" {
			return Config{}, fmt.Errorf("MALWARE_SCANNER_ADDRESS is required outside development and test")
		}
		if cfg.ObjectDriver != "s3" {
			return Config{}, fmt.Errorf("OBJECT_STORAGE_DRIVER must be s3 outside development and test")
		}
		if cfg.S3BackupBucket == "" {
			return Config{}, fmt.Errorf("S3_BACKUP_BUCKET is required outside development and test")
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

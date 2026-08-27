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
	SecureCookies    bool
	PublicBaseURL    string
	MFAEncryptionKey []byte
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

	cfg := Config{
		Environment:      environment,
		HTTPAddress:      envOrDefault("HTTP_ADDRESS", ":8080"),
		DatabaseDataDir:  envOrDefault("DATABASE_DATA_DIR", "var/data"),
		DatabaseBusyTime: busyTime,
		MaxTenantHandles: maxTenantHandles,
		SecureCookies:    secureCookies,
		PublicBaseURL:    strings.TrimRight(envOrDefault("PUBLIC_BASE_URL", "http://localhost:8080"), "/"),
		MFAEncryptionKey: mfaEncryptionKey,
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

func envOrDefault(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

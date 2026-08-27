package config

import (
	"fmt"
	"os"
)

type Config struct {
	Environment string
	HTTPAddress string
}

func Load() (Config, error) {
	cfg := Config{
		Environment: envOrDefault("APP_ENV", "development"),
		HTTPAddress: envOrDefault("HTTP_ADDRESS", ":8080"),
	}

	if cfg.HTTPAddress == "" {
		return Config{}, fmt.Errorf("HTTP_ADDRESS must not be empty")
	}

	return cfg, nil
}

func envOrDefault(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

package config

import (
	"fmt"
	"strings"
)

// Validate checks the Phase 1 configuration contract.
func Validate(cfg Config) error {
	if strings.TrimSpace(cfg.App.Name) == "" {
		return fmt.Errorf("app.name cannot be empty")
	}

	switch strings.ToLower(strings.TrimSpace(cfg.App.Environment)) {
	case "development", "test", "production":
	default:
		return fmt.Errorf("app.environment must be development, test, or production")
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Logging.Level)) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("logging.level must be debug, info, warn, or error")
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Logging.Format)) {
	case "text", "json":
	default:
		return fmt.Errorf("logging.format must be text or json")
	}

	if strings.ContainsRune(cfg.Paths.DataDir, '\x00') {
		return fmt.Errorf("paths.data_dir contains a NUL character")
	}

	return nil
}

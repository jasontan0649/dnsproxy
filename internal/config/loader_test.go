package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}
	return path
}

func TestLoadAppliesDefaults(t *testing.T) {
	path := writeConfig(t, "app:\n  name: Test Proxy\n")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.App.Name != "Test Proxy" {
		t.Errorf("App.Name = %q, want %q", cfg.App.Name, "Test Proxy")
	}
	if cfg.Logging.Level != "info" || cfg.Logging.Format != "text" {
		t.Errorf("logging defaults = (%q, %q), want (info, text)", cfg.Logging.Level, cfg.Logging.Format)
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	path := writeConfig(t, "app:\n  name: Test Proxy\n  nam: misspelled\n")

	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "field nam not found") {
		t.Fatalf("Load() error = %v, want unknown field error", err)
	}
}

func TestLoadRejectsMultipleDocuments(t *testing.T) {
	path := writeConfig(t, "app:\n  name: Test Proxy\n---\napp:\n  name: Another\n")

	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "exactly one YAML document") {
		t.Fatalf("Load() error = %v, want multiple-document error", err)
	}
}

func TestLoadRejectsInvalidLoggingLevel(t *testing.T) {
	path := writeConfig(t, "logging:\n  level: verbose\n")

	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "logging.level") {
		t.Fatalf("Load() error = %v, want logging.level validation error", err)
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err == nil {
		t.Fatal("Load() error = nil, want missing-file error")
	}
}

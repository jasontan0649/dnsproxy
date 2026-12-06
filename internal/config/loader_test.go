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
	if cfg.DNS.Listen.UDP != "127.0.0.1:5353" || cfg.DNS.Listen.TCP != "127.0.0.1:5353" {
		t.Errorf("DNS listener defaults = (%q, %q), want loopback port 5353", cfg.DNS.Listen.UDP, cfg.DNS.Listen.TCP)
	}
	if cfg.DNS.Upstream.URL != "https://dns.google/dns-query" || cfg.DNS.Upstream.Timeout != "5s" {
		t.Errorf("DNS upstream defaults = (%q, %q), want Google DoH and 5s", cfg.DNS.Upstream.URL, cfg.DNS.Upstream.Timeout)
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

func TestLoadRejectsInvalidDNSUpstreamURL(t *testing.T) {
	path := writeConfig(t, "dns:\n  upstream:\n    url: http://dns.google/dns-query\n")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "dns.upstream.url") {
		t.Fatalf("Load() error = %v, want HTTPS URL validation error", err)
	}
}

func TestLoadRejectsInvalidDNSListenAddress(t *testing.T) {
	path := writeConfig(t, "dns:\n  listen:\n    udp: 127.0.0.1\n")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "dns.listen.udp") {
		t.Fatalf("Load() error = %v, want UDP listen address validation error", err)
	}
}

func TestLoadRejectsInvalidDNSUpstreamTimeout(t *testing.T) {
	path := writeConfig(t, "dns:\n  upstream:\n    timeout: never\n")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "dns.upstream.timeout") {
		t.Fatalf("Load() error = %v, want timeout validation error", err)
	}
}

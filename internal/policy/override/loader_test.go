package override

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadValidOverrideFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overrides.json")
	contents := `{"overrides":{"example.com":"192.0.2.10"}}`
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	policy, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if policy.Count() != 1 {
		t.Fatalf("Count() = %d, want 1", policy.Count())
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overrides.json")
	if err := os.WriteFile(path, []byte(`{"overrides":{},"unknown":true}`), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("Load() error = %v, want unknown-field error", err)
	}
}

func TestLoadRejectsMissingOverridesObject(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overrides.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "overrides object") {
		t.Fatalf("Load() error = %v, want overrides-object error", err)
	}
}

func TestLoadRejectsMultipleJSONDocuments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overrides.json")
	if err := os.WriteFile(path, []byte("{\"overrides\":{}}\n{\"overrides\":{}}"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "exactly one JSON document") {
		t.Fatalf("Load() error = %v, want multiple-document error", err)
	}
}

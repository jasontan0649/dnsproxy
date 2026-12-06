package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAtomicWriteCreatesAndReplacesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policies", "overrides.json")
	if err := AtomicWrite(path, []byte("first"), 0o600); err != nil {
		t.Fatalf("AtomicWrite() create error = %v", err)
	}
	if err := AtomicWrite(path, []byte("second"), 0o600); err != nil {
		t.Fatalf("AtomicWrite() replace error = %v", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "second" {
		t.Fatalf("file contents = %q, want second", contents)
	}
}

func TestAtomicWriteRejectsEmptyPath(t *testing.T) {
	if err := AtomicWrite("", []byte("value"), 0o600); err == nil {
		t.Fatal("AtomicWrite() accepted an empty path")
	}
}

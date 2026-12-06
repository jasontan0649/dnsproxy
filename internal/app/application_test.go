package app

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/jasontan0649/dnsproxy/internal/config"
)

func TestRunCreatesDataDirectoryAndStopsOnCancellation(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "runtime", "data")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	application, err := New(
		config.Default(),
		filepath.Join(root, "config.yaml"),
		dataDir,
		BuildInfo{Version: "test"},
		logger,
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := application.Run(ctx); err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	info, err := os.Stat(dataDir)
	if err != nil {
		t.Fatalf("data directory was not created: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("data path is not a directory: %q", dataDir)
	}
}

func TestNewRejectsMissingDependencies(t *testing.T) {
	cfg := config.Default()
	if _, err := New(cfg, "config.yaml", "data", BuildInfo{}, nil); err == nil {
		t.Fatal("New() error = nil, want nil-logger error")
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := New(cfg, "", "data", BuildInfo{}, logger); err == nil {
		t.Fatal("New() error = nil, want missing-config-path error")
	}
	if _, err := New(cfg, "config.yaml", "", BuildInfo{}, logger); err == nil {
		t.Fatal("New() error = nil, want missing-data-dir error")
	}
}

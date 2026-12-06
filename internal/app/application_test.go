package app

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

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

type testService struct {
	started chan struct{}
}

func (s *testService) Run(ctx context.Context) error {
	s.started <- struct{}{}
	<-ctx.Done()
	return nil
}

func TestRunInvokesInjectedService(t *testing.T) {
	root := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	service := &testService{started: make(chan struct{}, 1)}
	application, err := New(config.Default(), filepath.Join(root, "config.yaml"), filepath.Join(root, "data"), BuildInfo{}, logger, service)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- application.Run(ctx) }()

	select {
	case <-service.started:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("injected service was not started")
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run() did not stop after cancellation")
	}
}

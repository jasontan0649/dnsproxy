package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/jasontan0649/dnsproxy/internal/config"
)

// BuildInfo is supplied by the executable entry point.
type BuildInfo struct {
	Version   string
	Commit    string
	BuildTime string
}

// Application is the composition and lifecycle boundary. Phase 1 intentionally
// starts no network listeners; DNS and administration services will be attached
// here in later milestones.
type Application struct {
	config     config.Config
	configPath string
	dataDir    string
	build      BuildInfo
	logger     *slog.Logger
}

func New(cfg config.Config, configPath, dataDir string, build BuildInfo, logger *slog.Logger) (*Application, error) {
	if logger == nil {
		return nil, fmt.Errorf("logger cannot be nil")
	}
	if configPath == "" {
		return nil, fmt.Errorf("configuration path cannot be empty")
	}
	if dataDir == "" {
		return nil, fmt.Errorf("data directory cannot be empty")
	}
	return &Application{
		config:     cfg,
		configPath: configPath,
		dataDir:    dataDir,
		build:      build,
		logger:     logger,
	}, nil
}

// Run creates the data directory, reports startup information, and waits for
// cancellation. Network services will be started and stopped here in later phases.
func (a *Application) Run(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("context cannot be nil")
	}
	if err := os.MkdirAll(a.dataDir, 0o750); err != nil {
		return fmt.Errorf("create data directory %q: %w", a.dataDir, err)
	}

	a.logger.Info("application started",
		"name", a.config.App.Name,
		"environment", a.config.App.Environment,
		"version", a.build.Version,
		"commit", a.build.Commit,
		"build_time", a.build.BuildTime,
		"config_file", a.configPath,
		"data_dir", a.dataDir,
	)

	<-ctx.Done()
	a.logger.Info("application shutdown requested")
	return nil
}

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

// Service is a long-running application component, such as the DNS server.
type Service interface {
	Run(context.Context) error
}

// Application is the composition and lifecycle boundary.
type Application struct {
	config     config.Config
	configPath string
	dataDir    string
	build      BuildInfo
	logger     *slog.Logger
	service    Service
}

func New(cfg config.Config, configPath, dataDir string, build BuildInfo, logger *slog.Logger, services ...Service) (*Application, error) {
	if logger == nil {
		return nil, fmt.Errorf("logger cannot be nil")
	}
	if configPath == "" {
		return nil, fmt.Errorf("configuration path cannot be empty")
	}
	if dataDir == "" {
		return nil, fmt.Errorf("data directory cannot be empty")
	}
	if len(services) > 1 {
		return nil, fmt.Errorf("at most one application service may be supplied")
	}

	var service Service
	if len(services) == 1 {
		service = services[0]
		if service == nil {
			return nil, fmt.Errorf("application service cannot be nil")
		}
	}

	return &Application{
		config:     cfg,
		configPath: configPath,
		dataDir:    dataDir,
		build:      build,
		logger:     logger,
		service:    service,
	}, nil
}

// Run creates the data directory, reports startup information, and runs the
// injected long-running service. Phase 1 behaviour remains available when no
// service is supplied.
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
	defer a.logger.Info("application shutdown")

	if a.service != nil {
		return a.service.Run(ctx)
	}

	<-ctx.Done()
	return nil
}

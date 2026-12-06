package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/jasontan0649/dnsproxy/internal/app"
	"github.com/jasontan0649/dnsproxy/internal/config"
	"github.com/jasontan0649/dnsproxy/internal/dnsserver"
	"github.com/jasontan0649/dnsproxy/internal/logging"
	"github.com/jasontan0649/dnsproxy/internal/platform"
	"github.com/jasontan0649/dnsproxy/internal/resolver/doh"
)

// These linker-set metadata values are immutable during normal application
// execution. Go's -X linker option requires string variables rather than constants.
var (
	version   = "0.1.0-dev"
	commit    = "not-set"
	buildTime = "not-set"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "dnsproxy:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("dnsproxy", flag.ContinueOnError)
	flags.SetOutput(stderr)

	configPathFlag := flags.String("config", "", "path to the YAML configuration file")
	checkConfig := flags.Bool("check-config", false, "load and validate the configuration, then exit")
	showVersion := flags.Bool("version", false, "print version information and exit")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: dnsproxy [options]")
		fmt.Fprintln(stderr, "")
		flags.PrintDefaults()
	}

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", flags.Args())
	}

	if *showVersion {
		_, err := fmt.Fprintf(stdout, "DNS Proxy 2.0\nVersion: %s\nCommit: %s\nBuild time: %s\n", version, commit, buildTime)
		return err
	}

	defaultPaths := platform.DefaultPaths()
	configPath := *configPathFlag
	if configPath == "" {
		configPath = defaultPaths.ConfigFile()
	}

	absoluteConfigPath, err := filepath.Abs(configPath)
	if err != nil {
		return fmt.Errorf("resolve configuration path: %w", err)
	}

	cfg, err := config.Load(absoluteConfigPath)
	if err != nil {
		return err
	}

	if *checkConfig {
		_, err := fmt.Fprintf(stdout, "Configuration is valid: %s\n", absoluteConfigPath)
		return err
	}

	dataDir := cfg.Paths.DataDir
	if dataDir == "" {
		dataDir = defaultPaths.DataDir
	} else if !filepath.IsAbs(dataDir) {
		// Relative data paths are anchored to the configuration file, never the
		// process working directory. This makes service execution deterministic.
		dataDir = filepath.Join(filepath.Dir(absoluteConfigPath), dataDir)
	}
	dataDir, err = filepath.Abs(dataDir)
	if err != nil {
		return fmt.Errorf("resolve data directory: %w", err)
	}

	logger, err := logging.New(cfg.Logging.Level, cfg.Logging.Format, os.Stdout)
	if err != nil {
		return fmt.Errorf("initialise logger: %w", err)
	}

	upstreamTimeout, err := time.ParseDuration(cfg.DNS.Upstream.Timeout)
	if err != nil {
		return fmt.Errorf("parse DNS upstream timeout: %w", err)
	}
	upstream, err := doh.NewGoogleDoH(cfg.DNS.Upstream.URL, upstreamTimeout)
	if err != nil {
		return fmt.Errorf("initialise Google DoH resolver: %w", err)
	}
	defer upstream.CloseIdleConnections()

	engine, err := dnsserver.NewEngine(upstream, logger)
	if err != nil {
		return fmt.Errorf("initialise DNS engine: %w", err)
	}
	dnsService, err := dnsserver.NewServer(dnsserver.ServerConfig{
		UDPAddress: cfg.DNS.Listen.UDP,
		TCPAddress: cfg.DNS.Listen.TCP,
	}, engine, logger)
	if err != nil {
		return fmt.Errorf("initialise DNS server: %w", err)
	}

	application, err := app.New(
		cfg,
		absoluteConfigPath,
		dataDir,
		app.BuildInfo{Version: version, Commit: commit, BuildTime: buildTime},
		logger,
		dnsService,
	)
	if err != nil {
		return fmt.Errorf("initialise application: %w", err)
	}

	ctx, cancel := platform.NotifyContext(context.Background())
	defer cancel()

	return application.Run(ctx)
}

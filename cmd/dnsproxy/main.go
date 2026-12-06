package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	adminserver "github.com/jasontan0649/dnsproxy/internal/admin"
	"github.com/jasontan0649/dnsproxy/internal/app"
	"github.com/jasontan0649/dnsproxy/internal/config"
	"github.com/jasontan0649/dnsproxy/internal/dnsserver"
	"github.com/jasontan0649/dnsproxy/internal/logging"
	"github.com/jasontan0649/dnsproxy/internal/platform"
	cloudflarepreferred "github.com/jasontan0649/dnsproxy/internal/policy/cloudflarepreferred"
	ecspolicy "github.com/jasontan0649/dnsproxy/internal/policy/ecs"
	ednspolicy "github.com/jasontan0649/dnsproxy/internal/policy/edns"
	ipv6filter "github.com/jasontan0649/dnsproxy/internal/policy/ipv6filter"
	overridepolicy "github.com/jasontan0649/dnsproxy/internal/policy/override"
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

	var dotTLSConfig *tls.Config
	dotSettings := cfg.DNS.DoT
	if dotSettings.Enabled {
		certificatePath := resolveConfigRelativePath(absoluteConfigPath, dotSettings.CertificateFile)
		privateKeyPath := resolveConfigRelativePath(absoluteConfigPath, dotSettings.PrivateKeyFile)
		certificate, loadErr := tls.LoadX509KeyPair(certificatePath, privateKeyPath)
		if loadErr != nil {
			return fmt.Errorf("load DoT certificate/key pair (%q, %q): %w", certificatePath, privateKeyPath, loadErr)
		}
		dotTLSConfig = &tls.Config{
			Certificates: []tls.Certificate{certificate},
			MinVersion:   tls.VersionTLS12,
		}
	}

	var ecsRequestPolicy *ecspolicy.Policy
	ecsSettings := cfg.DNS.Policies.ECS
	ecsMode := strings.ToLower(strings.TrimSpace(ecsSettings.ClientSubnetMode))
	if ecsMode == "" {
		ecsMode = string(ecspolicy.ModePeer)
	}
	if ecsSettings.Enabled && ecsMode != string(ecspolicy.ModeDisabled) {
		ecsRequestPolicy, err = ecspolicy.LoadWithOptions(ecsSettings.DefaultProfile, ecspolicy.FilePaths{
			Profiles:             resolveConfigRelativePath(absoluteConfigPath, ecsSettings.ProfilesFile),
			OptimizationProfiles: resolveConfigRelativePath(absoluteConfigPath, ecsSettings.OptimizationProfilesFile),
			DomainProfiles:       resolveConfigRelativePath(absoluteConfigPath, ecsSettings.DomainProfilesFile),
		}, ecspolicy.PolicyOptions{
			ClientSubnetMode:   ecspolicy.ClientSubnetMode(ecsMode),
			TrustedClientCIDRs: ecsSettings.TrustedClientCIDRs,
		})
		if err != nil {
			return fmt.Errorf("load ECS policy: %w", err)
		}
	}

	var domainOverridePolicy *overridepolicy.Policy
	overrideSettings := cfg.DNS.Policies.Overrides
	if overrideSettings.Enabled {
		overridePath := resolveConfigRelativePath(absoluteConfigPath, overrideSettings.File)
		domainOverridePolicy, err = overridepolicy.Load(overridePath)
		if err != nil {
			return fmt.Errorf("load domain overrides: %w", err)
		}
	}

	var ipv6FilterPolicy *ipv6filter.Policy
	ipv6FilterSettings := cfg.DNS.Policies.IPv6Filter
	if ipv6FilterSettings.Enabled {
		ipv6FilterPath := resolveConfigRelativePath(absoluteConfigPath, ipv6FilterSettings.File)
		ipv6FilterPolicy, err = ipv6filter.Load(ipv6FilterPath)
		if err != nil {
			return fmt.Errorf("load IPv6 filtering policy: %w", err)
		}
	}

	var cloudflarePreferredPolicy *cloudflarepreferred.Policy
	cloudflareSettings := cfg.DNS.Policies.CloudflarePreferred
	cloudflareDomainsPath := ""
	if cloudflareSettings.Enabled {
		if !cloudflareSettings.AllDomains {
			cloudflareDomainsPath = resolveConfigRelativePath(absoluteConfigPath, cloudflareSettings.DomainsFile)
		}
		cloudflarePreferredPolicy, err = cloudflarepreferred.Load(cloudflareSettings.AllDomains, cloudflarepreferred.Files{
			CandidateIPs:     resolveConfigRelativePath(absoluteConfigPath, cloudflareSettings.CandidateIPsFile),
			CloudflareRanges: resolveConfigRelativePath(absoluteConfigPath, cloudflareSettings.CloudflareRangesFile),
			Domains:          cloudflareDomainsPath,
		})
		if err != nil {
			return fmt.Errorf("load Cloudflare preferred-IP policy: %w", err)
		}
	}

	if cfg.Admin.Enabled {
		tokenPath := resolveConfigRelativePath(absoluteConfigPath, cfg.Admin.TokenFile)
		if err := adminserver.ValidateTokenFile(tokenPath); err != nil {
			return fmt.Errorf("validate administration token: %w", err)
		}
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

	logBuffer := logging.NewRingBuffer(200)
	logger, err := logging.New(cfg.Logging.Level, cfg.Logging.Format, io.MultiWriter(os.Stdout, logBuffer))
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

	var requestPolicies []dnsserver.RequestPolicy

	ednsSettings := cfg.DNS.Policies.EDNS
	ednsRequestPolicy, err := ednspolicy.NewPolicy(ednsSettings.Enabled, ednsSettings.UDPPayloadSize, ednsSettings.DNSSECOK)
	if err != nil {
		return fmt.Errorf("initialise EDNS policy: %w", err)
	}
	if ednsSettings.Enabled {
		requestPolicies = append(requestPolicies, ednsRequestPolicy)
		logger.Info("EDNS policy enabled",
			"udp_payload_size", ednsSettings.UDPPayloadSize,
			"dnssec_ok", ednsSettings.DNSSECOK,
		)
	}

	if ecsRequestPolicy != nil {
		requestPolicies = append(requestPolicies, ecsRequestPolicy)
		logger.Info("ECS policy enabled",
			"client_subnet_mode", ecsMode,
			"default_profile", ecsSettings.DefaultProfile,
			"trusted_client_cidrs", ecsSettings.TrustedClientCIDRs,
			"profiles_file", resolveConfigRelativePath(absoluteConfigPath, ecsSettings.ProfilesFile),
			"optimization_profiles_file", resolveConfigRelativePath(absoluteConfigPath, ecsSettings.OptimizationProfilesFile),
			"domain_profiles_file", resolveConfigRelativePath(absoluteConfigPath, ecsSettings.DomainProfilesFile),
		)
	} else {
		// Always strip client-supplied ECS when the feature is disabled, rather
		// than accidentally forwarding an untrusted ECS option upstream.
		requestPolicies = append(requestPolicies, ecspolicy.NewDisabledPolicy())
		logger.Info("ECS policy disabled or set to disabled mode")
	}

	var responsePolicies []dnsserver.ResponsePolicy
	if domainOverridePolicy != nil {
		responsePolicies = append(responsePolicies, domainOverridePolicy)
		logger.Info("domain override policy enabled",
			"entries", domainOverridePolicy.Count(),
			"file", resolveConfigRelativePath(absoluteConfigPath, overrideSettings.File),
		)
	} else {
		logger.Info("domain override policy disabled")
	}

	var responseProcessors []dnsserver.ResponseProcessor
	if cloudflarePreferredPolicy != nil {
		responseProcessors = append(responseProcessors, cloudflarePreferredPolicy)
		logger.Info("Cloudflare preferred-IP policy enabled",
			"candidate_ips", cloudflarePreferredPolicy.CandidateCount(),
			"cloudflare_ipv4_ranges", cloudflarePreferredPolicy.CloudflareRangeCount(),
			"all_domains", cloudflareSettings.AllDomains,
			"allowlisted_domains", cloudflarePreferredPolicy.AllowlistCount(),
			"candidate_ips_file", resolveConfigRelativePath(absoluteConfigPath, cloudflareSettings.CandidateIPsFile),
			"cloudflare_ranges_file", resolveConfigRelativePath(absoluteConfigPath, cloudflareSettings.CloudflareRangesFile),
			"domains_file", cloudflareDomainsPath,
		)
		if cloudflarePreferredPolicy.CandidateCount() == 0 {
			logger.Warn("Cloudflare preferred-IP candidate pool is empty; eligible A responses will remain unchanged")
		}
	} else {
		logger.Info("Cloudflare preferred-IP policy disabled")
	}

	if ipv6FilterPolicy != nil {
		ipv4Rules, ipv6Rules, cnameRules := ipv6FilterPolicy.Counts()
		responseProcessors = append(responseProcessors, ipv6FilterPolicy)
		logger.Info("IPv6 filtering policy enabled",
			"ipv4_rules", ipv4Rules,
			"ipv6_rules", ipv6Rules,
			"cname_rules", cnameRules,
			"file", resolveConfigRelativePath(absoluteConfigPath, ipv6FilterSettings.File),
		)
	} else {
		logger.Info("IPv6 filtering policy disabled")
	}

	if dotSettings.Enabled {
		logger.Info("DNS over TLS enabled",
			"listen", dotSettings.ListenAddress,
			"certificate_file", resolveConfigRelativePath(absoluteConfigPath, dotSettings.CertificateFile),
			"minimum_tls_version", "1.2",
		)
	} else {
		logger.Info("DNS over TLS disabled")
	}

	engine, err := dnsserver.NewEngineWithPipeline(upstream, logger, responsePolicies, responseProcessors, requestPolicies...)
	if err != nil {
		return fmt.Errorf("initialise DNS engine: %w", err)
	}
	dnsServerConfig := dnsserver.ServerConfig{
		UDPAddress: cfg.DNS.Listen.UDP,
		TCPAddress: cfg.DNS.Listen.TCP,
	}
	if dotSettings.Enabled {
		dnsServerConfig.DotAddress = dotSettings.ListenAddress
		dnsServerConfig.DoTTLSConfig = dotTLSConfig
	}
	dnsService, err := dnsserver.NewServer(dnsServerConfig, engine, logger)
	if err != nil {
		return fmt.Errorf("initialise DNS server: %w", err)
	}

	buildInfo := app.BuildInfo{Version: version, Commit: commit, BuildTime: buildTime}
	services := []app.Service{dnsService}
	if cfg.Admin.Enabled {
		tokenPath := resolveConfigRelativePath(absoluteConfigPath, cfg.Admin.TokenFile)
		adminService, adminErr := adminserver.NewServer(adminserver.ServerOptions{
			ListenAddress: cfg.Admin.Listen,
			TokenFile:     tokenPath,
			ConfigPath:    absoluteConfigPath,
			PolicyConfig:  cfg,
			Config: adminserver.RuntimeConfig{
				Name: cfg.App.Name, Environment: cfg.App.Environment,
				UDPAddress: cfg.DNS.Listen.UDP, TCPAddress: cfg.DNS.Listen.TCP,
				DoTEnabled: cfg.DNS.DoT.Enabled, DoTAddress: cfg.DNS.DoT.ListenAddress,
				UpstreamURL:          cfg.DNS.Upstream.URL,
				EDNSEnabled:          cfg.DNS.Policies.EDNS.Enabled,
				ECSEnabled:           cfg.DNS.Policies.ECS.Enabled,
				OverridesEnabled:     cfg.DNS.Policies.Overrides.Enabled,
				IPv6FilterEnabled:    cfg.DNS.Policies.IPv6Filter.Enabled,
				CloudflareEnabled:    cfg.DNS.Policies.CloudflarePreferred.Enabled,
				CloudflareAllDomains: cfg.DNS.Policies.CloudflarePreferred.AllDomains,
			},
			Build:  adminserver.BuildInfo{Version: version, Commit: commit, BuildTime: buildTime},
			Logger: logger,
			Logs:   logBuffer,
		})
		if adminErr != nil {
			return fmt.Errorf("initialise administration server: %w", adminErr)
		}
		services = append(services, adminService)
		logger.Info("administration interface configured", "listen", cfg.Admin.Listen)
	} else {
		logger.Info("administration interface disabled")
	}

	service, err := app.NewGroup(services...)
	if err != nil {
		return fmt.Errorf("initialise application services: %w", err)
	}

	application, err := app.New(
		cfg,
		absoluteConfigPath,
		dataDir,
		buildInfo,
		logger,
		service,
	)
	if err != nil {
		return fmt.Errorf("initialise application: %w", err)
	}

	ctx, cancel := platform.NotifyContext(context.Background())
	defer cancel()

	return application.Run(ctx)
}

func resolveConfigRelativePath(configFile, configuredPath string) string {
	if filepath.IsAbs(configuredPath) {
		return filepath.Clean(configuredPath)
	}
	return filepath.Clean(filepath.Join(filepath.Dir(configFile), configuredPath))
}

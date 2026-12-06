package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Validate checks the configuration contract implemented by the application.
func Validate(cfg Config) error {
	if strings.TrimSpace(cfg.App.Name) == "" {
		return fmt.Errorf("app.name cannot be empty")
	}

	switch strings.ToLower(strings.TrimSpace(cfg.App.Environment)) {
	case "development", "test", "production":
	default:
		return fmt.Errorf("app.environment must be development, test, or production")
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Logging.Level)) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("logging.level must be debug, info, warn, or error")
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Logging.Format)) {
	case "text", "json":
	default:
		return fmt.Errorf("logging.format must be text or json")
	}

	if strings.ContainsRune(cfg.Paths.DataDir, '\x00') {
		return fmt.Errorf("paths.data_dir contains a NUL character")
	}

	admin := cfg.Admin
	if strings.ContainsRune(admin.Listen, '\x00') || strings.ContainsRune(admin.TokenFile, '\x00') {
		return fmt.Errorf("admin settings contain a NUL character")
	}
	if admin.Enabled {
		if err := validateListenAddress("admin.listen", admin.Listen); err != nil {
			return err
		}
		_, adminPortText, _ := net.SplitHostPort(admin.Listen)
		adminPort, portErr := strconv.Atoi(adminPortText)
		if portErr != nil || adminPort < 1 || adminPort > 65535 {
			return fmt.Errorf("admin.listen port must be between 1 and 65535")
		}
		host, _, _ := net.SplitHostPort(admin.Listen)
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("admin.listen must bind to a literal loopback IP address; use a trusted reverse proxy for remote access")
		}
		if strings.TrimSpace(admin.TokenFile) == "" {
			return fmt.Errorf("admin.token_file cannot be empty when administration is enabled")
		}
	}

	if err := validateListenAddress("dns.listen.udp", cfg.DNS.Listen.UDP); err != nil {
		return err
	}
	if err := validateListenAddress("dns.listen.tcp", cfg.DNS.Listen.TCP); err != nil {
		return err
	}

	upstreamURL, err := url.Parse(strings.TrimSpace(cfg.DNS.Upstream.URL))
	if err != nil || upstreamURL.Scheme != "https" || upstreamURL.Host == "" || upstreamURL.User != nil || upstreamURL.Fragment != "" {
		return fmt.Errorf("dns.upstream.url must be an absolute HTTPS URL without user information or a fragment")
	}

	timeout, err := time.ParseDuration(strings.TrimSpace(cfg.DNS.Upstream.Timeout))
	if err != nil || timeout <= 0 {
		return fmt.Errorf("dns.upstream.timeout must be a positive Go duration such as 5s or 1500ms")
	}

	dot := cfg.DNS.DoT
	for field, value := range map[string]string{
		"listen":           dot.ListenAddress,
		"certificate_file": dot.CertificateFile,
		"private_key_file": dot.PrivateKeyFile,
	} {
		if strings.ContainsRune(value, '\x00') {
			return fmt.Errorf("dns.dot.%s contains a NUL character", field)
		}
	}
	if dot.Enabled {
		if err := validateListenAddress("dns.dot.listen", dot.ListenAddress); err != nil {
			return err
		}
		if strings.TrimSpace(dot.CertificateFile) == "" {
			return fmt.Errorf("dns.dot.certificate_file cannot be empty when DoT is enabled")
		}
		if strings.TrimSpace(dot.PrivateKeyFile) == "" {
			return fmt.Errorf("dns.dot.private_key_file cannot be empty when DoT is enabled")
		}
	}

	if cfg.DNS.Policies.EDNS.Enabled {
		payloadSize := cfg.DNS.Policies.EDNS.UDPPayloadSize
		if payloadSize < 512 || payloadSize > 4096 {
			return fmt.Errorf("dns.policies.edns.udp_payload_size must be between 512 and 4096 when EDNS is enabled")
		}
	}

	ecs := cfg.DNS.Policies.ECS
	mode := strings.ToLower(strings.TrimSpace(ecs.ClientSubnetMode))
	if mode == "" {
		mode = "peer"
	}
	switch mode {
	case "peer", "request", "disabled":
	default:
		return fmt.Errorf("dns.policies.ecs.client_subnet_mode must be peer, request, or disabled")
	}
	for index, cidr := range ecs.TrustedClientCIDRs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("dns.policies.ecs.trusted_client_cidrs[%d] is invalid: %w", index, err)
		}
	}
	if ecs.Enabled && mode == "request" && len(ecs.TrustedClientCIDRs) == 0 {
		return fmt.Errorf("dns.policies.ecs.trusted_client_cidrs must contain at least one CIDR when client_subnet_mode is request")
	}
	if ecs.Enabled && mode != "disabled" {
		if strings.TrimSpace(ecs.DefaultProfile) == "" {
			return fmt.Errorf("dns.policies.ecs.default_profile cannot be empty when ECS is enabled")
		}
		if strings.TrimSpace(ecs.ProfilesFile) == "" {
			return fmt.Errorf("dns.policies.ecs.profiles_file cannot be empty when ECS is enabled")
		}
		if strings.TrimSpace(ecs.OptimizationProfilesFile) == "" {
			return fmt.Errorf("dns.policies.ecs.optimization_profiles_file cannot be empty when ECS is enabled")
		}
		if strings.TrimSpace(ecs.DomainProfilesFile) == "" {
			return fmt.Errorf("dns.policies.ecs.domain_profiles_file cannot be empty when ECS is enabled")
		}
	}

	overrides := cfg.DNS.Policies.Overrides
	if strings.ContainsRune(overrides.File, '\x00') {
		return fmt.Errorf("dns.policies.overrides.file contains a NUL character")
	}
	if overrides.Enabled && strings.TrimSpace(overrides.File) == "" {
		return fmt.Errorf("dns.policies.overrides.file cannot be empty when domain overrides are enabled")
	}

	ipv6Filter := cfg.DNS.Policies.IPv6Filter
	if strings.ContainsRune(ipv6Filter.File, '\x00') {
		return fmt.Errorf("dns.policies.ipv6_filter.file contains a NUL character")
	}
	if ipv6Filter.Enabled && strings.TrimSpace(ipv6Filter.File) == "" {
		return fmt.Errorf("dns.policies.ipv6_filter.file cannot be empty when IPv6 filtering is enabled")
	}

	cloudflare := cfg.DNS.Policies.CloudflarePreferred
	for field, value := range map[string]string{
		"candidate_ips_file":     cloudflare.CandidateIPsFile,
		"cloudflare_ranges_file": cloudflare.CloudflareRangesFile,
		"domains_file":           cloudflare.DomainsFile,
	} {
		if strings.ContainsRune(value, '\x00') {
			return fmt.Errorf("dns.policies.cloudflare_preferred.%s contains a NUL character", field)
		}
	}
	if cloudflare.Enabled {
		if strings.TrimSpace(cloudflare.CandidateIPsFile) == "" {
			return fmt.Errorf("dns.policies.cloudflare_preferred.candidate_ips_file cannot be empty when Cloudflare preferred-IP is enabled")
		}
		if strings.TrimSpace(cloudflare.CloudflareRangesFile) == "" {
			return fmt.Errorf("dns.policies.cloudflare_preferred.cloudflare_ranges_file cannot be empty when Cloudflare preferred-IP is enabled")
		}
		if !cloudflare.AllDomains && strings.TrimSpace(cloudflare.DomainsFile) == "" {
			return fmt.Errorf("dns.policies.cloudflare_preferred.domains_file cannot be empty when all_domains is false")
		}
	}

	return nil
}

func validateListenAddress(field, address string) error {
	if strings.TrimSpace(address) == "" {
		return fmt.Errorf("%s cannot be empty", field)
	}

	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%s must be a host:port address: %w", field, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("%s port must be a number from 0 to 65535", field)
	}
	return nil
}

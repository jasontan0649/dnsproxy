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
	if cfg.DNS.Policies.ECS.Enabled {
		t.Error("ECS should be disabled by default")
	}
	if cfg.DNS.Policies.ECS.ClientSubnetMode != "peer" {
		t.Errorf("ECS client subnet mode default = %q, want peer", cfg.DNS.Policies.ECS.ClientSubnetMode)
	}
	if cfg.DNS.Policies.EDNS.Enabled || cfg.DNS.Policies.EDNS.UDPPayloadSize != 1232 {
		t.Errorf("EDNS defaults = %+v, want disabled with payload size 1232", cfg.DNS.Policies.EDNS)
	}
	if cfg.DNS.Policies.ECS.DefaultProfile != "default" || cfg.DNS.Policies.ECS.ProfilesFile == "" {
		t.Errorf("ECS defaults = %+v, want default profile and policy file paths", cfg.DNS.Policies.ECS)
	}
}

func TestLoadAppliesDoTDefaults(t *testing.T) {
	path := writeConfig(t, "app:\n  name: Test Proxy\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	dot := cfg.DNS.DoT
	if dot.Enabled {
		t.Fatal("DoT should be disabled by default")
	}
	if dot.ListenAddress != "127.0.0.1:8853" {
		t.Errorf("DoT listen default = %q, want 127.0.0.1:8853", dot.ListenAddress)
	}
	if dot.CertificateFile == "" || dot.PrivateKeyFile == "" {
		t.Fatalf("DoT certificate defaults must be populated: %+v", dot)
	}
}

func TestLoadAcceptsEnabledDoT(t *testing.T) {
	path := writeConfig(t, `dns:
  dot:
    enabled: true
    listen: "127.0.0.1:8853"
    certificate_file: ../.local-data/tls/server.crt
    private_key_file: ../.local-data/tls/server.key
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.DNS.DoT.Enabled || cfg.DNS.DoT.ListenAddress != "127.0.0.1:8853" {
		t.Fatalf("DoT configuration = %+v", cfg.DNS.DoT)
	}
}

func TestLoadRejectsEnabledDoTMissingCertificateOrKey(t *testing.T) {
	tests := []struct {
		name    string
		content string
		field   string
	}{
		{
			name: "missing certificate",
			content: `dns:
  dot:
    enabled: true
    listen: "127.0.0.1:8853"
    certificate_file: ""
    private_key_file: tls/server.key
`,
			field: "certificate_file",
		},
		{
			name: "missing private key",
			content: `dns:
  dot:
    enabled: true
    listen: "127.0.0.1:8853"
    certificate_file: tls/server.crt
    private_key_file: ""
`,
			field: "private_key_file",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := writeConfig(t, test.content)
			if _, err := Load(path); err == nil || !strings.Contains(err.Error(), test.field) {
				t.Fatalf("Load() error = %v, want %s validation error", err, test.field)
			}
		})
	}
}

func TestLoadRejectsInvalidDoTListenAddress(t *testing.T) {
	path := writeConfig(t, `dns:
  dot:
    enabled: true
    listen: "127.0.0.1"
    certificate_file: tls/server.crt
    private_key_file: tls/server.key
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "dns.dot.listen") {
		t.Fatalf("Load() error = %v, want DoT listen address validation error", err)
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

func TestLoadRejectsEnabledECSWithoutPolicyPaths(t *testing.T) {
	path := writeConfig(t, `dns:
  policies:
    ecs:
      enabled: true
      default_profile: default
      profiles_file: ""
      optimization_profiles_file: ""
      domain_profiles_file: ""
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "dns.policies.ecs.profiles_file") {
		t.Fatalf("Load() error = %v, want ECS profiles_file validation error", err)
	}
}

func TestLoadAcceptsEDNSAndTrustedRequestECS(t *testing.T) {
	path := writeConfig(t, `dns:
  policies:
    edns:
      enabled: true
      udp_payload_size: 1232
      dnssec_ok: false
    ecs:
      enabled: true
      client_subnet_mode: request
      trusted_client_cidrs:
        - "127.0.0.1/32"
        - "::1/128"
      default_profile: default
      profiles_file: policies/ecs-profiles.json
      optimization_profiles_file: policies/ecs-optimization-profiles.json
      domain_profiles_file: policies/domain-ecs-profiles.json
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.DNS.Policies.EDNS.Enabled || cfg.DNS.Policies.EDNS.UDPPayloadSize != 1232 || cfg.DNS.Policies.EDNS.DNSSECOK {
		t.Fatalf("EDNS configuration = %+v, want enabled/1232/DO=false", cfg.DNS.Policies.EDNS)
	}
	if cfg.DNS.Policies.ECS.ClientSubnetMode != "request" || len(cfg.DNS.Policies.ECS.TrustedClientCIDRs) != 2 {
		t.Fatalf("ECS request mode configuration = %+v", cfg.DNS.Policies.ECS)
	}
}

func TestLoadRejectsRequestModeWithoutTrustedCIDRs(t *testing.T) {
	path := writeConfig(t, `dns:
  policies:
    ecs:
      enabled: true
      client_subnet_mode: request
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "trusted_client_cidrs") {
		t.Fatalf("Load() error = %v, want trusted_client_cidrs validation error", err)
	}
}

func TestLoadRejectsInvalidTrustedClientCIDR(t *testing.T) {
	path := writeConfig(t, `dns:
  policies:
    ecs:
      trusted_client_cidrs:
        - "not-a-cidr"
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "trusted_client_cidrs[0]") {
		t.Fatalf("Load() error = %v, want trusted CIDR validation error", err)
	}
}

func TestLoadRejectsInvalidEDNSPayloadSize(t *testing.T) {
	path := writeConfig(t, `dns:
  policies:
    edns:
      enabled: true
      udp_payload_size: 5000
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "udp_payload_size") {
		t.Fatalf("Load() error = %v, want EDNS UDP payload validation error", err)
	}
}

func TestLoadAppliesDomainOverrideDefaults(t *testing.T) {
	path := writeConfig(t, "app:\n  name: Test Proxy\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.DNS.Policies.Overrides.Enabled {
		t.Fatal("domain overrides should be disabled by default")
	}
	if cfg.DNS.Policies.Overrides.File != "policies/overrides.json" {
		t.Fatalf("override file default = %q, want policies/overrides.json", cfg.DNS.Policies.Overrides.File)
	}
}

func TestLoadAcceptsEnabledDomainOverrides(t *testing.T) {
	path := writeConfig(t, `dns:
  policies:
    overrides:
      enabled: true
      file: policies/overrides.json
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.DNS.Policies.Overrides.Enabled {
		t.Fatal("domain overrides should be enabled")
	}
}

func TestLoadRejectsEnabledDomainOverridesWithoutFile(t *testing.T) {
	path := writeConfig(t, `dns:
  policies:
    overrides:
      enabled: true
      file: ""
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "dns.policies.overrides.file") {
		t.Fatalf("Load() error = %v, want override file validation error", err)
	}
}

func TestLoadAppliesIPv6FilterDefaults(t *testing.T) {
	path := writeConfig(t, "app:\n  name: Test Proxy\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.DNS.Policies.IPv6Filter.Enabled {
		t.Fatal("IPv6 filtering should be disabled by default")
	}
	if cfg.DNS.Policies.IPv6Filter.File != "policies/ipv6_block.json" {
		t.Fatalf("IPv6 filter file = %q, want policies/ipv6_block.json", cfg.DNS.Policies.IPv6Filter.File)
	}
}

func TestLoadAcceptsEnabledIPv6Filter(t *testing.T) {
	path := writeConfig(t, `dns:
  policies:
    ipv6_filter:
      enabled: true
      file: policies/ipv6_block.json
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.DNS.Policies.IPv6Filter.Enabled || cfg.DNS.Policies.IPv6Filter.File != "policies/ipv6_block.json" {
		t.Fatalf("IPv6 filter configuration = %+v", cfg.DNS.Policies.IPv6Filter)
	}
}

func TestLoadRejectsEnabledIPv6FilterWithoutFile(t *testing.T) {
	path := writeConfig(t, `dns:
  policies:
    ipv6_filter:
      enabled: true
      file: ""
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "dns.policies.ipv6_filter.file") {
		t.Fatalf("Load() error = %v, want IPv6 filter file validation error", err)
	}
}

func TestLoadAppliesCloudflarePreferredDefaults(t *testing.T) {
	path := writeConfig(t, "app:\n  name: Test Proxy\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	settings := cfg.DNS.Policies.CloudflarePreferred
	if settings.Enabled || settings.AllDomains {
		t.Fatalf("Cloudflare preferred defaults = %+v, want disabled allowlist mode", settings)
	}
	if settings.CandidateIPsFile != "policies/cloudflare-low-latency-ips.txt" ||
		settings.CloudflareRangesFile != "policies/cloudflare-ipv4-ranges.txt" ||
		settings.DomainsFile != "policies/cloudflare-preferred-domains.json" {
		t.Fatalf("Cloudflare preferred paths = %+v, want default policy paths", settings)
	}
}

func TestLoadAcceptsCloudflarePreferredAllDomainMode(t *testing.T) {
	path := writeConfig(t, `dns:
  policies:
    cloudflare_preferred:
      enabled: true
      all_domains: true
      candidate_ips_file: policies/cloudflare-low-latency-ips.txt
      cloudflare_ranges_file: policies/cloudflare-ipv4-ranges.txt
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.DNS.Policies.CloudflarePreferred.Enabled || !cfg.DNS.Policies.CloudflarePreferred.AllDomains {
		t.Fatalf("Cloudflare preferred configuration = %+v", cfg.DNS.Policies.CloudflarePreferred)
	}
}

func TestLoadRejectsEnabledCloudflarePreferredWithoutCandidateFile(t *testing.T) {
	path := writeConfig(t, `dns:
  policies:
    cloudflare_preferred:
      enabled: true
      all_domains: true
      candidate_ips_file: ""
      cloudflare_ranges_file: policies/cloudflare-ipv4-ranges.txt
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "candidate_ips_file") {
		t.Fatalf("Load() error = %v, want candidate_ips_file validation error", err)
	}
}

func TestLoadRejectsEnabledCloudflarePreferredWithoutAllowlistFile(t *testing.T) {
	path := writeConfig(t, `dns:
  policies:
    cloudflare_preferred:
      enabled: true
      all_domains: false
      candidate_ips_file: policies/cloudflare-low-latency-ips.txt
      cloudflare_ranges_file: policies/cloudflare-ipv4-ranges.txt
      domains_file: ""
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "domains_file") {
		t.Fatalf("Load() error = %v, want domains_file validation error", err)
	}
}

func TestLoadAppliesAdminDefaults(t *testing.T) {
	path := writeConfig(t, "app:\n  name: Test Proxy\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Admin.Enabled {
		t.Fatal("admin should be disabled by default")
	}
	if cfg.Admin.Listen != "127.0.0.1:8080" || cfg.Admin.TokenFile == "" {
		t.Fatalf("admin defaults = %+v", cfg.Admin)
	}
}

func TestLoadAcceptsLoopbackAdminWithTokenFile(t *testing.T) {
	path := writeConfig(t, `admin:
  enabled: true
  listen: "127.0.0.1:8080"
  token_file: ../.local-data/admin.token
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Admin.Enabled || cfg.Admin.Listen != "127.0.0.1:8080" {
		t.Fatalf("admin config = %+v", cfg.Admin)
	}
}

func TestLoadRejectsNonLoopbackAdminBind(t *testing.T) {
	path := writeConfig(t, `admin:
  enabled: true
  listen: "0.0.0.0:8080"
  token_file: ../.local-data/admin.token
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("Load() error = %v, want loopback bind rejection", err)
	}
}

func TestLoadRejectsEnabledAdminWithoutTokenFile(t *testing.T) {
	path := writeConfig(t, `admin:
  enabled: true
  listen: "127.0.0.1:8080"
  token_file: ""
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "admin.token_file") {
		t.Fatalf("Load() error = %v, want admin token file validation", err)
	}
}

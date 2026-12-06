package config

// Config contains platform-independent application settings.
type Config struct {
	App     AppConfig     `yaml:"app"`
	Logging LoggingConfig `yaml:"logging"`
	Paths   PathsConfig   `yaml:"paths"`
	DNS     DNSConfig     `yaml:"dns"`
	Admin   AdminConfig   `yaml:"admin"`
}

// AdminConfig controls the optional local web administration interface. It is
// loopback-only by design; remote access should be provided through a trusted
// overlay-network reverse proxy such as Tailscale Serve.
type AdminConfig struct {
	Enabled   bool   `yaml:"enabled"`
	Listen    string `yaml:"listen"`
	TokenFile string `yaml:"token_file"`
}

type AppConfig struct {
	Name        string `yaml:"name"`
	Environment string `yaml:"environment"`
}

type LoggingConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

type PathsConfig struct {
	// DataDir may be absolute or relative to the directory containing config.yaml.
	// An empty value selects the operating-system default.
	DataDir string `yaml:"data_dir"`
}

// DNSConfig contains inbound listener, upstream resolver, and DNS policy settings.
type DNSConfig struct {
	Listen   DNSListenConfig   `yaml:"listen"`
	Upstream DNSUpstreamConfig `yaml:"upstream"`
	DoT      DNSDoTConfig      `yaml:"dot"`
	Policies DNSPoliciesConfig `yaml:"policies"`
}

// DNSDoTConfig controls the optional inbound DNS over TLS listener. Certificate
// issuance and renewal are intentionally handled outside DNS Proxy.
type DNSDoTConfig struct {
	Enabled         bool   `yaml:"enabled"`
	ListenAddress   string `yaml:"listen"`
	CertificateFile string `yaml:"certificate_file"`
	PrivateKeyFile  string `yaml:"private_key_file"`
}

type DNSPoliciesConfig struct {
	EDNS                EDNSConfig                `yaml:"edns"`
	ECS                 ECSConfig                 `yaml:"ecs"`
	Overrides           OverridesConfig           `yaml:"overrides"`
	IPv6Filter          IPv6FilterConfig          `yaml:"ipv6_filter"`
	CloudflarePreferred CloudflarePreferredConfig `yaml:"cloudflare_preferred"`
}

// OverridesConfig controls exact-domain IPv4 A-record overrides.
type OverridesConfig struct {
	Enabled bool   `yaml:"enabled"`
	File    string `yaml:"file"`
}

// EDNSConfig controls the EDNS(0) OPT record added to upstream DNS requests.
type EDNSConfig struct {
	Enabled        bool   `yaml:"enabled"`
	UDPPayloadSize uint16 `yaml:"udp_payload_size"`
	DNSSECOK       bool   `yaml:"dnssec_ok"`
}

// IPv6FilterConfig controls AAAA response filtering using an external JSON file.
type IPv6FilterConfig struct {
	Enabled bool   `yaml:"enabled"`
	File    string `yaml:"file"`
}

// CloudflarePreferredConfig controls deterministic replacement of existing
// Cloudflare IPv4 A answers with addresses from an operator-tested pool.
type CloudflarePreferredConfig struct {
	Enabled              bool   `yaml:"enabled"`
	AllDomains           bool   `yaml:"all_domains"`
	CandidateIPsFile     string `yaml:"candidate_ips_file"`
	CloudflareRangesFile string `yaml:"cloudflare_ranges_file"`
	DomainsFile          string `yaml:"domains_file"`
}

// ECSConfig controls EDNS Client Subnet request processing. ECS is disabled by
// default because it sends a client-derived subnet to the upstream resolver.
type ECSConfig struct {
	Enabled                  bool     `yaml:"enabled"`
	ClientSubnetMode         string   `yaml:"client_subnet_mode"`
	TrustedClientCIDRs       []string `yaml:"trusted_client_cidrs"`
	DefaultProfile           string   `yaml:"default_profile"`
	ProfilesFile             string   `yaml:"profiles_file"`
	OptimizationProfilesFile string   `yaml:"optimization_profiles_file"`
	DomainProfilesFile       string   `yaml:"domain_profiles_file"`
}

type DNSListenConfig struct {
	UDP string `yaml:"udp"`
	TCP string `yaml:"tcp"`
}

type DNSUpstreamConfig struct {
	URL     string `yaml:"url"`
	Timeout string `yaml:"timeout"`
}

// Default returns safe defaults for settings that may be omitted from YAML.
// The DNS listeners bind to loopback on an unprivileged port so a new local
// installation does not accidentally expose a public recursive resolver.
func Default() Config {
	return Config{
		App: AppConfig{
			Name:        "DNS Proxy 2.0",
			Environment: "production",
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "text",
		},
		Admin: AdminConfig{
			Enabled:   false,
			Listen:    "127.0.0.1:8080",
			TokenFile: "../.local-data/admin.token",
		},
		DNS: DNSConfig{
			Listen: DNSListenConfig{
				UDP: "127.0.0.1:5353",
				TCP: "127.0.0.1:5353",
			},
			Upstream: DNSUpstreamConfig{
				URL:     "https://dns.google/dns-query",
				Timeout: "5s",
			},
			DoT: DNSDoTConfig{
				Enabled:         false,
				ListenAddress:   "127.0.0.1:8853",
				CertificateFile: "tls/server.crt",
				PrivateKeyFile:  "tls/server.key",
			},
			Policies: DNSPoliciesConfig{
				EDNS: EDNSConfig{
					Enabled:        false,
					UDPPayloadSize: 1232,
					DNSSECOK:       false,
				},
				ECS: ECSConfig{
					Enabled:                  false,
					ClientSubnetMode:         "peer",
					TrustedClientCIDRs:       []string{},
					DefaultProfile:           "default",
					ProfilesFile:             "policies/ecs-profiles.json",
					OptimizationProfilesFile: "policies/ecs-optimization-profiles.json",
					DomainProfilesFile:       "policies/domain-ecs-profiles.json",
				},
				Overrides: OverridesConfig{
					Enabled: false,
					File:    "policies/overrides.json",
				},
				IPv6Filter: IPv6FilterConfig{
					Enabled: false,
					File:    "policies/ipv6_block.json",
				},
				CloudflarePreferred: CloudflarePreferredConfig{
					Enabled:              false,
					AllDomains:           false,
					CandidateIPsFile:     "policies/cloudflare-low-latency-ips.txt",
					CloudflareRangesFile: "policies/cloudflare-ipv4-ranges.txt",
					DomainsFile:          "policies/cloudflare-preferred-domains.json",
				},
			},
		},
	}
}

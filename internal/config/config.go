package config

// Config contains platform-independent application settings. Feature-specific
// settings are introduced with the implementation of each feature phase.
type Config struct {
	App     AppConfig     `yaml:"app"`
	Logging LoggingConfig `yaml:"logging"`
	Paths   PathsConfig   `yaml:"paths"`
	DNS     DNSConfig     `yaml:"dns"`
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

// DNSConfig contains the Phase 2 inbound listener and upstream resolver settings.
type DNSConfig struct {
	Listen   DNSListenConfig   `yaml:"listen"`
	Upstream DNSUpstreamConfig `yaml:"upstream"`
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
		DNS: DNSConfig{
			Listen: DNSListenConfig{
				UDP: "127.0.0.1:5353",
				TCP: "127.0.0.1:5353",
			},
			Upstream: DNSUpstreamConfig{
				URL:     "https://dns.google/dns-query",
				Timeout: "5s",
			},
		},
	}
}

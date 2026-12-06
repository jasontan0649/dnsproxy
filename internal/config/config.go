package config

// Config contains the platform-independent settings understood by the Phase 1
// foundation. Feature-specific DNS settings will be added with their
// corresponding implementation phases rather than accepted prematurely.
type Config struct {
	App     AppConfig     `yaml:"app"`
	Logging LoggingConfig `yaml:"logging"`
	Paths   PathsConfig   `yaml:"paths"`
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

// Default returns safe defaults for settings that may be omitted from YAML.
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
	}
}

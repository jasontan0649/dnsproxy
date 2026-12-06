package config

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Load reads one YAML configuration document, rejects unknown keys, applies
// defaults, and validates the resulting configuration.
func Load(path string) (Config, error) {
	if path == "" {
		return Config{}, fmt.Errorf("configuration path is empty")
	}

	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return Config{}, fmt.Errorf("resolve configuration path %q: %w", path, err)
	}

	contents, err := os.ReadFile(absolutePath)
	if err != nil {
		return Config{}, fmt.Errorf("read configuration %q: %w", absolutePath, err)
	}

	cfg := Default()
	decoder := yaml.NewDecoder(bytes.NewReader(contents))
	decoder.KnownFields(true)

	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode configuration %q: %w", absolutePath, err)
	}

	var extraDocument any
	if err := decoder.Decode(&extraDocument); err != io.EOF {
		if err == nil {
			return Config{}, fmt.Errorf("configuration %q must contain exactly one YAML document", absolutePath)
		}
		return Config{}, fmt.Errorf("read configuration document %q: %w", absolutePath, err)
	}

	if err := Validate(cfg); err != nil {
		return Config{}, fmt.Errorf("validate configuration %q: %w", absolutePath, err)
	}

	return cfg, nil
}

package ecs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// Load reads the three external policy documents and validates all references
// before returning an immutable policy suitable for concurrent DNS requests.
func Load(defaultProfile string, paths FilePaths) (*Policy, error) {
	return LoadWithOptions(defaultProfile, paths, PolicyOptions{ClientSubnetMode: ModePeer})
}

// LoadWithOptions loads the external ECS catalogues and applies the requested
// client-subnet trust mode.
func LoadWithOptions(defaultProfile string, paths FilePaths, options PolicyOptions) (*Policy, error) {
	var profiles profilesDocument
	if err := decodeJSONFile(paths.Profiles, &profiles); err != nil {
		return nil, fmt.Errorf("load ECS profiles: %w", err)
	}

	var optimizations optimizationProfilesDocument
	if err := decodeJSONFile(paths.OptimizationProfiles, &optimizations); err != nil {
		return nil, fmt.Errorf("load ECS optimization profiles: %w", err)
	}

	var domains domainProfilesDocument
	if err := decodeJSONFile(paths.DomainProfiles, &domains); err != nil {
		return nil, fmt.Errorf("load ECS domain profiles: %w", err)
	}

	return NewPolicyWithOptions(defaultProfile, profiles.Profiles, optimizations.Profiles, domains.Rules, options)
}

func decodeJSONFile(path string, destination any) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("file path cannot be empty")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %q: %w", path, err)
	}

	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("decode %q: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("%q must contain exactly one JSON document", path)
		}
		return fmt.Errorf("read trailing content in %q: %w", path, err)
	}
	return nil
}

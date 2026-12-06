package admin

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/jasontan0649/dnsproxy/internal/config"
	cloudflarepolicy "github.com/jasontan0649/dnsproxy/internal/policy/cloudflarepreferred"
	ecspolicy "github.com/jasontan0649/dnsproxy/internal/policy/ecs"
	ipv6policy "github.com/jasontan0649/dnsproxy/internal/policy/ipv6filter"
	overridepolicy "github.com/jasontan0649/dnsproxy/internal/policy/override"
	"github.com/jasontan0649/dnsproxy/internal/storage"
)

const maxPolicyBytes = 1 << 20

type policyDocument struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Format      string `json:"format"`
	Path        string `json:"-"`
	validate    func(string) error
}

type policyStore struct {
	mu        sync.RWMutex
	documents map[string]policyDocument
}

type policyListItem struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Format      string `json:"format"`
}

func newPolicyStore(cfg config.Config, configPath string) (*policyStore, error) {
	if configPath == "" {
		return nil, fmt.Errorf("configuration path cannot be empty")
	}
	resolve := func(value string) string {
		if strings.TrimSpace(value) == "" {
			return ""
		}
		if filepath.IsAbs(value) {
			return filepath.Clean(value)
		}
		return filepath.Clean(filepath.Join(filepath.Dir(configPath), value))
	}

	ecsSettings := cfg.DNS.Policies.ECS
	cfSettings := cfg.DNS.Policies.CloudflarePreferred
	ecsPaths := map[string]string{
		"profiles":     resolve(ecsSettings.ProfilesFile),
		"optimization": resolve(ecsSettings.OptimizationProfilesFile),
		"domains":      resolve(ecsSettings.DomainProfilesFile),
	}
	cloudflarePaths := map[string]string{
		"candidates": resolve(cfSettings.CandidateIPsFile),
		"ranges":     resolve(cfSettings.CloudflareRangesFile),
		"domains":    resolve(cfSettings.DomainsFile),
	}
	documents := map[string]policyDocument{
		"overrides": {
			ID: "overrides", Description: "Exact-domain IPv4 A-record overrides", Format: "json",
			Path:     resolve(cfg.DNS.Policies.Overrides.File),
			validate: func(path string) error { _, err := overridepolicy.Load(path); return err },
		},
		"ipv6-filter": {
			ID: "ipv6-filter", Description: "IPv4, IPv6 and CNAME rules used to filter AAAA answers", Format: "json",
			Path:     resolve(cfg.DNS.Policies.IPv6Filter.File),
			validate: func(path string) error { _, err := ipv6policy.Load(path); return err },
		},
		"ecs-profiles": {
			ID: "ecs-profiles", Description: "Named ECS source-prefix profiles", Format: "json",
			Path:     resolve(ecsSettings.ProfilesFile),
			validate: func(path string) error { return validateECSBundle(ecsSettings, ecsPaths, "profiles", path) },
		},
		"ecs-optimization-profiles": {
			ID: "ecs-optimization-profiles", Description: "IPv4 and IPv6 ECS prefix-length settings", Format: "json",
			Path:     resolve(ecsSettings.OptimizationProfilesFile),
			validate: func(path string) error { return validateECSBundle(ecsSettings, ecsPaths, "optimization", path) },
		},
		"domain-ecs-profiles": {
			ID: "domain-ecs-profiles", Description: "Domain-specific ECS profile selection rules", Format: "json",
			Path:     resolve(ecsSettings.DomainProfilesFile),
			validate: func(path string) error { return validateECSBundle(ecsSettings, ecsPaths, "domains", path) },
		},
		"cloudflare-candidates": {
			ID: "cloudflare-candidates", Description: "Operator-tested Cloudflare IPv4 candidate pool", Format: "text",
			Path: resolve(cfSettings.CandidateIPsFile),
			validate: func(path string) error {
				return validateCloudflareBundle(cfSettings, cloudflarePaths, "candidates", path)
			},
		},
		"cloudflare-domains": {
			ID: "cloudflare-domains", Description: "Exact-domain allowlist for Cloudflare preferred IPv4", Format: "json",
			Path:     resolve(cfSettings.DomainsFile),
			validate: func(path string) error { return validateCloudflareBundle(cfSettings, cloudflarePaths, "domains", path) },
		},
	}
	for id, document := range documents {
		if strings.TrimSpace(document.Path) == "" {
			delete(documents, id)
		}
	}
	return &policyStore{documents: documents}, nil
}

func (s *policyStore) list() []policyListItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := make([]policyListItem, 0, len(s.documents))
	for _, doc := range s.documents {
		items = append(items, policyListItem{ID: doc.ID, Description: doc.Description, Format: doc.Format})
	}
	// Keep a stable order for the browser UI and API clients.
	order := []string{"overrides", "ipv6-filter", "ecs-profiles", "ecs-optimization-profiles", "domain-ecs-profiles", "cloudflare-candidates", "cloudflare-domains"}
	positions := make(map[string]int, len(order))
	for i, id := range order {
		positions[id] = i
	}
	for i := 0; i < len(items); i++ {
		for j := i + 1; j < len(items); j++ {
			if positions[items[j].ID] < positions[items[i].ID] {
				items[i], items[j] = items[j], items[i]
			}
		}
	}
	return items
}

func (s *policyStore) read(id string) (policyDocument, []byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	doc, ok := s.documents[id]
	if !ok {
		return policyDocument{}, nil, os.ErrNotExist
	}
	info, err := os.Stat(doc.Path)
	if err != nil {
		return policyDocument{}, nil, err
	}
	if info.Size() > maxPolicyBytes {
		return policyDocument{}, nil, fmt.Errorf("policy document exceeds %d bytes", maxPolicyBytes)
	}
	contents, err := os.ReadFile(doc.Path)
	if err != nil {
		return policyDocument{}, nil, err
	}
	if len(contents) > maxPolicyBytes {
		return policyDocument{}, nil, fmt.Errorf("policy document exceeds %d bytes", maxPolicyBytes)
	}
	return doc, contents, nil
}

func (s *policyStore) write(id string, contents []byte) error {
	if len(contents) > maxPolicyBytes {
		return fmt.Errorf("policy document exceeds %d bytes", maxPolicyBytes)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, ok := s.documents[id]
	if !ok {
		return os.ErrNotExist
	}
	if doc.validate == nil {
		return fmt.Errorf("policy %q is read-only", id)
	}

	validationDir, err := os.MkdirTemp("", "dnsproxy-admin-validate-")
	if err != nil {
		return fmt.Errorf("create validation workspace: %w", err)
	}
	defer os.RemoveAll(validationDir)
	validationPath := filepath.Join(validationDir, filepath.Base(doc.Path))
	if err := os.WriteFile(validationPath, contents, 0o600); err != nil {
		return fmt.Errorf("write validation document: %w", err)
	}
	if err := doc.validate(validationPath); err != nil {
		return fmt.Errorf("policy validation failed: %w", err)
	}
	if err := storage.AtomicWrite(doc.Path, contents, 0o600); err != nil {
		return fmt.Errorf("persist policy %q: %w", id, err)
	}
	return nil
}

func validateECSBundle(settings config.ECSConfig, configuredPaths map[string]string, changed string, changedPath string) error {
	dir, err := os.MkdirTemp("", "dnsproxy-ecs-validation-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	resolved := make(map[string]string, len(configuredPaths))
	for key, configured := range configuredPaths {
		if strings.TrimSpace(configured) == "" {
			return fmt.Errorf("ECS %s path is not configured", key)
		}
		destination := filepath.Join(dir, key+".json")
		if key == changed {
			if err := copyFile(changedPath, destination); err != nil {
				return err
			}
		} else if err := copyFile(configured, destination); err != nil {
			return fmt.Errorf("copy existing ECS %s file: %w", key, err)
		}
		resolved[key] = destination
	}
	mode := strings.TrimSpace(settings.ClientSubnetMode)
	if mode == "" {
		mode = string(ecspolicy.ModePeer)
	}
	_, err = ecspolicy.LoadWithOptions(settings.DefaultProfile, ecspolicy.FilePaths{
		Profiles: resolved["profiles"], OptimizationProfiles: resolved["optimization"], DomainProfiles: resolved["domains"],
	}, ecspolicy.PolicyOptions{ClientSubnetMode: ecspolicy.ClientSubnetMode(mode), TrustedClientCIDRs: settings.TrustedClientCIDRs})
	return err
}

func validateCloudflareBundle(settings config.CloudflarePreferredConfig, configuredPaths map[string]string, changed string, changedPath string) error {
	dir, err := os.MkdirTemp("", "dnsproxy-cloudflare-validation-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	resolved := make(map[string]string, len(configuredPaths))
	for key, configured := range configuredPaths {
		if key == "domains" && settings.AllDomains && changed != "domains" {
			continue
		}
		if strings.TrimSpace(configured) == "" {
			return fmt.Errorf("Cloudflare %s path is not configured", key)
		}
		extension := ".txt"
		if key == "domains" {
			extension = ".json"
		}
		destination := filepath.Join(dir, key+extension)
		if key == changed {
			if err := copyFile(changedPath, destination); err != nil {
				return err
			}
		} else if err := copyFile(configured, destination); err != nil {
			return fmt.Errorf("copy existing Cloudflare %s file: %w", key, err)
		}
		resolved[key] = destination
	}
	allDomainsForValidation := settings.AllDomains && changed != "domains"
	_, err = cloudflarepolicy.Load(allDomainsForValidation, cloudflarepolicy.Files{
		CandidateIPs: resolved["candidates"], CloudflareRanges: resolved["ranges"], Domains: resolved["domains"],
	})
	return err
}

func copyFile(source, destination string) error {
	contents, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return os.WriteFile(destination, contents, 0o600)
}

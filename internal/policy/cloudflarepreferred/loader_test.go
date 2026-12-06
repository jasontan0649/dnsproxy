package cloudflarepreferred

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, name, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func TestLoadReadsCandidateRangesAndExactAllowlist(t *testing.T) {
	files := Files{
		CandidateIPs:     writeFile(t, "candidates.txt", "# selected from local ISP tests\n192.0.2.10\n192.0.2.11 # alternate\n"),
		CloudflareRanges: writeFile(t, "ranges.txt", "# test fixture\n192.0.2.0/24\n"),
		Domains:          writeFile(t, "domains.json", `{"domains":["Example.com.","api.example.net"]}`),
	}
	policy, err := Load(false, files)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if policy.CandidateCount() != 2 || policy.CloudflareRangeCount() != 1 || policy.AllowlistCount() != 2 {
		t.Fatalf("loaded counts = candidates:%d ranges:%d domains:%d", policy.CandidateCount(), policy.CloudflareRangeCount(), policy.AllowlistCount())
	}
}

func TestLoadAllDomainsDoesNotRequireDomainFile(t *testing.T) {
	files := Files{
		CandidateIPs:     writeFile(t, "candidates.txt", ""),
		CloudflareRanges: writeFile(t, "ranges.txt", "192.0.2.0/24\n"),
	}
	policy, err := Load(true, files)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if policy.AllowlistCount() != 0 || policy.CandidateCount() != 0 {
		t.Fatalf("unexpected policy counts: allowlist=%d candidates=%d", policy.AllowlistCount(), policy.CandidateCount())
	}
}

func TestLoadRejectsUnknownDomainListField(t *testing.T) {
	files := Files{
		CandidateIPs:     writeFile(t, "candidates.txt", ""),
		CloudflareRanges: writeFile(t, "ranges.txt", "192.0.2.0/24\n"),
		Domains:          writeFile(t, "domains.json", `{"domains":[],"domain":[]}`),
	}
	if _, err := Load(false, files); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("Load() error = %v, want unknown field error", err)
	}
}

func TestLoadRejectsCandidateOutsideCloudflareRange(t *testing.T) {
	files := Files{
		CandidateIPs:     writeFile(t, "candidates.txt", "198.51.100.10\n"),
		CloudflareRanges: writeFile(t, "ranges.txt", "192.0.2.0/24\n"),
		Domains:          writeFile(t, "domains.json", `{"domains":[]}`),
	}
	if _, err := Load(false, files); err == nil || !strings.Contains(err.Error(), "not contained") {
		t.Fatalf("Load() error = %v, want candidate range validation error", err)
	}
}

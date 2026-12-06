package cloudflarepreferred

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// Load reads and validates candidate IPv4 addresses, Cloudflare's published
// IPv4 ranges, and (unless allDomains is true) an exact-domain allowlist.
func Load(allDomains bool, files Files) (*Policy, error) {
	if strings.TrimSpace(files.CandidateIPs) == "" {
		return nil, fmt.Errorf("Cloudflare candidate IP file path cannot be empty")
	}
	if strings.TrimSpace(files.CloudflareRanges) == "" {
		return nil, fmt.Errorf("Cloudflare IPv4 ranges file path cannot be empty")
	}

	candidates, err := readLines(files.CandidateIPs)
	if err != nil {
		return nil, fmt.Errorf("read Cloudflare candidate IP file %q: %w", files.CandidateIPs, err)
	}
	ranges, err := readLines(files.CloudflareRanges)
	if err != nil {
		return nil, fmt.Errorf("read Cloudflare IPv4 ranges file %q: %w", files.CloudflareRanges, err)
	}

	var domains []string
	if !allDomains {
		if strings.TrimSpace(files.Domains) == "" {
			return nil, fmt.Errorf("Cloudflare domain allowlist path cannot be empty when all-domain mode is disabled")
		}
		domains, err = readDomainList(files.Domains)
		if err != nil {
			return nil, err
		}
	}

	policy, err := New(allDomains, candidates, ranges, domains)
	if err != nil {
		return nil, fmt.Errorf("validate Cloudflare preferred-IP policy: %w", err)
	}
	return policy, nil
}

func readLines(path string) ([]string, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	result := make([]string, 0)
	scanner := bufio.NewScanner(bytes.NewReader(contents))
	for scanner.Scan() {
		line := scanner.Text()
		if comment := strings.IndexByte(line, '#'); comment >= 0 {
			line = line[:comment]
		}
		line = strings.TrimSpace(line)
		if line != "" {
			result = append(result, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func readDomainList(path string) ([]string, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read Cloudflare domain allowlist %q: %w", path, err)
	}

	var document DomainList
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("decode Cloudflare domain allowlist %q: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("Cloudflare domain allowlist %q must contain exactly one JSON document", path)
		}
		return nil, fmt.Errorf("read trailing Cloudflare domain allowlist content %q: %w", path, err)
	}
	return document.Domains, nil
}

// Package cloudflarepreferred replaces Cloudflare A answers with a stable
// hostname-specific address selected from an operator-tested candidate pool.
package cloudflarepreferred

// DomainList is the JSON allowlist used when all-domain mode is disabled.
type DomainList struct {
	Domains []string `json:"domains"`
}

// Files identifies the external policy files. CandidateIPs contains one IPv4
// address per line; CloudflareRanges contains IPv4 CIDR prefixes; Domains is
// a strict JSON allowlist and is required only when allDomains is false.
type Files struct {
	CandidateIPs     string
	CloudflareRanges string
	Domains          string
}

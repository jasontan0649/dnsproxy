package cloudflarepreferred

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"unicode"

	"github.com/miekg/dns"
)

// Policy is an immutable, concurrency-safe Cloudflare A-record substitution
// policy. Only existing Cloudflare A records in the Answer section are
// eligible. It never creates an answer, alters AAAA records, or changes other
// DNS resource records.
type Policy struct {
	allDomains bool
	domains    map[string]struct{}
	candidates []netip.Addr
	ranges     []netip.Prefix
}

// New validates policy data. Candidate addresses must be IPv4 addresses
// contained in at least one configured Cloudflare IPv4 prefix. An empty
// candidate list is allowed and makes the policy a safe no-op.
func New(allDomains bool, candidateValues, rangeValues, domains []string) (*Policy, error) {
	ranges, err := parseCloudflareRanges(rangeValues)
	if err != nil {
		return nil, err
	}
	if len(ranges) == 0 {
		return nil, fmt.Errorf("at least one Cloudflare IPv4 range is required")
	}

	candidates := make([]netip.Addr, 0, len(candidateValues))
	seenCandidates := make(map[netip.Addr]struct{}, len(candidateValues))
	for index, raw := range candidateValues {
		value := strings.TrimSpace(raw)
		address, err := netip.ParseAddr(value)
		if err != nil || !address.Is4() || address.Is4In6() {
			return nil, fmt.Errorf("candidate IP %d %q must be a valid IPv4 address", index, raw)
		}
		if _, duplicate := seenCandidates[address]; duplicate {
			continue
		}
		if !containsAddress(ranges, address) {
			return nil, fmt.Errorf("candidate IP %q is not contained in the configured Cloudflare IPv4 ranges", raw)
		}
		seenCandidates[address] = struct{}{}
		candidates = append(candidates, address)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Less(candidates[j]) })

	domainSet := make(map[string]struct{}, len(domains))
	if !allDomains {
		for index, raw := range domains {
			domain, err := normalizeDomain(raw)
			if err != nil {
				return nil, fmt.Errorf("allowlist domain %d %q is invalid: %w", index, raw, err)
			}
			if _, duplicate := domainSet[domain]; duplicate {
				return nil, fmt.Errorf("duplicate Cloudflare allowlist domain %q", raw)
			}
			domainSet[domain] = struct{}{}
		}
	}

	return &Policy{
		allDomains: allDomains,
		domains:    domainSet,
		candidates: candidates,
		ranges:     ranges,
	}, nil
}

// Apply performs preferred-IP substitution on a successful IN-class A
// response. The resolver and DNS engine remain unaware of Cloudflare policy.
func (p *Policy) Apply(
	_ context.Context,
	request *dns.Msg,
	response *dns.Msg,
	_ func(context.Context, string) (*dns.Msg, error),
) (*dns.Msg, error) {
	if p == nil {
		return nil, fmt.Errorf("Cloudflare preferred-IP policy is nil")
	}
	if request == nil || response == nil {
		return nil, fmt.Errorf("Cloudflare preferred-IP request and response cannot be nil")
	}
	return p.applyAResponse(request, response), nil
}

// ApplySupportingA applies the exact same A-record substitution to the
// internal supporting A lookup used by IPv6 filtering. It is intentionally an
// opt-in hook so the AAAA response processor is not recursively invoked.
func (p *Policy) ApplySupportingA(_ context.Context, request, response *dns.Msg) (*dns.Msg, error) {
	if p == nil {
		return nil, fmt.Errorf("Cloudflare preferred-IP policy is nil")
	}
	if request == nil || response == nil {
		return nil, fmt.Errorf("Cloudflare preferred-IP request and response cannot be nil")
	}
	return p.applyAResponse(request, response), nil
}

func (p *Policy) applyAResponse(request, response *dns.Msg) *dns.Msg {
	if len(request.Question) != 1 || request.Question[0].Qclass != dns.ClassINET || request.Question[0].Qtype != dns.TypeA {
		return response
	}
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) == 0 || len(p.candidates) == 0 {
		return response
	}

	host, err := normalizeDomain(request.Question[0].Name)
	if err != nil || !p.domainAllowed(host) {
		return response
	}
	preferred, ok := p.preferredIP(host)
	if !ok {
		return response
	}

	filtered := response.Copy()
	answers := make([]dns.RR, 0, len(filtered.Answer))
	replacementIndexes := make(map[string]int)
	replacements := 0

	for _, record := range filtered.Answer {
		addressRecord, isA := record.(*dns.A)
		if !isA {
			answers = append(answers, record)
			continue
		}

		original, valid := netip.AddrFromSlice(addressRecord.A)
		if !valid || !original.Unmap().Is4() || !containsAddress(p.ranges, original.Unmap()) {
			answers = append(answers, record)
			continue
		}

		replacement := dns.Copy(addressRecord).(*dns.A)
		replacement.A = net.IP(preferred.AsSlice())
		replacements++
		key := strings.ToLower(replacement.Hdr.Name) + "|" + fmt.Sprint(replacement.Hdr.Class) + "|" + preferred.String()
		if existingIndex, duplicate := replacementIndexes[key]; duplicate {
			// The same hostname can receive several Cloudflare A answers. They
			// all map to one rendezvous-selected address; retain one record and
			// use the lowest original TTL to avoid extending cache lifetime.
			existing := answers[existingIndex].(*dns.A)
			if replacement.Hdr.Ttl < existing.Hdr.Ttl {
				existing.Hdr.Ttl = replacement.Hdr.Ttl
			}
			continue
		}
		replacementIndexes[key] = len(answers)
		answers = append(answers, replacement)
	}

	if replacements == 0 {
		return response
	}
	filtered.Answer = answers
	return filtered
}

func (p *Policy) domainAllowed(domain string) bool {
	if p.allDomains {
		return true
	}
	_, allowed := p.domains[domain]
	return allowed
}

// preferredIP implements rendezvous (highest-random-weight) hashing. For a
// hostname, every candidate receives a stable SHA-256 score; the highest score
// wins. Candidate order therefore does not affect the result, and adding or
// removing a candidate remaps only the hostnames whose winning score changes.
func (p *Policy) preferredIP(host string) (netip.Addr, bool) {
	if len(p.candidates) == 0 {
		return netip.Addr{}, false
	}

	var best netip.Addr
	var bestScore [sha256.Size]byte
	haveBest := false
	for _, candidate := range p.candidates {
		input := host + "\x00" + candidate.String()
		score := sha256.Sum256([]byte(input))
		if !haveBest || bytes.Compare(score[:], bestScore[:]) > 0 {
			best = candidate
			bestScore = score
			haveBest = true
		}
	}
	return best, haveBest
}

// CandidateCount reports the number of unique validated candidate addresses.
func (p *Policy) CandidateCount() int {
	if p == nil {
		return 0
	}
	return len(p.candidates)
}

// CloudflareRangeCount reports the number of configured IPv4 prefixes.
func (p *Policy) CloudflareRangeCount() int {
	if p == nil {
		return 0
	}
	return len(p.ranges)
}

// AllowlistCount reports the number of exact-domain allowlist entries. It is
// zero when all-domain mode is enabled.
func (p *Policy) AllowlistCount() int {
	if p == nil || p.allDomains {
		return 0
	}
	return len(p.domains)
}

func parseCloudflareRanges(values []string) ([]netip.Prefix, error) {
	ranges := make([]netip.Prefix, 0, len(values))
	seen := make(map[netip.Prefix]struct{}, len(values))
	for index, raw := range values {
		value := strings.TrimSpace(raw)
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("Cloudflare IPv4 range %d %q is invalid: %w", index, raw, err)
		}
		if !prefix.Addr().Is4() || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("Cloudflare IPv4 range %d %q must be IPv4", index, raw)
		}
		prefix = prefix.Masked()
		if _, duplicate := seen[prefix]; duplicate {
			return nil, fmt.Errorf("duplicate Cloudflare IPv4 range %q", raw)
		}
		seen[prefix] = struct{}{}
		ranges = append(ranges, prefix)
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].Bits() != ranges[j].Bits() {
			return ranges[i].Bits() > ranges[j].Bits()
		}
		return ranges[i].Addr().Less(ranges[j].Addr())
	})
	return ranges, nil
}

func containsAddress(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func normalizeDomain(value string) (string, error) {
	if value == "" || strings.TrimSpace(value) != value {
		return "", fmt.Errorf("domain cannot be empty or contain surrounding whitespace")
	}
	if strings.Contains(value, "*") {
		return "", fmt.Errorf("wildcard domains are not supported; use exact domain entries")
	}
	if strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", fmt.Errorf("domain contains whitespace or control characters")
	}
	domain := strings.TrimSuffix(strings.ToLower(value), ".")
	if domain == "" || len(domain) > 253 {
		return "", fmt.Errorf("domain length is invalid")
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("domain contains an empty or overlength label")
		}
	}
	if _, valid := dns.IsDomainName(dns.Fqdn(domain)); !valid {
		return "", fmt.Errorf("domain is not a valid DNS name")
	}
	return domain, nil
}

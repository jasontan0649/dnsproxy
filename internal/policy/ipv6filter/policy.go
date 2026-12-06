package ipv6filter

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"unicode"

	"github.com/miekg/dns"
)

// Policy is an immutable, concurrency-safe set of address and CNAME blocking
// rules. It operates only on AAAA responses; ordinary A queries are untouched.
type Policy struct {
	ipv4       []netip.Prefix
	ipv6       []netip.Prefix
	cnameRules []normalizedDomainRule
}

// New validates and constructs an immutable filtering policy.
func New(rules Rules) (*Policy, error) {
	ipv4, err := parseNetworks("IPv4", rules.IPv4, true)
	if err != nil {
		return nil, err
	}
	ipv6, err := parseNetworks("IPv6", rules.IPv6, false)
	if err != nil {
		return nil, err
	}

	cnameRules := make([]normalizedDomainRule, 0, len(rules.CNAME))
	seen := make(map[string]struct{}, len(rules.CNAME))
	for index, rule := range rules.CNAME {
		domain, err := normalizeDomain(rule.Domain)
		if err != nil {
			return nil, fmt.Errorf("CNAME rule %d has invalid domain %q: %w", index, rule.Domain, err)
		}
		match := strings.ToLower(strings.TrimSpace(rule.Match))
		if match != "exact" && match != "suffix" {
			return nil, fmt.Errorf("CNAME rule %d match must be exact or suffix", index)
		}
		key := match + ":" + domain
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf("duplicate CNAME rule %q (%s)", domain, match)
		}
		seen[key] = struct{}{}
		cnameRules = append(cnameRules, normalizedDomainRule{domain: domain, match: match})
	}

	// Longest suffix first makes matching deterministic.
	sort.SliceStable(cnameRules, func(i, j int) bool {
		if len(cnameRules[i].domain) != len(cnameRules[j].domain) {
			return len(cnameRules[i].domain) > len(cnameRules[j].domain)
		}
		if cnameRules[i].match != cnameRules[j].match {
			return cnameRules[i].match == "exact"
		}
		return cnameRules[i].domain < cnameRules[j].domain
	})

	return &Policy{ipv4: ipv4, ipv6: ipv6, cnameRules: cnameRules}, nil
}

// Apply filters a successful AAAA response. The supporting A lookup callback
// bypasses the DNS engine's response-processor pipeline and calls the upstream
// resolver directly. The engine may still apply local A response policies
// (such as an explicit domain override) before using the upstream resolver.
//
// When a configured IPv4 or CNAME rule requires an A lookup, lookup failures
// return an error. The engine converts that error to SERVFAIL rather than
// silently bypassing an enabled filtering rule.
func (p *Policy) Apply(
	ctx context.Context,
	request *dns.Msg,
	response *dns.Msg,
	resolveSupportingA func(context.Context, string) (*dns.Msg, error),
) (*dns.Msg, error) {
	if p == nil {
		return nil, fmt.Errorf("IPv6 filtering policy is nil")
	}
	if request == nil || response == nil {
		return nil, fmt.Errorf("IPv6 filtering request and response cannot be nil")
	}
	if len(request.Question) != 1 || request.Question[0].Qtype != dns.TypeAAAA || request.Question[0].Qclass != dns.ClassINET {
		return response, nil
	}
	if response.Rcode != dns.RcodeSuccess {
		return response, nil
	}

	if p.responseContainsBlockedRecord(response) {
		return emptyAAAAResponse(response), nil
	}

	// IPv4 and CNAME rules require examining the A-side alias chain and
	// addresses. A direct callback avoids recursively re-running the complete
	// client DNS processing pipeline for this supporting lookup.
	if len(p.ipv4) == 0 && len(p.cnameRules) == 0 {
		return response, nil
	}
	if resolveSupportingA == nil {
		return nil, fmt.Errorf("supporting A resolver is required by configured IPv4/CNAME filtering rules")
	}

	supportingResponse, err := resolveSupportingA(ctx, request.Question[0].Name)
	if err != nil {
		return nil, fmt.Errorf("supporting A lookup for %q: %w", request.Question[0].Name, err)
	}
	if supportingResponse == nil {
		return nil, fmt.Errorf("supporting A lookup for %q returned a nil response", request.Question[0].Name)
	}
	if supportingResponse.Rcode != dns.RcodeSuccess && supportingResponse.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf("supporting A lookup for %q returned RCODE %s", request.Question[0].Name, dns.RcodeToString[supportingResponse.Rcode])
	}
	if p.responseContainsBlockedRecord(supportingResponse) {
		return emptyAAAAResponse(response), nil
	}

	return response, nil
}

// Counts reports the number of configured IPv4, IPv6, and CNAME rules.
func (p *Policy) Counts() (ipv4, ipv6, cname int) {
	if p == nil {
		return 0, 0, 0
	}
	return len(p.ipv4), len(p.ipv6), len(p.cnameRules)
}

func (p *Policy) responseContainsBlockedRecord(message *dns.Msg) bool {
	if message == nil {
		return false
	}
	for _, record := range message.Answer {
		if p.recordIsBlocked(record) {
			return true
		}
	}
	for _, record := range message.Extra {
		if _, isOPT := record.(*dns.OPT); isOPT {
			continue
		}
		if p.recordIsBlocked(record) {
			return true
		}
	}
	return false
}

func (p *Policy) recordIsBlocked(record dns.RR) bool {
	switch value := record.(type) {
	case *dns.A:
		address, ok := netip.AddrFromSlice(value.A)
		if !ok {
			return false
		}
		address = address.Unmap()
		return address.Is4() && containsAddress(p.ipv4, address)
	case *dns.AAAA:
		address, ok := netip.AddrFromSlice(value.AAAA)
		return ok && address.Is6() && containsAddress(p.ipv6, address)
	case *dns.CNAME:
		return p.cnameTargetIsBlocked(value.Target)
	default:
		return false
	}
}

func (p *Policy) cnameTargetIsBlocked(target string) bool {
	domain, err := normalizeDomain(target)
	if err != nil {
		return false
	}
	for _, rule := range p.cnameRules {
		switch rule.match {
		case "exact":
			if domain == rule.domain {
				return true
			}
		case "suffix":
			if domain == rule.domain || strings.HasSuffix(domain, "."+rule.domain) {
				return true
			}
		}
	}
	return false
}

func emptyAAAAResponse(response *dns.Msg) *dns.Msg {
	filtered := response.Copy()
	filtered.Answer = nil

	// Retain the OPT pseudo-record, but drop other additional data so a
	// blocked address or CNAME target is not leaked through the Additional
	// section. Authority data (including an upstream SOA) is preserved.
	filtered.Extra = make([]dns.RR, 0, len(response.Extra))
	for _, record := range response.Extra {
		if _, isOPT := record.(*dns.OPT); isOPT {
			filtered.Extra = append(filtered.Extra, record)
		}
	}
	return filtered
}

func parseNetworks(label string, values []string, wantIPv4 bool) ([]netip.Prefix, error) {
	result := make([]netip.Prefix, 0, len(values))
	seen := make(map[netip.Prefix]struct{}, len(values))
	for index, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			return nil, fmt.Errorf("%s rule %d cannot be empty", label, index)
		}

		var prefix netip.Prefix
		if parsed, err := netip.ParsePrefix(value); err == nil {
			prefix = parsed.Masked()
		} else {
			address, addressErr := netip.ParseAddr(value)
			if addressErr != nil {
				return nil, fmt.Errorf("%s rule %d %q is neither an IP address nor CIDR prefix", label, index, value)
			}
			bits := 128
			if address.Is4() {
				bits = 32
			}
			prefix = netip.PrefixFrom(address, bits)
		}

		if prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("%s rule %d %q must not use IPv4-mapped IPv6 notation", label, index, value)
		}
		if prefix.Addr().Is4() != wantIPv4 {
			family := "IPv6"
			if wantIPv4 {
				family = "IPv4"
			}
			return nil, fmt.Errorf("%s rule %d %q has the wrong address family; expected %s", label, index, value, family)
		}
		if _, exists := seen[prefix]; exists {
			return nil, fmt.Errorf("duplicate %s rule %q after network normalization", label, value)
		}
		seen[prefix] = struct{}{}
		result = append(result, prefix)
	}
	return result, nil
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
		return "", fmt.Errorf("wildcard characters are not supported; use match: suffix")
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

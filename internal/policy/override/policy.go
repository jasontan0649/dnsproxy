package override

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unicode"

	"github.com/miekg/dns"
)

// New validates and constructs an immutable exact-match A-record override
// policy. Domain keys are case-insensitive and may be written with or without
// a trailing dot. Wildcard mappings are deliberately not supported.
func New(entries map[string]string) (*Policy, error) {
	addresses := make(map[string]netip.Addr, len(entries))
	for rawDomain, rawAddress := range entries {
		domain, err := normalizeAndValidateDomain(rawDomain)
		if err != nil {
			return nil, fmt.Errorf("invalid override domain %q: %w", rawDomain, err)
		}
		if _, exists := addresses[domain]; exists {
			return nil, fmt.Errorf("duplicate override domain %q after normalization", rawDomain)
		}

		address, err := netip.ParseAddr(strings.TrimSpace(rawAddress))
		if err != nil {
			return nil, fmt.Errorf("override for %q has invalid IP address %q: %w", rawDomain, rawAddress, err)
		}
		if !address.Is4() {
			return nil, fmt.Errorf("override for %q must contain an IPv4 address, got %q", rawDomain, rawAddress)
		}
		addresses[domain] = address
	}

	return &Policy{addresses: addresses}, nil
}

// Resolve returns a locally synthesized DNS response when an exact A-record
// override exists. AAAA queries are never answered with A records; they fall
// through to the normal upstream resolver path.
func (p *Policy) Resolve(request *dns.Msg) (*dns.Msg, bool, error) {
	if p == nil {
		return nil, false, fmt.Errorf("domain override policy is nil")
	}
	if request == nil {
		return nil, false, fmt.Errorf("DNS request is nil")
	}
	if len(request.Question) != 1 {
		return nil, false, nil
	}

	question := request.Question[0]
	if question.Qclass != dns.ClassINET || question.Qtype != dns.TypeA {
		return nil, false, nil
	}

	domain, err := normalizeAndValidateDomain(question.Name)
	if err != nil {
		return nil, false, nil
	}
	address, exists := p.addresses[domain]
	if !exists {
		return nil, false, nil
	}

	response := new(dns.Msg)
	response.SetReply(request)
	response.Authoritative = false
	response.RecursionAvailable = true
	response.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{
				Name:   dns.Fqdn(question.Name),
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    DefaultTTL,
			},
			A: net.IP(address.AsSlice()),
		},
	}

	// A locally generated response still needs an OPT record when the client
	// sent EDNS(0). Echo the negotiated payload size and DO bit, but do not
	// reflect request-only options such as ECS back to the client.
	if requestOPT := request.IsEdns0(); requestOPT != nil {
		responseOPT := &dns.OPT{
			Hdr: dns.RR_Header{
				Name:   ".",
				Rrtype: dns.TypeOPT,
				Class:  requestOPT.UDPSize(),
				Ttl:    requestOPT.Hdr.Ttl & (1 << 15),
			},
		}
		response.Extra = append(response.Extra, responseOPT)
	}

	return response, true, nil
}

// Count reports the number of configured exact-domain overrides.
func (p *Policy) Count() int {
	if p == nil {
		return 0
	}
	return len(p.addresses)
}

func normalizeAndValidateDomain(value string) (string, error) {
	if value == "" || strings.TrimSpace(value) != value {
		return "", fmt.Errorf("domain cannot be empty or contain surrounding whitespace")
	}
	if strings.Contains(value, "*") {
		return "", fmt.Errorf("wildcard domains are not supported")
	}
	if strings.IndexFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return "", fmt.Errorf("domain contains whitespace or control characters")
	}

	domain := strings.TrimSuffix(strings.ToLower(value), ".")
	if domain == "" || len(domain) > 253 {
		return "", fmt.Errorf("domain length is invalid")
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("domain contains an empty or overlength label")
		}
	}
	if _, valid := dns.IsDomainName(dns.Fqdn(domain)); !valid {
		return "", fmt.Errorf("domain is not a valid DNS name")
	}
	return domain, nil
}

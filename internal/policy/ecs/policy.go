package ecs

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"unicode"

	"github.com/miekg/dns"
)

// Policy applies a trusted client-derived EDNS Client Subnet option to an
// upstream DNS request. It is immutable after construction and safe for
// concurrent use by the UDP and TCP handlers.
type Policy struct {
	defaultProfile string
	profiles       map[string]Profile
	optimizations  map[string]OptimizationProfile
	rules          []normalizedRule
	mode           ClientSubnetMode
	trustedClients []netip.Prefix
}

type normalizedRule struct {
	domain  string
	match   string
	profile string
}

type incomingSubnetLimit struct {
	present bool
	valid   bool
	family  uint16
	prefix  uint8
}

// NewPolicy validates the profile catalogue and domain rules, then constructs
// an immutable ECS policy. Profile names are case-insensitive.
func NewPolicy(defaultProfile string, profiles map[string]Profile, optimizations map[string]OptimizationProfile, rules []DomainRule) (*Policy, error) {
	return NewPolicyWithOptions(defaultProfile, profiles, optimizations, rules, PolicyOptions{ClientSubnetMode: ModePeer})
}

// NewDisabledPolicy removes any client-supplied ECS option and never injects
// one. It is always safe to attach this policy, including when ECS is disabled
// globally, so an untrusted client option cannot accidentally reach upstream.
func NewDisabledPolicy() *Policy {
	return &Policy{mode: ModeDisabled}
}

func NewPolicyWithOptions(defaultProfile string, profiles map[string]Profile, optimizations map[string]OptimizationProfile, rules []DomainRule, options PolicyOptions) (*Policy, error) {
	defaultProfile = normalizeName(defaultProfile)
	mode := ClientSubnetMode(strings.ToLower(strings.TrimSpace(string(options.ClientSubnetMode))))
	if mode == "" {
		mode = ModePeer
	}
	if mode != ModePeer && mode != ModeRequest && mode != ModeDisabled {
		return nil, fmt.Errorf("ECS client subnet mode must be peer, request, or disabled")
	}
	trustedClients := make([]netip.Prefix, 0, len(options.TrustedClientCIDRs))
	for index, cidr := range options.TrustedClientCIDRs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			return nil, fmt.Errorf("trusted ECS client CIDR %d %q is invalid: %w", index, cidr, err)
		}
		trustedClients = append(trustedClients, prefix.Masked())
	}
	if mode == ModeRequest && len(trustedClients) == 0 {
		return nil, fmt.Errorf("request ECS mode requires at least one trusted client CIDR")
	}
	if mode == ModeDisabled {
		return &Policy{mode: ModeDisabled}, nil
	}
	if defaultProfile == "" {
		return nil, fmt.Errorf("default ECS profile cannot be empty")
	}
	if len(profiles) == 0 {
		return nil, fmt.Errorf("at least one ECS profile is required")
	}
	if len(optimizations) == 0 {
		return nil, fmt.Errorf("at least one ECS optimization profile is required")
	}

	normalizedOptimizations := make(map[string]OptimizationProfile, len(optimizations))
	for name, optimization := range optimizations {
		key := normalizeName(name)
		if key == "" {
			return nil, fmt.Errorf("ECS optimization profile name cannot be empty")
		}
		if _, exists := normalizedOptimizations[key]; exists {
			return nil, fmt.Errorf("duplicate ECS optimization profile name %q after case normalization", name)
		}
		if optimization.IPv4Prefix < 1 || optimization.IPv4Prefix > 32 {
			return nil, fmt.Errorf("ECS optimization profile %q ipv4_prefix must be between 1 and 32", name)
		}
		if optimization.IPv6Prefix < 1 || optimization.IPv6Prefix > 128 {
			return nil, fmt.Errorf("ECS optimization profile %q ipv6_prefix must be between 1 and 128", name)
		}
		normalizedOptimizations[key] = optimization
	}

	normalizedProfiles := make(map[string]Profile, len(profiles))
	for name, profile := range profiles {
		key := normalizeName(name)
		if key == "" {
			return nil, fmt.Errorf("ECS profile name cannot be empty")
		}
		if _, exists := normalizedProfiles[key]; exists {
			return nil, fmt.Errorf("duplicate ECS profile name %q after case normalization", name)
		}
		profile.OptimizationProfile = normalizeName(profile.OptimizationProfile)
		_, exists := normalizedOptimizations[profile.OptimizationProfile]
		if !exists {
			return nil, fmt.Errorf("ECS profile %q references unknown optimization profile %q", name, profile.OptimizationProfile)
		}
		// RFC 7871 requires the ECS Scope Prefix-Length in a query to be zero.
		// Keep the field explicit in JSON for clarity, but reject non-zero values.
		if profile.SourceScope != 0 {
			return nil, fmt.Errorf("ECS profile %q source_scope must be 0 for an outgoing query", name)
		}
		normalizedProfiles[key] = profile
	}
	if _, exists := normalizedProfiles[defaultProfile]; !exists {
		return nil, fmt.Errorf("default ECS profile %q does not exist", defaultProfile)
	}

	normalizedRules := make([]normalizedRule, 0, len(rules))
	seenRules := make(map[string]struct{}, len(rules))
	for index, rule := range rules {
		domain := normalizeDomain(rule.Domain)
		match := strings.ToLower(strings.TrimSpace(rule.Match))
		profile := normalizeName(rule.Profile)
		if !validDomain(domain) {
			return nil, fmt.Errorf("domain rule %d has invalid domain %q", index, rule.Domain)
		}
		if match != "exact" && match != "suffix" {
			return nil, fmt.Errorf("domain rule %d match must be exact or suffix", index)
		}
		if _, exists := normalizedProfiles[profile]; !exists {
			return nil, fmt.Errorf("domain rule %d references unknown ECS profile %q", index, rule.Profile)
		}
		ruleKey := match + ":" + domain
		if _, exists := seenRules[ruleKey]; exists {
			return nil, fmt.Errorf("duplicate ECS domain rule %q (%s)", domain, match)
		}
		seenRules[ruleKey] = struct{}{}
		normalizedRules = append(normalizedRules, normalizedRule{
			domain:  domain,
			match:   match,
			profile: profile,
		})
	}

	// Longest suffix first makes selection deterministic. Exact rules are
	// considered separately and always take precedence over suffix rules.
	sort.SliceStable(normalizedRules, func(i, j int) bool {
		if len(normalizedRules[i].domain) != len(normalizedRules[j].domain) {
			return len(normalizedRules[i].domain) > len(normalizedRules[j].domain)
		}
		return normalizedRules[i].domain < normalizedRules[j].domain
	})

	return &Policy{
		defaultProfile: defaultProfile,
		profiles:       normalizedProfiles,
		optimizations:  normalizedOptimizations,
		rules:          normalizedRules,
		mode:           mode,
		trustedClients: trustedClients,
	}, nil
}

// Apply removes incoming ECS options before applying the configured source
// mode. Peer mode derives the subnet from the transport peer; request mode
// accepts one ECS option only from a trusted transport peer; disabled mode
// strips ECS without replacement.
func (p *Policy) Apply(request *dns.Msg, clientIP netip.Addr) error {
	if p == nil {
		return fmt.Errorf("ECS policy is nil")
	}
	if request == nil {
		return fmt.Errorf("DNS request is nil")
	}

	incomingSubnets := copyExistingSubnetOptions(request)
	opt, incomingLimit := removeExistingSubnetOptions(request)
	if p.mode == ModeDisabled {
		return nil
	}

	if clientIP.IsValid() {
		clientIP = clientIP.Unmap()
		if clientIP.Is6() && clientIP.Zone() != "" {
			clientIP = clientIP.WithZone("")
		}
	}

	// Request mode is intentionally restricted to explicitly trusted peers.
	// It is useful for controlled testing and for deployments where an
	// upstream-facing client is itself authorized to assert ECS. Untrusted
	// peers fall back to peer-derived ECS and cannot spoof another subnet.
	if p.mode == ModeRequest && p.isTrustedClient(clientIP) {
		if len(incomingSubnets) == 1 {
			if subnet, ok := normalizeRequestedSubnet(incomingSubnets[0]); ok {
				if subnet.SourceNetmask == 0 {
					return nil
				}
				if opt == nil {
					opt = newOPT()
					request.Extra = append(request.Extra, opt)
				}
				opt.Option = append(opt.Option, subnet)
			}
		}
		// In request mode, an absent or invalid client ECS does not silently
		// become a different address derived from the transport peer.
		return nil
	}

	if !clientIP.IsValid() || !isEligibleECSClientAddress(clientIP) {
		return nil
	}

	profileName := p.profileForDomain(request)
	profile := p.profiles[profileName]
	optimization := p.optimizations[profile.OptimizationProfile]

	var family uint16
	var prefix uint8
	if clientIP.Is4() {
		family = 1
		prefix = optimization.IPv4Prefix
	} else if clientIP.Is6() {
		family = 2
		prefix = optimization.IPv6Prefix
	} else {
		return nil
	}

	// A client-supplied ECS Source Prefix-Length is a privacy ceiling. A
	// forwarding resolver must not disclose more address bits than the client
	// allowed. If the supplied family cannot be reconciled with the transport
	// peer address, fail closed and do not add ECS.
	if incomingLimit.present {
		if !incomingLimit.valid || incomingLimit.family != family || incomingLimit.prefix == 0 {
			return nil
		}
		if incomingLimit.prefix < prefix {
			prefix = incomingLimit.prefix
		}
	}

	var address net.IP
	if family == 1 {
		masked := netip.PrefixFrom(clientIP, int(prefix)).Masked().Addr()
		bytes := masked.As4()
		address = net.IP(bytes[:])
	} else {
		masked := netip.PrefixFrom(clientIP, int(prefix)).Masked().Addr()
		bytes := masked.As16()
		address = net.IP(bytes[:])
	}

	if opt == nil {
		opt = newOPT()
		request.Extra = append(request.Extra, opt)
	}
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        family,
		SourceNetmask: prefix,
		SourceScope:   0,
		Address:       address,
	})
	return nil
}

func (p *Policy) isTrustedClient(clientIP netip.Addr) bool {
	if !clientIP.IsValid() {
		return false
	}
	clientIP = clientIP.Unmap()
	for _, prefix := range p.trustedClients {
		if prefix.Contains(clientIP) {
			return true
		}
	}
	return false
}

func copyExistingSubnetOptions(request *dns.Msg) []*dns.EDNS0_SUBNET {
	var result []*dns.EDNS0_SUBNET
	for _, record := range request.Extra {
		opt, ok := record.(*dns.OPT)
		if !ok {
			continue
		}
		for _, option := range opt.Option {
			if subnet, ok := option.(*dns.EDNS0_SUBNET); ok {
				copied := *subnet
				copied.Address = append(net.IP(nil), subnet.Address...)
				result = append(result, &copied)
			}
		}
	}
	return result
}

func normalizeRequestedSubnet(subnet *dns.EDNS0_SUBNET) (*dns.EDNS0_SUBNET, bool) {
	if subnet == nil || subnet.SourceScope != 0 {
		return nil, false
	}
	address, ok := netip.AddrFromSlice(subnet.Address)
	if !ok {
		return nil, false
	}
	address = address.Unmap()
	var maxPrefix uint8
	switch subnet.Family {
	case 1:
		if !address.Is4() {
			return nil, false
		}
		maxPrefix = 32
	case 2:
		if !address.Is6() {
			return nil, false
		}
		maxPrefix = 128
	default:
		return nil, false
	}
	if subnet.SourceNetmask > maxPrefix {
		return nil, false
	}
	prefix := netip.PrefixFrom(address, int(subnet.SourceNetmask)).Masked().Addr()
	var bytes []byte
	if subnet.Family == 1 {
		value := prefix.As4()
		bytes = append([]byte(nil), value[:]...)
	} else {
		value := prefix.As16()
		bytes = append([]byte(nil), value[:]...)
	}
	return &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        subnet.Family,
		SourceNetmask: subnet.SourceNetmask,
		SourceScope:   0,
		Address:       net.IP(bytes),
	}, true
}

func isEligibleECSClientAddress(address netip.Addr) bool {
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() {
		return false
	}

	// RFC 6598 shared address space is not globally routable, although Go's
	// IsPrivate method intentionally covers only RFC 1918 and IPv6 ULA space.
	if address.Is4() {
		bytes := address.As4()
		if bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127 {
			return false
		}
	}
	return true
}

func newOPT() *dns.OPT {
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(1232)
	return opt
}

func (p *Policy) profileForDomain(request *dns.Msg) string {
	if request == nil || len(request.Question) == 0 {
		return p.defaultProfile
	}
	domain := normalizeDomain(request.Question[0].Name)
	for _, rule := range p.rules {
		if rule.match == "exact" && domain == rule.domain {
			return rule.profile
		}
	}
	for _, rule := range p.rules {
		if rule.match == "suffix" && (domain == rule.domain || strings.HasSuffix(domain, "."+rule.domain)) {
			return rule.profile
		}
	}
	return p.defaultProfile
}

func removeExistingSubnetOptions(request *dns.Msg) (*dns.OPT, incomingSubnetLimit) {
	var firstOPT *dns.OPT
	limit := incomingSubnetLimit{valid: true}
	for _, record := range request.Extra {
		opt, ok := record.(*dns.OPT)
		if !ok {
			continue
		}
		if firstOPT == nil {
			firstOPT = opt
		}
		filtered := opt.Option[:0]
		for _, option := range opt.Option {
			subnet, isSubnet := option.(*dns.EDNS0_SUBNET)
			if !isSubnet {
				filtered = append(filtered, option)
				continue
			}

			// Retain only the most restrictive source prefix as a disclosure
			// ceiling, then remove the original option before adding ours.
			// ECS queries require Scope Prefix-Length = 0 (RFC 7871).
			if subnet.SourceScope != 0 {
				limit.present = true
				limit.valid = false
				continue
			}
			if subnet.Family != 1 && subnet.Family != 2 {
				limit.present = true
				limit.valid = false
				continue
			}
			maxPrefix := uint8(32)
			if subnet.Family == 2 {
				maxPrefix = 128
			}
			if subnet.SourceNetmask > maxPrefix {
				limit.present = true
				limit.valid = false
				continue
			}
			if !limit.present {
				limit = incomingSubnetLimit{
					present: true,
					valid:   true,
					family:  subnet.Family,
					prefix:  subnet.SourceNetmask,
				}
			} else if limit.family != subnet.Family {
				limit.valid = false
			} else if subnet.SourceNetmask < limit.prefix {
				limit.prefix = subnet.SourceNetmask
			}
		}
		opt.Option = filtered
	}
	return firstOPT, limit
}

func normalizeName(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func normalizeDomain(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
}

func validDomain(domain string) bool {
	if domain == "" || len(domain) > 253 {
		return false
	}

	// Reject whitespace and control characters.
	if strings.IndexFunc(domain, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return false
	}

	// Validate individual DNS labels.
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
	}

	// Perform DNS presentation-format validation.
	_, ok := dns.IsDomainName(domain + ".")
	return ok
}

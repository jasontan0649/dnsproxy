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

// Policy applies EDNS Client Subnet only to explicitly mapped domains. It is
// immutable and safe for concurrent use by DNS handlers.
type Policy struct {
	profiles       map[string]Profile
	optimizations  map[string]OptimizationProfile
	rules          []normalizedRule
	mode           ClientSubnetMode
	trustedClients []netip.Prefix
}

type normalizedRule struct {
	domain       string
	match        string
	profile      string
	profileType  string
	sourceIP     netip.Addr
	sourcePrefix uint8
}

type incomingSubnetLimit struct {
	present bool
	valid   bool
	family  uint16
	prefix  uint8
}

// NewPolicy validates the profile catalogue and domain rules, then constructs
// an immutable ECS policy. Profile names are case-insensitive. The first
// argument is retained for source compatibility and is intentionally ignored:
// ECS is never selected by a default profile.
func NewPolicy(_ string, profiles map[string]Profile, optimizations map[string]OptimizationProfile, rules []DomainRule) (*Policy, error) {
	return NewPolicyWithOptions("", profiles, optimizations, rules, PolicyOptions{ClientSubnetMode: ModePeer})
}

// NewDisabledPolicy removes any client-supplied ECS option and never injects
// one. It is always safe to attach this policy, including when ECS is disabled
// globally, so an untrusted client option cannot accidentally reach upstream.
func NewDisabledPolicy() *Policy {
	return &Policy{mode: ModeDisabled}
}

func NewPolicyWithOptions(_ string, profiles map[string]Profile, optimizations map[string]OptimizationProfile, rules []DomainRule, options PolicyOptions) (*Policy, error) {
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
		optimization.ECSProfile = normalizeName(optimization.ECSProfile)
		normalizedOptimizations[key] = optimization
	}

	normalizedProfiles := make(map[string]Profile, len(profiles))
	profileAddresses := make(map[string]netip.Addr, len(profiles))
	for name, profile := range profiles {
		key := normalizeName(name)
		if key == "" {
			return nil, fmt.Errorf("ECS profile name cannot be empty")
		}
		if _, exists := normalizedProfiles[key]; exists {
			return nil, fmt.Errorf("duplicate ECS profile name %q after case normalization", name)
		}
		if profile.SourceScope != 0 {
			return nil, fmt.Errorf("ECS profile %q source_scope must be 0 for an outgoing query", name)
		}

		profile.OptimizationProfile = normalizeName(profile.OptimizationProfile)
		if profile.ECSIP != "" {
			if profile.OptimizationProfile != "" {
				return nil, fmt.Errorf("ECS profile %q cannot set both ecs_ip and optimization_profile", name)
			}
			address, err := parseStaticECSAddress(profile.ECSIP)
			if err != nil {
				return nil, fmt.Errorf("ECS profile %q has invalid ecs_ip %q: %w", name, profile.ECSIP, err)
			}
			profile.ECSIP = address.String()
			profileAddresses[key] = address
		} else {
			if profile.OptimizationProfile == "" {
				return nil, fmt.Errorf("ECS profile %q requires either ecs_ip or optimization_profile", name)
			}
			if _, exists := normalizedOptimizations[profile.OptimizationProfile]; !exists {
				return nil, fmt.Errorf("ECS profile %q references unknown optimization profile %q", name, profile.OptimizationProfile)
			}
		}
		normalizedProfiles[key] = profile
	}

	// An ECS Optimized Profile must point to an ECS Profile containing a static
	// source address. Legacy optimization profiles remain available for
	// peer-derived ECS and therefore do not require ECSProfile.
	for name, optimization := range normalizedOptimizations {
		if optimization.ECSProfile == "" {
			continue
		}
		if _, exists := profileAddresses[optimization.ECSProfile]; !exists {
			return nil, fmt.Errorf("ECS optimized profile %q references unknown or non-static ECS profile %q", name, optimization.ECSProfile)
		}
	}

	normalizedRules := make([]normalizedRule, 0, len(rules))
	seenRules := make(map[string]struct{}, len(rules))
	for index, rule := range rules {
		match := strings.ToLower(strings.TrimSpace(rule.Match))
		if match != "exact" && match != "suffix" {
			return nil, fmt.Errorf("domain rule %d match must be exact or suffix", index)
		}
		domain, err := normalizeRuleDomain(rule.Domain, match)
		if err != nil {
			return nil, fmt.Errorf("domain rule %d has invalid domain %q: %w", index, rule.Domain, err)
		}
		profile := normalizeName(rule.Profile)
		profileType := strings.ToLower(strings.TrimSpace(rule.ProfileType))
		if profileType == "" {
			// Existing documents omitted profile_type and referenced ECS
			// Profiles. Retain that interpretation for backward compatibility.
			profileType = "ecs_profile"
		}

		var sourceIP netip.Addr
		var sourcePrefix uint8
		switch profileType {
		case "ecs_profile":
			profileConfig, exists := normalizedProfiles[profile]
			if !exists {
				return nil, fmt.Errorf("domain rule %d references unknown ECS profile %q", index, rule.Profile)
			}
			if address, exists := profileAddresses[profile]; exists {
				sourceIP = address
				sourcePrefix = 32
				if address.Is6() {
					sourcePrefix = 128
				}
			} else if profileConfig.OptimizationProfile == "" {
				return nil, fmt.Errorf("domain rule %d references ECS profile %q without an ECS IP", index, rule.Profile)
			}
		case "ecs_optimized_profile":
			optimization, exists := normalizedOptimizations[profile]
			if !exists {
				return nil, fmt.Errorf("domain rule %d references unknown ECS optimized profile %q", index, rule.Profile)
			}
			if optimization.ECSProfile == "" {
				return nil, fmt.Errorf("domain rule %d references ECS optimized profile %q without an ecs_profile reference", index, rule.Profile)
			}
			sourceIP = profileAddresses[optimization.ECSProfile]
			sourcePrefix = optimization.IPv4Prefix
			if sourceIP.Is6() {
				sourcePrefix = optimization.IPv6Prefix
			}
		default:
			return nil, fmt.Errorf("domain rule %d profile_type must be ecs_profile or ecs_optimized_profile", index)
		}

		ruleKey := match + ":" + domain
		if _, exists := seenRules[ruleKey]; exists {
			return nil, fmt.Errorf("duplicate ECS domain rule %q (%s)", domain, match)
		}
		seenRules[ruleKey] = struct{}{}
		normalizedRules = append(normalizedRules, normalizedRule{
			domain: domain, match: match, profile: profile, profileType: profileType,
			sourceIP: sourceIP, sourcePrefix: sourcePrefix,
		})
	}

	// Longest suffix first makes matching deterministic. Exact rules are
	// considered separately and always take precedence over suffix rules.
	sort.SliceStable(normalizedRules, func(i, j int) bool {
		if len(normalizedRules[i].domain) != len(normalizedRules[j].domain) {
			return len(normalizedRules[i].domain) > len(normalizedRules[j].domain)
		}
		return normalizedRules[i].domain < normalizedRules[j].domain
	})

	return &Policy{
		profiles:       normalizedProfiles,
		optimizations:  normalizedOptimizations,
		rules:          normalizedRules,
		mode:           mode,
		trustedClients: trustedClients,
	}, nil
}

// Apply removes incoming ECS options before applying the configured source
// mode. ECS is added only for an explicitly mapped domain. Legacy peer/request
// profiles are retained only when explicitly mapped; disabled mode is a global
// kill switch.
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

	// ECS is opt-in by domain. Unmatched requests have any incoming ECS
	// stripped above and are forwarded without a replacement.
	rule := p.ruleForDomain(request)
	if rule == nil {
		return nil
	}

	// Static domain mappings take precedence over any client-supplied ECS or
	// transport-peer address.
	if rule.sourceIP.IsValid() {
		return appendStaticSubnet(request, opt, rule.sourceIP, rule.sourcePrefix)
	}

	// Retain compatibility with old explicitly mapped peer-derived profiles.
	// The graphical editor removes these legacy entries when their documents
	// are saved; importantly, they are never used as an implicit default.
	selectedProfile := p.profiles[rule.profile]

	// Request mode is intentionally restricted to explicitly trusted peers.
	// A static domain mapping above overrides supplied ECS; otherwise trusted
	// clients may assert their own ECS subnet.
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
		return nil
	}

	if !clientIP.IsValid() || !isEligibleECSClientAddress(clientIP) {
		return nil
	}

	if selectedProfile.OptimizationProfile == "" {
		return nil
	}
	optimization := p.optimizations[selectedProfile.OptimizationProfile]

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

	// A client-supplied ECS Source Prefix-Length is a privacy ceiling for
	// peer-derived ECS. Static policy mappings intentionally override it.
	if incomingLimit.present {
		if !incomingLimit.valid || incomingLimit.family != family || incomingLimit.prefix == 0 {
			return nil
		}
		if incomingLimit.prefix < prefix {
			prefix = incomingLimit.prefix
		}
	}

	return appendStaticSubnet(request, opt, clientIP, prefix)
}

func appendStaticSubnet(request *dns.Msg, opt *dns.OPT, address netip.Addr, prefix uint8) error {
	if !address.IsValid() {
		return fmt.Errorf("static ECS source address is invalid")
	}
	maxPrefix := uint8(32)
	family := uint16(1)
	if address.Is6() {
		maxPrefix = 128
		family = 2
	}
	if prefix > maxPrefix {
		return fmt.Errorf("static ECS source prefix %d exceeds address width %d", prefix, maxPrefix)
	}
	masked := netip.PrefixFrom(address, int(prefix)).Masked().Addr()
	var bytes []byte
	if family == 1 {
		value := masked.As4()
		bytes = append([]byte(nil), value[:]...)
	} else {
		value := masked.As16()
		bytes = append([]byte(nil), value[:]...)
	}
	if opt == nil {
		opt = newOPT()
		request.Extra = append(request.Extra, opt)
	}
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: family, SourceNetmask: prefix,
		SourceScope: 0, Address: net.IP(bytes),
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

func (p *Policy) ruleForDomain(request *dns.Msg) *normalizedRule {
	if request == nil || len(request.Question) == 0 {
		return nil
	}
	domain := normalizeDomain(request.Question[0].Name)
	for index := range p.rules {
		rule := &p.rules[index]
		if rule.match == "exact" && domain == rule.domain {
			return rule
		}
	}
	for index := range p.rules {
		rule := &p.rules[index]
		if rule.match == "suffix" && (domain == rule.domain || strings.HasSuffix(domain, "."+rule.domain)) {
			return rule
		}
	}
	return nil
}

// profileForDomain is retained for package-level compatibility with callers
// that need the selected ECS Profile name. Optimized rules resolve to the ECS
// Profile they reference.
func (p *Policy) profileForDomain(request *dns.Msg) string {
	if rule := p.ruleForDomain(request); rule != nil {
		if rule.profileType == "ecs_optimized_profile" {
			return p.optimizations[rule.profile].ECSProfile
		}
		return rule.profile
	}
	return ""
}

func parseStaticECSAddress(value string) (netip.Addr, error) {
	if value == "" || strings.TrimSpace(value) != value {
		return netip.Addr{}, fmt.Errorf("must be a single IP address without surrounding whitespace")
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, err
	}
	if address.Zone() != "" || address.Is4In6() || !address.IsGlobalUnicast() {
		return netip.Addr{}, fmt.Errorf("must be a unicast IPv4 or IPv6 address without a zone or IPv4-mapped notation")
	}
	return address, nil
}

func normalizeRuleDomain(value, match string) (string, error) {
	if value == "" || strings.TrimSpace(value) != value {
		return "", fmt.Errorf("domain cannot be empty or contain surrounding whitespace")
	}
	lower := strings.ToLower(strings.TrimSuffix(value, "."))
	if strings.HasPrefix(lower, "*.") {
		if match != "suffix" {
			return "", fmt.Errorf("wildcard domains require match: suffix")
		}
		lower = strings.TrimPrefix(lower, "*.")
	}
	if strings.Contains(lower, "*") {
		return "", fmt.Errorf("only a leading *. wildcard is supported for suffix rules")
	}
	if !validDomain(lower) {
		return "", fmt.Errorf("domain is not a valid DNS name")
	}
	return lower, nil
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

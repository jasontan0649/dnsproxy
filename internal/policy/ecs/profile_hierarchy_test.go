package ecs

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
)

func hierarchyPolicy(t *testing.T, mode ClientSubnetMode, trusted []string, rules []DomainRule) *Policy {
	t.Helper()
	profiles := map[string]Profile{
		"TM-Unifi":  {ECSIP: "159.1.1.1", SourceScope: 0},
		"IPv6-Test": {ECSIP: "2001:db8::1234", SourceScope: 0},
	}
	optimizations := map[string]OptimizationProfile{
		"TM-Unifi-Optimized": {ECSProfile: "TM-Unifi", IPv4Prefix: 32, IPv6Prefix: 128},
		"TM-Unifi-24":        {ECSProfile: "TM-Unifi", IPv4Prefix: 24, IPv6Prefix: 64},
		"IPv6-Optimized":     {ECSProfile: "IPv6-Test", IPv4Prefix: 32, IPv6Prefix: 64},
	}
	policy, err := NewPolicyWithOptions("", profiles, optimizations, rules, PolicyOptions{
		ClientSubnetMode: mode, TrustedClientCIDRs: trusted,
	})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions() error = %v", err)
	}
	return policy
}

func hierarchyRequest(name string, incoming *dns.EDNS0_SUBNET) *dns.Msg {
	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn(name), dns.TypeA)
	request.SetEdns0(1232, false)
	if incoming != nil {
		request.IsEdns0().Option = append(request.IsEdns0().Option, incoming)
	}
	return request
}

func hierarchySubnetCount(request *dns.Msg) int {
	count := 0
	for _, rr := range request.Extra {
		if opt, ok := rr.(*dns.OPT); ok {
			for _, option := range opt.Option {
				if _, ok := option.(*dns.EDNS0_SUBNET); ok {
					count++
				}
			}
		}
	}
	return count
}

func hierarchySubnet(t *testing.T, request *dns.Msg) *dns.EDNS0_SUBNET {
	t.Helper()
	var found []*dns.EDNS0_SUBNET
	for _, rr := range request.Extra {
		if opt, ok := rr.(*dns.OPT); ok {
			for _, option := range opt.Option {
				if subnet, ok := option.(*dns.EDNS0_SUBNET); ok {
					found = append(found, subnet)
				}
			}
		}
	}
	if len(found) != 1 {
		t.Fatalf("got %d ECS options, want exactly one", len(found))
	}
	return found[0]
}

func TestDomainRuleCanPointToOptimizedProfileAndStaticECSIP(t *testing.T) {
	policy := hierarchyPolicy(t, ModePeer, nil, []DomainRule{{
		Domain: "*.txrjy.com", Match: "suffix", ProfileType: "ecs_optimized_profile", Profile: "TM-Unifi-Optimized",
	}})
	request := hierarchyRequest("www.txrjy.com", nil)
	if err := policy.Apply(request, netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Fatal(err)
	}
	subnet := hierarchySubnet(t, request)
	if subnet.Family != 1 || subnet.SourceNetmask != 32 || subnet.SourceScope != 0 || !net.IP(subnet.Address).Equal(net.ParseIP("159.1.1.1")) {
		t.Fatalf("unexpected ECS subnet: %+v", subnet)
	}
}

func TestSuffixRuleMatchesApexAndSubdomainsOnly(t *testing.T) {
	policy := hierarchyPolicy(t, ModePeer, nil, []DomainRule{{
		Domain: "*.txrjy.com", Match: "suffix", ProfileType: "ecs_profile", Profile: "TM-Unifi",
	}})
	for _, name := range []string{"txrjy.com", "www.txrjy.com", "mail.eu.txrjy.com"} {
		request := hierarchyRequest(name, nil)
		if err := policy.Apply(request, netip.MustParseAddr("8.8.8.8")); err != nil {
			t.Fatal(err)
		}
		subnet := hierarchySubnet(t, request)
		if !net.IP(subnet.Address).Equal(net.ParseIP("159.1.1.1")) {
			t.Errorf("%s got ECS %s", name, net.IP(subnet.Address))
		}
	}
	request := hierarchyRequest("notxtrjy.com", nil)
	if err := policy.Apply(request, netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Fatal(err)
	}
	if got := hierarchySubnetCount(request); got != 0 {
		t.Fatalf("non-matching domain received %d ECS options, want 0", got)
	}
}

func TestDirectECSProfileUsesFullAddressPrefix(t *testing.T) {
	policy := hierarchyPolicy(t, ModePeer, nil, []DomainRule{{
		Domain: "txrjy.com", Match: "exact", ProfileType: "ecs_profile", Profile: "TM-Unifi",
	}})
	request := hierarchyRequest("txrjy.com", nil)
	if err := policy.Apply(request, netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Fatal(err)
	}
	subnet := hierarchySubnet(t, request)
	if subnet.SourceNetmask != 32 || !net.IP(subnet.Address).Equal(net.ParseIP("159.1.1.1")) {
		t.Fatalf("unexpected direct ECS profile: %+v", subnet)
	}
}

func TestOptimizedProfileMasksStaticAddress(t *testing.T) {
	policy := hierarchyPolicy(t, ModePeer, nil, []DomainRule{{
		Domain: "txrjy.com", Match: "suffix", ProfileType: "ecs_optimized_profile", Profile: "TM-Unifi-24",
	}})
	request := hierarchyRequest("www.txrjy.com", nil)
	if err := policy.Apply(request, netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Fatal(err)
	}
	subnet := hierarchySubnet(t, request)
	if subnet.SourceNetmask != 24 || !net.IP(subnet.Address).Equal(net.ParseIP("159.1.1.0")) {
		t.Fatalf("unexpected optimized subnet: %+v", subnet)
	}
}

func TestStaticDomainRuleOverridesTrustedClientECS(t *testing.T) {
	policy := hierarchyPolicy(t, ModeRequest, []string{"127.0.0.1/32"}, []DomainRule{{
		Domain: "*.txrjy.com", Match: "suffix", ProfileType: "ecs_profile", Profile: "TM-Unifi",
	}})
	incoming := &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 8, SourceScope: 0,
		Address: net.ParseIP("8.0.0.0").To4(),
	}
	request := hierarchyRequest("www.txrjy.com", incoming)
	if err := policy.Apply(request, netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	subnet := hierarchySubnet(t, request)
	if !net.IP(subnet.Address).Equal(net.ParseIP("159.1.1.1")) {
		t.Fatalf("static domain ECS did not override trusted request ECS: %s", net.IP(subnet.Address))
	}
}

func TestOptimizedProfileSupportsIPv6StaticECS(t *testing.T) {
	policy := hierarchyPolicy(t, ModePeer, nil, []DomainRule{{
		Domain: "v6.txrjy.com", Match: "exact", ProfileType: "ecs_optimized_profile", Profile: "IPv6-Optimized",
	}})
	request := hierarchyRequest("v6.txrjy.com", nil)
	if err := policy.Apply(request, netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Fatal(err)
	}
	subnet := hierarchySubnet(t, request)
	address, ok := netip.AddrFromSlice(subnet.Address)
	if !ok || subnet.Family != 2 || subnet.SourceNetmask != 64 || address.String() != "2001:db8::" {
		t.Fatalf("unexpected IPv6 ECS subnet: %+v (address=%s)", subnet, address)
	}
}

func TestHierarchyValidationRejectsBrokenReferencesAndWildcards(t *testing.T) {
	profiles := map[string]Profile{
		"TM": {ECSIP: "159.1.1.1", SourceScope: 0},
	}
	optimizations := map[string]OptimizationProfile{
		"bad-optimized": {IPv4Prefix: 24, IPv6Prefix: 64},
	}
	cases := []struct {
		name string
		rule DomainRule
	}{
		{"unknown direct ECS profile", DomainRule{Domain: "txrjy.com", Match: "suffix", ProfileType: "ecs_profile", Profile: "missing"}},
		{"optimized profile without ECS profile reference", DomainRule{Domain: "txrjy.com", Match: "suffix", ProfileType: "ecs_optimized_profile", Profile: "bad-optimized"}},
		{"wildcard on exact rule", DomainRule{Domain: "*.txrjy.com", Match: "exact", ProfileType: "ecs_profile", Profile: "TM"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewPolicyWithOptions("", profiles, optimizations, []DomainRule{tc.rule}, PolicyOptions{ClientSubnetMode: ModePeer})
			if err == nil {
				t.Fatal("NewPolicyWithOptions() succeeded, want validation error")
			}
		})
	}
}

func TestDisabledModeRemainsGlobalKillSwitchForStaticMappings(t *testing.T) {
	policy := hierarchyPolicy(t, ModeDisabled, nil, []DomainRule{{
		Domain: "*.txrjy.com", Match: "suffix", ProfileType: "ecs_profile", Profile: "TM-Unifi",
	}})
	request := hierarchyRequest("www.txrjy.com", nil)
	if err := policy.Apply(request, netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Fatal(err)
	}
	for _, rr := range request.Extra {
		if opt, ok := rr.(*dns.OPT); ok {
			for _, option := range opt.Option {
				if _, ok := option.(*dns.EDNS0_SUBNET); ok {
					t.Fatal("disabled mode injected ECS")
				}
			}
		}
	}
}

func TestExactRuleTakesPrecedenceOverWildcardSuffix(t *testing.T) {
	policy := hierarchyPolicy(t, ModePeer, nil, []DomainRule{
		{Domain: "*.txrjy.com", Match: "suffix", ProfileType: "ecs_profile", Profile: "TM-Unifi"},
		{Domain: "www.txrjy.com", Match: "exact", ProfileType: "ecs_profile", Profile: "IPv6-Test"},
	})
	request := hierarchyRequest("www.txrjy.com", nil)
	if err := policy.Apply(request, netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Fatal(err)
	}
	subnet := hierarchySubnet(t, request)
	address, ok := netip.AddrFromSlice(subnet.Address)
	if !ok || subnet.Family != 2 || subnet.SourceNetmask != 128 || address.String() != "2001:db8::1234" {
		t.Fatalf("exact rule did not override wildcard rule: %+v (address=%s)", subnet, address)
	}
}

func TestUnmappedDomainDoesNotUsePeerOrClientSuppliedECS(t *testing.T) {
	policy := hierarchyPolicy(t, ModeRequest, []string{"127.0.0.1/32"}, nil)
	incoming := &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 32, SourceScope: 0,
		Address: net.ParseIP("1.2.3.4").To4(),
	}
	request := hierarchyRequest("www.other.net", incoming)
	if err := policy.Apply(request, netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	if got := hierarchySubnetCount(request); got != 0 {
		t.Fatalf("unmapped domain forwarded %d ECS options, want 0", got)
	}
}

func TestEmptyCatalogNeedsNoDefaultECSProfiles(t *testing.T) {
	policy, err := NewPolicyWithOptions("", nil, nil, nil, PolicyOptions{ClientSubnetMode: ModePeer})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions() should allow no default profile or optimized profile: %v", err)
	}
	request := hierarchyRequest("unmapped.example", nil)
	if err := policy.Apply(request, netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Fatal(err)
	}
	if got := hierarchySubnetCount(request); got != 0 {
		t.Fatalf("empty ECS catalogue generated %d ECS options, want 0", got)
	}
}

func TestLoadResolvesThreeLevelECSProfileHierarchy(t *testing.T) {
	directory := t.TempDir()
	write := func(name, contents string) string {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	policy, err := Load("", FilePaths{
		Profiles: write("ecs-profiles.json", `{
			"profiles": {
				"TM-Unifi": {"ecs_ip": "159.1.1.1", "source_scope": 0}
			}
		}`),
		OptimizationProfiles: write("ecs-optimization-profiles.json", `{
			"profiles": {
				"TM-Unifi-Optimized": {"ecs_profile": "TM-Unifi", "ipv4_prefix": 32, "ipv6_prefix": 128}
			}
		}`),
		DomainProfiles: write("domain-ecs-profiles.json", `{
			"rules": [{
				"domain": "*.txrjy.com",
				"match": "suffix",
				"profile_type": "ecs_optimized_profile",
				"profile": "TM-Unifi-Optimized"
			}]
		}`),
	})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	request := hierarchyRequest("www.txrjy.com", nil)
	if err := policy.Apply(request, netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Fatal(err)
	}
	subnet := hierarchySubnet(t, request)
	if subnet.SourceNetmask != 32 || !net.IP(subnet.Address).Equal(net.ParseIP("159.1.1.1")) {
		t.Fatalf("loaded three-level hierarchy produced unexpected ECS: %+v", subnet)
	}
}

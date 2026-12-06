package ecs

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
)

func testPolicy(t *testing.T) *Policy {
	t.Helper()
	policy, err := NewPolicy("default",
		map[string]Profile{
			"default":  {OptimizationProfile: "balanced", SourceScope: 0},
			"regional": {OptimizationProfile: "regional", SourceScope: 0},
			"precise":  {OptimizationProfile: "precise", SourceScope: 0},
		},
		map[string]OptimizationProfile{
			"balanced": {IPv4Prefix: 24, IPv6Prefix: 64},
			"regional": {IPv4Prefix: 16, IPv6Prefix: 48},
			"precise":  {IPv4Prefix: 32, IPv6Prefix: 128},
		},
		[]DomainRule{
			{Domain: "example.com", Match: "suffix", Profile: "regional"},
			{Domain: "api.example.com", Match: "exact", Profile: "precise"},
			{Domain: "edge.example.com", Match: "suffix", Profile: "precise"},
		},
	)
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}
	return policy
}

func subnetOptions(message *dns.Msg) []*dns.EDNS0_SUBNET {
	var result []*dns.EDNS0_SUBNET
	for _, record := range message.Extra {
		opt, ok := record.(*dns.OPT)
		if !ok {
			continue
		}
		for _, option := range opt.Option {
			if subnet, ok := option.(*dns.EDNS0_SUBNET); ok {
				result = append(result, subnet)
			}
		}
	}
	return result
}

func TestApplyInjectsMaskedIPv4ECSWithDefaultProfile(t *testing.T) {
	policy := testPolicy(t)
	request := new(dns.Msg)
	request.SetQuestion("www.other.net.", dns.TypeA)

	if err := policy.Apply(request, netip.MustParseAddr("198.51.100.123")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	subnets := subnetOptions(request)
	if len(subnets) != 1 {
		t.Fatalf("ECS option count = %d, want 1", len(subnets))
	}
	got := subnets[0]
	if got.Family != 1 || got.SourceNetmask != 24 || got.SourceScope != 0 {
		t.Fatalf("ECS fields = family %d, source %d, scope %d; want 1, 24, 0", got.Family, got.SourceNetmask, got.SourceScope)
	}
	if !got.Address.Equal(net.ParseIP("198.51.100.0").To4()) {
		t.Fatalf("ECS IPv4 address = %v, want 198.51.100.0", got.Address)
	}
}

func TestApplyInjectsMaskedIPv6ECSWithDefaultProfile(t *testing.T) {
	policy := testPolicy(t)
	request := new(dns.Msg)
	request.SetQuestion("www.other.net.", dns.TypeAAAA)

	if err := policy.Apply(request, netip.MustParseAddr("2001:db8:abcd:1234:5678:9abc:def0:1234")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	subnets := subnetOptions(request)
	if len(subnets) != 1 {
		t.Fatalf("ECS option count = %d, want 1", len(subnets))
	}
	got := subnets[0]
	if got.Family != 2 || got.SourceNetmask != 64 || got.SourceScope != 0 {
		t.Fatalf("ECS fields = family %d, source %d, scope %d; want 2, 64, 0", got.Family, got.SourceNetmask, got.SourceScope)
	}
	want := net.ParseIP("2001:db8:abcd:1234::")
	if !got.Address.Equal(want) {
		t.Fatalf("ECS IPv6 address = %v, want %v", got.Address, want)
	}
}

func TestApplyReplacesAllExistingECSOptionsAndPreservesOtherEDNSOptions(t *testing.T) {
	policy := testPolicy(t)
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(1232)
	opt.Option = []dns.EDNS0{
		&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 32, Address: net.ParseIP("203.0.113.9").To4()},
		&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"},
		&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("192.0.2.8").To4()},
	}
	request.Extra = append(request.Extra, opt)

	if err := policy.Apply(request, netip.MustParseAddr("198.51.100.123")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if got := len(subnetOptions(request)); got != 1 {
		t.Fatalf("ECS option count = %d, want exactly 1", got)
	}
	if len(opt.Option) != 2 {
		t.Fatalf("OPT option count = %d, want cookie plus replacement ECS", len(opt.Option))
	}
	if _, ok := opt.Option[0].(*dns.EDNS0_COOKIE); !ok {
		t.Fatalf("first retained EDNS option = %T, want EDNS0_COOKIE", opt.Option[0])
	}
}

func TestApplyRemovesUntrustedECSWhenClientAddressIsUnavailable(t *testing.T) {
	policy := testPolicy(t)
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.Option = []dns.EDNS0{
		&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("203.0.113.0").To4()},
	}
	request.Extra = append(request.Extra, opt)

	if err := policy.Apply(request, netip.Addr{}); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if got := len(subnetOptions(request)); got != 0 {
		t.Fatalf("ECS option count = %d, want 0", got)
	}
}

func TestApplyDoesNotInjectECSForNonPublicClientAddresses(t *testing.T) {
	policy := testPolicy(t)
	addresses := []string{
		"127.0.0.1",
		"::1",
		"192.168.1.25",
		"10.20.30.40",
		"169.254.10.20",
		"fc00::1234",
		"100.64.1.2",
	}

	for _, value := range addresses {
		t.Run(value, func(t *testing.T) {
			request := new(dns.Msg)
			request.SetQuestion("example.com.", dns.TypeA)
			if err := policy.Apply(request, netip.MustParseAddr(value)); err != nil {
				t.Fatalf("Apply() error = %v", err)
			}
			if got := len(subnetOptions(request)); got != 0 {
				t.Fatalf("ECS option count = %d, want 0 for non-public client address %s", got, value)
			}
		})
	}
}

func TestApplyHonorsIncomingECSPrivacyCeiling(t *testing.T) {
	policy := testPolicy(t)
	request := new(dns.Msg)
	request.SetQuestion("www.other.net.", dns.TypeA)
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(1232)
	opt.Option = []dns.EDNS0{
		&dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        1,
			SourceNetmask: 16,
			SourceScope:   0,
			Address:       net.ParseIP("198.51.0.0").To4(),
		},
	}
	request.Extra = append(request.Extra, opt)

	if err := policy.Apply(request, netip.MustParseAddr("198.51.100.123")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	subnets := subnetOptions(request)
	if len(subnets) != 1 {
		t.Fatalf("ECS option count = %d, want 1", len(subnets))
	}
	got := subnets[0]
	if got.Family != 1 || got.SourceNetmask != 16 || got.SourceScope != 0 {
		t.Fatalf("ECS fields = family %d, source %d, scope %d; want 1, 16, 0", got.Family, got.SourceNetmask, got.SourceScope)
	}
	if !got.Address.Equal(net.ParseIP("198.51.0.0").To4()) {
		t.Fatalf("ECS address = %v, want 198.51.0.0", got.Address)
	}
}

func TestApplyDoesNotAddECSWhenIncomingPrivacyCeilingIsZero(t *testing.T) {
	policy := testPolicy(t)
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.Option = []dns.EDNS0{
		&dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        1,
			SourceNetmask: 0,
			SourceScope:   0,
		},
	}
	request.Extra = append(request.Extra, opt)

	if err := policy.Apply(request, netip.MustParseAddr("198.51.100.123")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if got := len(subnetOptions(request)); got != 0 {
		t.Fatalf("ECS option count = %d, want 0 because client requested no address disclosure", got)
	}
}

func TestApplyDoesNotAddECSWhenIncomingFamilyDiffersFromTransportPeer(t *testing.T) {
	policy := testPolicy(t)
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.Option = []dns.EDNS0{
		&dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        2,
			SourceNetmask: 64,
			SourceScope:   0,
			Address:       net.ParseIP("2001:db8:abcd::").To16(),
		},
	}
	request.Extra = append(request.Extra, opt)

	if err := policy.Apply(request, netip.MustParseAddr("198.51.100.123")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if got := len(subnetOptions(request)); got != 0 {
		t.Fatalf("ECS option count = %d, want 0 for mismatched address family", got)
	}
}

func TestApplyRejectsIncomingECSWithNonZeroScope(t *testing.T) {
	policy := testPolicy(t)
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.Option = []dns.EDNS0{
		&dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        1,
			SourceNetmask: 24,
			SourceScope:   8,
			Address:       net.ParseIP("198.51.100.0").To4(),
		},
	}
	request.Extra = append(request.Extra, opt)

	if err := policy.Apply(request, netip.MustParseAddr("198.51.100.123")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if got := len(subnetOptions(request)); got != 0 {
		t.Fatalf("ECS option count = %d, want 0 for invalid incoming scope", got)
	}
}

func TestNewPolicyRejectsNonZeroOutgoingSourceScope(t *testing.T) {
	_, err := NewPolicy(
		"default",
		map[string]Profile{"default": {OptimizationProfile: "balanced", SourceScope: 1}},
		map[string]OptimizationProfile{"balanced": {IPv4Prefix: 24, IPv6Prefix: 64}},
		nil,
	)
	if err == nil {
		t.Fatal("NewPolicy() error = nil, want non-zero source_scope validation error")
	}
}

func TestDomainRulesSelectExactThenLongestSuffix(t *testing.T) {
	policy := testPolicy(t)
	for _, test := range []struct {
		name string
		want string
	}{
		{name: "www.example.com.", want: "regional"},
		{name: "api.example.com.", want: "precise"},
		{name: "v2.edge.example.com.", want: "precise"},
		{name: "notexample.com.", want: "default"},
		{name: "www.other.net.", want: "default"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := new(dns.Msg)
			request.SetQuestion(test.name, dns.TypeA)
			if err := policy.Apply(request, netip.MustParseAddr("198.51.100.123")); err != nil {
				t.Fatalf("Apply() error = %v", err)
			}
			got := subnetOptions(request)[0]
			wantPrefix := uint8(24)
			if test.want == "regional" {
				wantPrefix = 16
			} else if test.want == "precise" {
				wantPrefix = 32
			}
			if got.SourceNetmask != wantPrefix {
				t.Fatalf("selected prefix = %d, want %d (%s profile)", got.SourceNetmask, wantPrefix, test.want)
			}
		})
	}
}

func TestNewPolicyRejectsInvalidProfileReferencesAndRules(t *testing.T) {
	baseProfiles := map[string]Profile{"default": {OptimizationProfile: "balanced"}}
	baseOptimizations := map[string]OptimizationProfile{"balanced": {IPv4Prefix: 24, IPv6Prefix: 64}}

	tests := []struct {
		name          string
		defaultName   string
		profiles      map[string]Profile
		optimizations map[string]OptimizationProfile
		rules         []DomainRule
	}{
		{name: "missing default", defaultName: "missing", profiles: baseProfiles, optimizations: baseOptimizations},
		{name: "missing optimization", defaultName: "default", profiles: map[string]Profile{"default": {OptimizationProfile: "missing"}}, optimizations: baseOptimizations},
		{name: "invalid ipv4 prefix", defaultName: "default", profiles: baseProfiles, optimizations: map[string]OptimizationProfile{"balanced": {IPv4Prefix: 33, IPv6Prefix: 64}}},
		{name: "invalid ipv6 prefix", defaultName: "default", profiles: baseProfiles, optimizations: map[string]OptimizationProfile{"balanced": {IPv4Prefix: 24, IPv6Prefix: 129}}},
		{name: "invalid match mode", defaultName: "default", profiles: baseProfiles, optimizations: baseOptimizations, rules: []DomainRule{{Domain: "example.com", Match: "wildcard", Profile: "default"}}},
		{name: "unknown rule profile", defaultName: "default", profiles: baseProfiles, optimizations: baseOptimizations, rules: []DomainRule{{Domain: "example.com", Match: "exact", Profile: "missing"}}},
		{name: "invalid domain", defaultName: "default", profiles: baseProfiles, optimizations: baseOptimizations, rules: []DomainRule{{Domain: "not a domain", Match: "exact", Profile: "default"}}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewPolicy(test.defaultName, test.profiles, test.optimizations, test.rules); err == nil {
				t.Fatal("NewPolicy() error = nil, want validation error")
			}
		})
	}
}

func TestLoadReadsStrictExternalJSONPolicyFiles(t *testing.T) {
	directory := t.TempDir()
	write := func(name, contents string) string {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	paths := FilePaths{
		Profiles:             write("profiles.json", `{"profiles":{"default":{"optimization_profile":"balanced","source_scope":0}}}`),
		OptimizationProfiles: write("optimization.json", `{"profiles":{"balanced":{"ipv4_prefix":24,"ipv6_prefix":64}}}`),
		DomainProfiles:       write("domains.json", `{"rules":[]}`),
	}
	if _, err := Load("default", paths); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestLoadRejectsUnknownJSONFields(t *testing.T) {
	directory := t.TempDir()
	write := func(name, contents string) string {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	paths := FilePaths{
		Profiles:             write("profiles.json", `{"profiles":{"default":{"optimization_profile":"balanced","source_scope":0,"unexpected":true}}}`),
		OptimizationProfiles: write("optimization.json", `{"profiles":{"balanced":{"ipv4_prefix":24,"ipv6_prefix":64}}}`),
		DomainProfiles:       write("domains.json", `{"rules":[]}`),
	}
	if _, err := Load("default", paths); err == nil {
		t.Fatal("Load() error = nil, want unknown-field error")
	}
}

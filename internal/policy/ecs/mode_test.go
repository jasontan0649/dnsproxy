package ecs

import (
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

func newModeTestPolicy(t *testing.T, mode ClientSubnetMode, trusted []string) *Policy {
	t.Helper()
	policy, err := NewPolicyWithOptions(
		"legacy-test",
		map[string]Profile{
			"legacy-test": {OptimizationProfile: "legacy-test-optimization", SourceScope: 0},
		},
		map[string]OptimizationProfile{
			"legacy-test-optimization": {IPv4Prefix: 24, IPv6Prefix: 64},
		},
		[]DomainRule{{Domain: "google.com", Match: "exact", Profile: "legacy-test"}},
		PolicyOptions{ClientSubnetMode: mode, TrustedClientCIDRs: trusted},
	)
	if err != nil {
		t.Fatalf("NewPolicyWithOptions() error = %v", err)
	}
	return policy
}

func requestWithECS(address string, prefix uint8) *dns.Msg {
	request := new(dns.Msg)
	request.SetQuestion("google.com.", dns.TypeA)
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(1232)
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: prefix,
		SourceScope:   0,
		Address:       net.ParseIP(address).To4(),
	})
	request.Extra = append(request.Extra, opt)
	return request
}

func TestRequestModeHonorsECSFromTrustedClient(t *testing.T) {
	policy := newModeTestPolicy(t, ModeRequest, []string{"127.0.0.1/32", "::1/128"})
	request := requestWithECS("1.2.3.4", 32)

	if err := policy.Apply(request, netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	subnets := subnetOptions(request)
	if len(subnets) != 1 {
		t.Fatalf("ECS option count = %d, want 1", len(subnets))
	}
	if subnets[0].SourceNetmask != 32 || !subnets[0].Address.Equal(net.ParseIP("1.2.3.4").To4()) {
		t.Fatalf("forwarded ECS = %s/%d, want 1.2.3.4/32", subnets[0].Address, subnets[0].SourceNetmask)
	}
}

func TestRequestModeDoesNotTrustUnlistedClient(t *testing.T) {
	policy := newModeTestPolicy(t, ModeRequest, []string{"127.0.0.1/32"})
	request := requestWithECS("1.2.3.4", 32)

	if err := policy.Apply(request, netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	subnets := subnetOptions(request)
	if len(subnets) != 1 {
		t.Fatalf("ECS option count = %d, want peer-derived ECS", len(subnets))
	}
	if !subnets[0].Address.Equal(net.ParseIP("8.8.8.0").To4()) || subnets[0].SourceNetmask != 24 {
		t.Fatalf("forwarded ECS = %s/%d, want peer-derived 8.8.8.0/24", subnets[0].Address, subnets[0].SourceNetmask)
	}
}

func TestRequestModeWithTrustedClientAndNoECSDoesNotInventSubnet(t *testing.T) {
	policy := newModeTestPolicy(t, ModeRequest, []string{"127.0.0.1/32"})
	request := new(dns.Msg)
	request.SetQuestion("google.com.", dns.TypeA)

	if err := policy.Apply(request, netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if got := len(subnetOptions(request)); got != 0 {
		t.Fatalf("ECS option count = %d, want 0", got)
	}
}

func TestRequestModeDoesNotForwardClientECSForUnmappedDomain(t *testing.T) {
	policy, err := NewPolicyWithOptions("", nil, nil, nil, PolicyOptions{
		ClientSubnetMode: ModeRequest, TrustedClientCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions() error = %v", err)
	}
	request := requestWithECS("1.2.3.4", 32)
	request.Question[0].Name = "unmapped.example."
	if err := policy.Apply(request, netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if got := len(subnetOptions(request)); got != 0 {
		t.Fatalf("unmapped request forwarded %d ECS options, want 0", got)
	}
}

func TestDisabledModeStripsClientSuppliedECS(t *testing.T) {
	policy := NewDisabledPolicy()
	request := requestWithECS("1.2.3.4", 32)

	if err := policy.Apply(request, netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if got := len(subnetOptions(request)); got != 0 {
		t.Fatalf("ECS option count = %d, want 0", got)
	}
}

func TestRequestModeRejectsMissingTrustList(t *testing.T) {
	_, err := NewPolicyWithOptions(
		"",
		map[string]Profile(nil),
		map[string]OptimizationProfile(nil),
		nil,
		PolicyOptions{ClientSubnetMode: ModeRequest},
	)
	if err == nil {
		t.Fatal("NewPolicyWithOptions() error = nil, want trusted CIDR validation error")
	}
}

func TestRequestModeRejectsInvalidSuppliedECSAndDoesNotForwardIt(t *testing.T) {
	policy := newModeTestPolicy(t, ModeRequest, []string{"127.0.0.1/32"})
	request := requestWithECS("1.2.3.4", 32)
	request.IsEdns0().Option[0].(*dns.EDNS0_SUBNET).SourceScope = 1

	if err := policy.Apply(request, netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if got := len(subnetOptions(request)); got != 0 {
		t.Fatalf("ECS option count = %d, want 0 for invalid incoming ECS", got)
	}
}

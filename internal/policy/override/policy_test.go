package override

import (
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestResolveReturnsExactAOverride(t *testing.T) {
	policy, err := New(map[string]string{"Example.COM": "192.0.2.10"})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	request.Id = 1234
	response, matched, err := policy.Resolve(request)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if !matched {
		t.Fatal("Resolve() matched = false, want true")
	}
	if response.Id != request.Id || !response.Response || response.Rcode != dns.RcodeSuccess {
		t.Fatalf("response header = %+v, want successful reply preserving ID", response.MsgHdr)
	}
	if len(response.Answer) != 1 {
		t.Fatalf("answer count = %d, want 1", len(response.Answer))
	}
	answer, ok := response.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer type = %T, want *dns.A", response.Answer[0])
	}
	if !answer.A.Equal(net.ParseIP("192.0.2.10")) {
		t.Fatalf("answer IP = %v, want 192.0.2.10", answer.A)
	}
	if answer.Hdr.Ttl != DefaultTTL {
		t.Fatalf("answer TTL = %d, want %d", answer.Hdr.Ttl, DefaultTTL)
	}
	if response.Authoritative {
		t.Fatal("locally synthesized recursive answer must not claim authority")
	}
	if !response.RecursionAvailable {
		t.Fatal("response should indicate recursion availability")
	}
}

func TestResolveIsCaseInsensitiveAndAcceptsTrailingDotInMapping(t *testing.T) {
	policy, err := New(map[string]string{"Example.COM.": "192.0.2.10"})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("EXAMPLE.com.", dns.TypeA)
	_, matched, err := policy.Resolve(request)
	if err != nil || !matched {
		t.Fatalf("Resolve() = matched %v, error %v; want match", matched, err)
	}
}

func TestResolveNeverAppliesAOverrideToAAAA(t *testing.T) {
	policy, err := New(map[string]string{"example.com": "192.0.2.10"})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeAAAA)
	response, matched, err := policy.Resolve(request)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if matched || response != nil {
		t.Fatalf("AAAA query unexpectedly matched A override: response=%v matched=%v", response, matched)
	}
}

func TestResolveDoesNotMatchSubdomains(t *testing.T) {
	policy, err := New(map[string]string{"example.com": "192.0.2.10"})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("www.example.com.", dns.TypeA)
	_, matched, err := policy.Resolve(request)
	if err != nil || matched {
		t.Fatalf("Resolve() matched=%v error=%v, want no match", matched, err)
	}
}

func TestResolveEchoesEDNSMetadataWithoutReflectingECS(t *testing.T) {
	policy, err := New(map[string]string{"example.com": "192.0.2.10"})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(1232)
	opt.SetDo(true)
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 32,
		Address:       net.ParseIP("1.2.3.4").To4(),
	})
	request.Extra = append(request.Extra, opt)

	response, matched, err := policy.Resolve(request)
	if err != nil || !matched {
		t.Fatalf("Resolve() matched=%v error=%v", matched, err)
	}
	responseOPT := response.IsEdns0()
	if responseOPT == nil {
		t.Fatal("response is missing OPT record")
	}
	if responseOPT.UDPSize() != 1232 || !responseOPT.Do() {
		t.Fatalf("response EDNS metadata = size %d DO %v, want 1232/true", responseOPT.UDPSize(), responseOPT.Do())
	}
	for _, option := range responseOPT.Option {
		if _, ok := option.(*dns.EDNS0_SUBNET); ok {
			t.Fatal("response must not reflect request ECS option")
		}
	}
}

func TestNewRejectsInvalidMappings(t *testing.T) {
	tests := []struct {
		name    string
		entries map[string]string
		want    string
	}{
		{name: "empty domain", entries: map[string]string{"": "192.0.2.1"}, want: "domain"},
		{name: "whitespace domain", entries: map[string]string{"bad domain.example": "192.0.2.1"}, want: "domain"},
		{name: "wildcard domain", entries: map[string]string{"*.example.com": "192.0.2.1"}, want: "wildcard"},
		{name: "empty label", entries: map[string]string{"example..com": "192.0.2.1"}, want: "domain"},
		{name: "invalid address", entries: map[string]string{"example.com": "not-an-ip"}, want: "invalid IP"},
		{name: "IPv6 address", entries: map[string]string{"example.com": "2001:db8::1"}, want: "IPv4"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := New(test.entries)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("New() error = %v, want error containing %q", err, test.want)
			}
		})
	}
}

func TestNewRejectsDuplicateNormalizedDomains(t *testing.T) {
	_, err := New(map[string]string{
		"Example.com":  "192.0.2.1",
		"example.com.": "192.0.2.2",
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("New() error = %v, want duplicate normalized domain error", err)
	}
}

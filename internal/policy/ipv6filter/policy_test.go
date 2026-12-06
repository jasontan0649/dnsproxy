package ipv6filter

import (
	"context"
	"net"
	"os"
	"testing"

	"github.com/miekg/dns"
)

func TestNewAcceptsIPv4IPv6AndCNAMEBlockRules(t *testing.T) {
	policy, err := New(Rules{
		IPv4: []string{"198.51.100.0/24", "203.0.113.10"},
		IPv6: []string{"2001:db8:dead::/48", "2001:db8::1234"},
		CNAME: []DomainRule{
			{Domain: "blocked.example", Match: "suffix"},
			{Domain: "exact.example", Match: "exact"},
		},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	ipv4, ipv6, cname := policy.Counts()
	if ipv4 != 2 || ipv6 != 2 || cname != 2 {
		t.Fatalf("Counts() = %d/%d/%d, want 2/2/2", ipv4, ipv6, cname)
	}
}

func TestNewRejectsWrongAddressFamilyAndMalformedNetworks(t *testing.T) {
	tests := []struct {
		name  string
		rules Rules
	}{
		{name: "IPv6 in IPv4 list", rules: Rules{IPv4: []string{"2001:db8::/32"}}},
		{name: "IPv4 in IPv6 list", rules: Rules{IPv6: []string{"192.0.2.1"}}},
		{name: "malformed CIDR", rules: Rules{IPv4: []string{"192.0.2.0/99"}}},
		{name: "IPv4 mapped IPv6", rules: Rules{IPv6: []string{"::ffff:192.0.2.1"}}},
		{name: "duplicate normalized network", rules: Rules{IPv4: []string{"192.0.2.0/24", "192.0.2.99/24"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := New(test.rules); err == nil {
				t.Fatal("New() error = nil, want validation error")
			}
		})
	}
}

func TestNewRejectsInvalidCNAMERules(t *testing.T) {
	tests := []Rules{
		{CNAME: []DomainRule{{Domain: "bad domain.example", Match: "exact"}}},
		{CNAME: []DomainRule{{Domain: "*.blocked.example", Match: "suffix"}}},
		{CNAME: []DomainRule{{Domain: "blocked.example", Match: "contains"}}},
		{CNAME: []DomainRule{{Domain: "blocked.example", Match: "exact"}, {Domain: "BLOCKED.EXAMPLE.", Match: "exact"}}},
	}
	for index, rules := range tests {
		if _, err := New(rules); err == nil {
			t.Errorf("New() case %d error = nil, want validation error", index)
		}
	}
}

func TestApplyBlocksMatchingAAAAAddress(t *testing.T) {
	policy, err := New(Rules{IPv6: []string{"2001:db8:dead::/48"}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("host.example.", dns.TypeAAAA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Answer = []dns.RR{
		&dns.AAAA{Hdr: dns.RR_Header{Name: "host.example.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8:dead::10")},
	}
	response.Ns = []dns.RR{
		&dns.SOA{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Ns: "ns.example.", Mbox: "hostmaster.example.", Minttl: 60},
	}
	response.Extra = []dns.RR{
		&dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232}},
		&dns.AAAA{Hdr: dns.RR_Header{Name: "glue.example.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8:dead::20")},
	}

	filtered, err := policy.Apply(context.Background(), request, response, nil)
	if err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if len(filtered.Answer) != 0 {
		t.Fatalf("filtered answers = %v, want empty", filtered.Answer)
	}
	if len(filtered.Ns) != 1 || filtered.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("authority section = %v, want preserved SOA", filtered.Ns)
	}
	if len(filtered.Extra) != 1 || filtered.Extra[0].Header().Rrtype != dns.TypeOPT {
		t.Fatalf("additional section = %v, want OPT only", filtered.Extra)
	}
	if len(response.Answer) != 1 {
		t.Fatal("Apply() modified the original upstream response")
	}
}

func TestApplyLeavesAllowedAAAAResponseUnchanged(t *testing.T) {
	policy, err := New(Rules{IPv6: []string{"2001:db8:dead::/48"}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("host.example.", dns.TypeAAAA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Answer = []dns.RR{
		&dns.AAAA{Hdr: dns.RR_Header{Name: "host.example.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8:1::10")},
	}

	filtered, err := policy.Apply(context.Background(), request, response, nil)
	if err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if len(filtered.Answer) != 1 {
		t.Fatalf("filtered answers = %d, want 1", len(filtered.Answer))
	}
}

func TestApplyBlocksCNAMEExactAndSuffixTargets(t *testing.T) {
	policy, err := New(Rules{CNAME: []DomainRule{{Domain: "blocked.example", Match: "suffix"}}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	for _, target := range []string{"blocked.example.", "alias.blocked.example."} {
		request := new(dns.Msg)
		request.SetQuestion("host.example.", dns.TypeAAAA)
		response := new(dns.Msg)
		response.SetReply(request)
		response.Answer = []dns.RR{
			&dns.CNAME{Hdr: dns.RR_Header{Name: "host.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: target},
			&dns.AAAA{Hdr: dns.RR_Header{Name: target, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::10")},
		}
		filtered, err := policy.Apply(context.Background(), request, response, nil)
		if err != nil {
			t.Fatalf("Apply(%q) error = %v", target, err)
		}
		if len(filtered.Answer) != 0 {
			t.Errorf("Apply(%q) answers = %v, want empty", target, filtered.Answer)
		}
	}
}

func TestCNAMESuffixMatchingIsLabelAware(t *testing.T) {
	policy, err := New(Rules{CNAME: []DomainRule{{Domain: "blocked.example", Match: "suffix"}}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if !policy.cnameTargetIsBlocked("child.blocked.example.") {
		t.Fatal("child of blocked suffix should match")
	}
	if policy.cnameTargetIsBlocked("notblocked.example.") {
		t.Fatal("similar but unrelated name must not match suffix")
	}
}

func TestCNAMEExactRuleDoesNotMatchSubdomains(t *testing.T) {
	policy, err := New(Rules{CNAME: []DomainRule{{Domain: "blocked.example", Match: "exact"}}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if !policy.cnameTargetIsBlocked("blocked.example.") {
		t.Fatal("exact target should match")
	}
	if policy.cnameTargetIsBlocked("child.blocked.example.") {
		t.Fatal("exact rule must not match a subdomain")
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	path := t.TempDir() + "/ipv6_block.json"
	if err := os.WriteFile(path, []byte(`{"ipv4":[],"ipv6":[],"cname":[],"unknown":true}`), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load() error = nil, want unknown-field error")
	}
}

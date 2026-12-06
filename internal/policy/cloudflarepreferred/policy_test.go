package cloudflarepreferred

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

func newTestPolicy(t *testing.T, allDomains bool, candidates, ranges, domains []string) *Policy {
	t.Helper()
	policy, err := New(allDomains, candidates, ranges, domains)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return policy
}

func TestApplyReplacesOnlyCloudflareARecordsAndPreservesTTLAndOtherRecords(t *testing.T) {
	policy := newTestPolicy(t, true,
		[]string{"192.0.2.10", "192.0.2.11"},
		[]string{"192.0.2.0/24"}, nil,
	)
	preferred, ok := policy.preferredIP("www.example.com")
	if !ok {
		t.Fatal("preferredIP() returned no candidate")
	}

	request := new(dns.Msg)
	request.SetQuestion("www.example.com.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Answer = []dns.RR{
		aRecord("www.example.com.", "192.0.2.100", 60),
		aRecord("www.example.com.", "192.0.2.101", 30),
		aRecord("www.example.com.", "198.51.100.20", 45),
		aaaaRecord("www.example.com.", "2001:db8::20", 90),
		cnameRecord("alias.example.com.", "target.example.net.", 120),
	}
	response.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 600}, Ns: "ns1.example.com."}}
	response.Extra = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "glue.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("192.0.2.200").To4()}}

	processed, err := policy.Apply(context.Background(), request, response, nil)
	if err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if len(processed.Answer) != 4 {
		t.Fatalf("answer count = %d, want 4 after deduplicating two Cloudflare answers", len(processed.Answer))
	}

	var preferredRecord *dns.A
	var nonCloudflareFound, aaaaFound, cnameFound bool
	for _, record := range processed.Answer {
		switch value := record.(type) {
		case *dns.A:
			address, _ := netip.AddrFromSlice(value.A)
			if address == preferred {
				preferredRecord = value
			} else if address.String() == "198.51.100.20" {
				nonCloudflareFound = true
			}
		case *dns.AAAA:
			aaaaFound = true
		case *dns.CNAME:
			cnameFound = true
		}
	}
	if preferredRecord == nil {
		t.Fatalf("preferred A record %s not found in %v", preferred, processed.Answer)
	}
	if preferredRecord.Hdr.Ttl != 30 {
		t.Fatalf("deduplicated preferred TTL = %d, want minimum original TTL 30", preferredRecord.Hdr.Ttl)
	}
	if !nonCloudflareFound || !aaaaFound || !cnameFound {
		t.Fatalf("unrelated answer records were not preserved: %v", processed.Answer)
	}
	if len(processed.Ns) != 1 || len(processed.Extra) != 1 {
		t.Fatalf("authority/additional records changed: Ns=%v Extra=%v", processed.Ns, processed.Extra)
	}
	if len(response.Answer) != 5 {
		t.Fatalf("original response was mutated: answers=%d, want 5", len(response.Answer))
	}
}

func TestApplyDoesNotManufactureAAnswers(t *testing.T) {
	policy := newTestPolicy(t, true, []string{"192.0.2.10"}, []string{"192.0.2.0/24"}, nil)
	request := new(dns.Msg)
	request.SetQuestion("empty.example.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Answer = []dns.RR{cnameRecord("empty.example.", "target.example.", 60)}

	processed, err := policy.Apply(context.Background(), request, response, nil)
	if err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if len(processed.Answer) != 1 || processed.Answer[0].Header().Rrtype != dns.TypeCNAME {
		t.Fatalf("response changed or A record was manufactured: %v", processed.Answer)
	}
}

func TestApplyOnlyReplacesARecordsForAllowedDomains(t *testing.T) {
	policy := newTestPolicy(t, false, []string{"192.0.2.10"}, []string{"192.0.2.0/24"}, []string{"allowed.example"})

	for _, test := range []struct {
		name string
		want bool
	}{
		{name: "allowlisted exact domain", want: true},
		{name: "subdomain is not implicitly allowlisted", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := "allowed.example."
			if !test.want {
				host = "www.allowed.example."
			}
			request := new(dns.Msg)
			request.SetQuestion(host, dns.TypeA)
			response := new(dns.Msg)
			response.SetReply(request)
			response.Answer = []dns.RR{aRecord(host, "192.0.2.100", 60)}

			processed, err := policy.Apply(context.Background(), request, response, nil)
			if err != nil {
				t.Fatalf("Apply() error = %v", err)
			}
			got := processed.Answer[0].(*dns.A).A.String() != "192.0.2.100"
			if got != test.want {
				t.Fatalf("replacement = %v, want %v (answer %v)", got, test.want, processed.Answer)
			}
		})
	}
}

func TestApplyAllDomainsMode(t *testing.T) {
	policy := newTestPolicy(t, true, []string{"192.0.2.10"}, []string{"192.0.2.0/24"}, nil)
	request := new(dns.Msg)
	request.SetQuestion("not-listed.example.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Answer = []dns.RR{aRecord("not-listed.example.", "192.0.2.100", 60)}

	processed, err := policy.Apply(context.Background(), request, response, nil)
	if err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if processed.Answer[0].(*dns.A).A.String() == "192.0.2.100" {
		t.Fatal("all-domain mode did not replace the eligible Cloudflare A record")
	}
}

func TestApplyLeavesNonAQueriesAndNonSuccessResponsesUnchanged(t *testing.T) {
	policy := newTestPolicy(t, true, []string{"192.0.2.10"}, []string{"192.0.2.0/24"}, nil)

	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeAAAA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Answer = []dns.RR{aaaaRecord("example.com.", "2001:db8::1", 60)}
	processed, err := policy.Apply(context.Background(), request, response, nil)
	if err != nil || len(processed.Answer) != 1 || processed.Answer[0].Header().Rrtype != dns.TypeAAAA {
		t.Fatalf("AAAA response changed: response=%v error=%v", processed, err)
	}

	requestA := new(dns.Msg)
	requestA.SetQuestion("example.com.", dns.TypeA)
	responseNX := new(dns.Msg)
	responseNX.SetRcode(requestA, dns.RcodeNameError)
	processed, err = policy.Apply(context.Background(), requestA, responseNX, nil)
	if err != nil || processed.Rcode != dns.RcodeNameError || len(processed.Answer) != 0 {
		t.Fatalf("non-success response changed: response=%v error=%v", processed, err)
	}
}

func TestRendezvousHashIsStableAndIndependentOfCandidateOrder(t *testing.T) {
	first := newTestPolicy(t, true,
		[]string{"192.0.2.10", "192.0.2.11", "192.0.2.12"},
		[]string{"192.0.2.0/24"}, nil,
	)
	second := newTestPolicy(t, true,
		[]string{"192.0.2.12", "192.0.2.10", "192.0.2.11"},
		[]string{"192.0.2.0/24"}, nil,
	)

	for _, host := range []string{"google.com", "example.com", "cloudflare.com", "one.example", "two.example"} {
		one, okOne := first.preferredIP(host)
		two, okTwo := second.preferredIP(host)
		if !okOne || !okTwo || one != two {
			t.Fatalf("rendezvous selection for %q differs: %s vs %s", host, one, two)
		}
	}
}

func TestRendezvousHashDistributesHostsAcrossCandidates(t *testing.T) {
	policy := newTestPolicy(t, true,
		[]string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"},
		[]string{"192.0.2.0/24"}, nil,
	)
	seen := make(map[netip.Addr]struct{})
	for index := 0; index < 500; index++ {
		address, ok := policy.preferredIP(fmt.Sprintf("host-%d.example", index))
		if !ok {
			t.Fatal("preferredIP() returned no candidate")
		}
		seen[address] = struct{}{}
	}
	if len(seen) < 3 {
		t.Fatalf("500 hostnames distributed across only %d candidates; want at least 3", len(seen))
	}
}

func TestNewValidatesCandidatesRangesAndDomains(t *testing.T) {
	tests := []struct {
		name       string
		candidates []string
		ranges     []string
		domains    []string
	}{
		{name: "invalid IP", candidates: []string{"not-an-ip"}, ranges: []string{"192.0.2.0/24"}},
		{name: "IPv6 candidate", candidates: []string{"2001:db8::1"}, ranges: []string{"192.0.2.0/24"}},
		{name: "candidate outside Cloudflare ranges", candidates: []string{"198.51.100.10"}, ranges: []string{"192.0.2.0/24"}},
		{name: "IPv6 range", candidates: []string{"192.0.2.10"}, ranges: []string{"2001:db8::/32"}},
		{name: "invalid range", candidates: []string{"192.0.2.10"}, ranges: []string{"not-a-cidr"}},
		{name: "no ranges", candidates: []string{"192.0.2.10"}},
		{name: "invalid domain", candidates: []string{"192.0.2.10"}, ranges: []string{"192.0.2.0/24"}, domains: []string{"bad domain.example"}},
		{name: "duplicate domain", candidates: []string{"192.0.2.10"}, ranges: []string{"192.0.2.0/24"}, domains: []string{"example.com", "EXAMPLE.COM."}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := New(false, test.candidates, test.ranges, test.domains); err == nil {
				t.Fatal("New() error = nil, want validation error")
			}
		})
	}
}

func TestNewDeduplicatesCandidateAddresses(t *testing.T) {
	policy := newTestPolicy(t, true,
		[]string{"192.0.2.10", "192.0.2.10", "192.0.2.11"},
		[]string{"192.0.2.0/24"}, nil,
	)
	if got := policy.CandidateCount(); got != 2 {
		t.Fatalf("CandidateCount() = %d, want 2 unique candidates", got)
	}
}

func TestEmptyCandidatePoolIsSafeNoOp(t *testing.T) {
	policy := newTestPolicy(t, true, nil, []string{"192.0.2.0/24"}, nil)
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Answer = []dns.RR{aRecord("example.com.", "192.0.2.100", 60)}

	processed, err := policy.Apply(context.Background(), request, response, nil)
	if err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if processed.Answer[0].(*dns.A).A.String() != "192.0.2.100" {
		t.Fatalf("empty candidate pool changed response: %v", processed.Answer)
	}
}

func TestApplySupportingAUsesSameSelection(t *testing.T) {
	policy := newTestPolicy(t, true, []string{"192.0.2.10", "192.0.2.11"}, []string{"192.0.2.0/24"}, nil)
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Answer = []dns.RR{aRecord("example.com.", "192.0.2.99", 80)}

	preferred, _ := policy.preferredIP("example.com")
	processed, err := policy.ApplySupportingA(context.Background(), request, response)
	if err != nil {
		t.Fatalf("ApplySupportingA() error = %v", err)
	}
	got, _ := netip.AddrFromSlice(processed.Answer[0].(*dns.A).A)
	if got != preferred {
		t.Fatalf("supporting A selected %s, normal A selection is %s", got, preferred)
	}
}

func aRecord(name, address string, ttl uint32) *dns.A {
	return &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP(address).To4()}
}

func aaaaRecord(name, address string, ttl uint32) *dns.AAAA {
	return &dns.AAAA{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl}, AAAA: net.ParseIP(address)}
}

func cnameRecord(name, target string, ttl uint32) *dns.CNAME {
	return &dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl}, Target: target}
}

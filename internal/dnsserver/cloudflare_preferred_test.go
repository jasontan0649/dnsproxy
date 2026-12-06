package dnsserver

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"

	cloudflarepreferred "github.com/jasontan0649/dnsproxy/internal/policy/cloudflarepreferred"
	ipv6filter "github.com/jasontan0649/dnsproxy/internal/policy/ipv6filter"
	"github.com/miekg/dns"
)

func TestCloudflarePreferredPolicyAlsoTransformsInternalSupportingA(t *testing.T) {
	preferred, err := cloudflarepreferred.New(
		true,
		[]string{"192.0.2.10"},
		[]string{"192.0.2.0/24"},
		nil,
	)
	if err != nil {
		t.Fatalf("cloudflarepreferred.New() error = %v", err)
	}
	filter, err := ipv6filter.New(ipv6filter.Rules{IPv4: []string{"192.0.2.10/32"}})
	if err != nil {
		t.Fatalf("ipv6filter.New() error = %v", err)
	}

	upstreamCalls := 0
	upstream := resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
		upstreamCalls++
		response := new(dns.Msg)
		response.SetReply(query)
		if query.Question[0].Qtype == dns.TypeAAAA {
			response.Answer = []dns.RR{&dns.AAAA{
				Hdr:  dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.ParseIP("2001:db8::10"),
			}}
		} else {
			response.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.99").To4(),
			}}
		}
		return response, nil
	})

	engine, err := NewEngineWithPipeline(
		upstream,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		nil,
		[]ResponseProcessor{preferred, filter},
	)
	if err != nil {
		t.Fatalf("NewEngineWithPipeline() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeAAAA)
	response := engine.Process(context.Background(), request)
	if response.Rcode != dns.RcodeSuccess {
		t.Fatalf("response RCODE = %s, want NOERROR", dns.RcodeToString[response.Rcode])
	}
	if len(response.Answer) != 0 {
		t.Fatalf("AAAA response answers = %v, want empty because transformed supporting A address is blocked", response.Answer)
	}
	if upstreamCalls != 2 {
		t.Fatalf("upstream calls = %d, want AAAA plus one internal supporting A lookup", upstreamCalls)
	}
}

package dnsserver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"

	ecspolicy "github.com/jasontan0649/dnsproxy/internal/policy/ecs"
	ednspolicy "github.com/jasontan0649/dnsproxy/internal/policy/edns"
	ipv6filter "github.com/jasontan0649/dnsproxy/internal/policy/ipv6filter"
	overridepolicy "github.com/jasontan0649/dnsproxy/internal/policy/override"
	"github.com/miekg/dns"
)

type resolverFunc func(context.Context, *dns.Msg) (*dns.Msg, error)

func (f resolverFunc) Exchange(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
	return f(ctx, query)
}

func newTestEngine(t *testing.T, upstream resolverFunc) *Engine {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	engine, err := NewEngine(upstream, logger)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}
	return engine
}

func TestEngineForwardsAAndAAAAQueries(t *testing.T) {
	for _, test := range []struct {
		name  string
		qtype uint16
		want  string
	}{
		{name: "A", qtype: dns.TypeA, want: "192.0.2.10"},
		{name: "AAAA", qtype: dns.TypeAAAA, want: "2001:db8::10"},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			engine := newTestEngine(t, func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
				calls++
				if len(query.Question) != 1 || query.Question[0].Qtype != test.qtype {
					t.Fatalf("upstream query = %+v, want qtype %d", query.Question, test.qtype)
				}
				response := new(dns.Msg)
				response.SetReply(query)
				if test.qtype == dns.TypeA {
					response.Answer = append(response.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP(test.want).To4(),
					})
				} else {
					response.Answer = append(response.Answer, &dns.AAAA{
						Hdr:  dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
						AAAA: net.ParseIP(test.want),
					})
				}
				return response, nil
			})

			request := new(dns.Msg)
			request.SetQuestion("example.com.", test.qtype)
			response := engine.Process(context.Background(), request)
			if response.Rcode != dns.RcodeSuccess {
				t.Fatalf("response Rcode = %d, want NOERROR", response.Rcode)
			}
			if len(response.Answer) != 1 || response.Answer[0].Header().Rrtype != test.qtype {
				t.Fatalf("response answers = %v, want one type %d answer", response.Answer, test.qtype)
			}
			if calls != 1 {
				t.Fatalf("upstream calls = %d, want 1", calls)
			}
		})
	}
}

func TestEngineRejectsUnsupportedQueryTypeWithoutUpstreamCall(t *testing.T) {
	engine := newTestEngine(t, func(context.Context, *dns.Msg) (*dns.Msg, error) {
		t.Fatal("upstream should not be called for unsupported query types")
		return nil, nil
	})
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeMX)

	response := engine.Process(context.Background(), request)
	if response.Rcode != dns.RcodeNotImplemented {
		t.Fatalf("response Rcode = %d, want NOTIMP", response.Rcode)
	}
}

func TestEngineReturnsFormatErrorForMalformedQuestions(t *testing.T) {
	engine := newTestEngine(t, func(context.Context, *dns.Msg) (*dns.Msg, error) {
		t.Fatal("upstream should not be called for malformed questions")
		return nil, nil
	})

	tests := map[string]*dns.Msg{
		"no question": {MsgHdr: dns.MsgHdr{Id: 1}},
		"multiple questions": {
			MsgHdr:   dns.MsgHdr{Id: 2},
			Question: []dns.Question{{Name: "one.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, {Name: "two.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}},
		},
		"invalid overlength label": {
			MsgHdr:   dns.MsgHdr{Id: 3},
			Question: []dns.Question{{Name: strings.Repeat("a", 64) + ".example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}},
		},
		"relative name": {
			MsgHdr:   dns.MsgHdr{Id: 4},
			Question: []dns.Question{{Name: "example", Qtype: dns.TypeA, Qclass: dns.ClassINET}},
		},
	}

	for name, request := range tests {
		t.Run(name, func(t *testing.T) {
			response := engine.Process(context.Background(), request)
			if response.Rcode != dns.RcodeFormatError {
				t.Fatalf("response Rcode = %d, want FORMERR", response.Rcode)
			}
		})
	}
}

func TestEngineReturnsNotImplementedForUnsupportedOpcodeOrClass(t *testing.T) {
	engine := newTestEngine(t, func(context.Context, *dns.Msg) (*dns.Msg, error) {
		t.Fatal("upstream should not be called for unsupported opcode/class")
		return nil, nil
	})

	opcodeRequest := new(dns.Msg)
	opcodeRequest.SetQuestion("example.com.", dns.TypeA)
	opcodeRequest.Opcode = dns.OpcodeStatus
	if got := engine.Process(context.Background(), opcodeRequest).Rcode; got != dns.RcodeNotImplemented {
		t.Fatalf("opcode response Rcode = %d, want NOTIMP", got)
	}

	classRequest := new(dns.Msg)
	classRequest.Question = []dns.Question{{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassCHAOS}}
	if got := engine.Process(context.Background(), classRequest).Rcode; got != dns.RcodeNotImplemented {
		t.Fatalf("class response Rcode = %d, want NOTIMP", got)
	}
}

func TestEngineReturnsServerFailureOnUpstreamFailure(t *testing.T) {
	engine := newTestEngine(t, func(context.Context, *dns.Msg) (*dns.Msg, error) {
		return nil, errors.New("upstream unavailable")
	})
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)

	response := engine.Process(context.Background(), request)
	if response.Rcode != dns.RcodeServerFailure {
		t.Fatalf("response Rcode = %d, want SERVFAIL", response.Rcode)
	}
}

func TestEngineReturnsServerFailureOnMismatchedUpstreamResponse(t *testing.T) {
	engine := newTestEngine(t, func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
		response := new(dns.Msg)
		response.SetReply(query)
		response.Id++
		return response, nil
	})
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeAAAA)

	response := engine.Process(context.Background(), request)
	if response.Rcode != dns.RcodeServerFailure {
		t.Fatalf("response Rcode = %d, want SERVFAIL", response.Rcode)
	}
}

func TestEngineHandlesNilRequest(t *testing.T) {
	engine := newTestEngine(t, func(context.Context, *dns.Msg) (*dns.Msg, error) {
		t.Fatal("upstream should not be called")
		return nil, nil
	})
	response := engine.Process(context.Background(), nil)
	if response == nil || !response.Response || response.Rcode != dns.RcodeFormatError {
		t.Fatalf("nil request response = %#v, want FORMERR response", response)
	}
}

type requestPolicyFunc func(*dns.Msg, netip.Addr) error

func (f requestPolicyFunc) Apply(request *dns.Msg, clientIP netip.Addr) error {
	return f(request, clientIP)
}

func TestEngineAppliesRequestPolicyToUpstreamCopy(t *testing.T) {
	clientIP := netip.MustParseAddr("198.51.100.123")
	original := new(dns.Msg)
	original.SetQuestion("example.com.", dns.TypeA)

	policyCalls := 0
	upstreamCalls := 0
	policy := requestPolicyFunc(func(request *dns.Msg, gotIP netip.Addr) error {
		policyCalls++
		if gotIP != clientIP {
			t.Fatalf("policy client IP = %s, want %s", gotIP, clientIP)
		}
		request.RecursionDesired = false
		return nil
	})
	engine, err := NewEngine(resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
		upstreamCalls++
		if query.RecursionDesired {
			t.Fatal("upstream query was not modified by request policy")
		}
		response := new(dns.Msg)
		response.SetReply(query)
		return response, nil
	}), slog.New(slog.NewTextHandler(io.Discard, nil)), policy)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}

	response := engine.ProcessFromClient(context.Background(), original, clientIP)
	if response.Rcode != dns.RcodeSuccess {
		t.Fatalf("response Rcode = %d, want NOERROR", response.Rcode)
	}
	if policyCalls != 1 || upstreamCalls != 1 {
		t.Fatalf("policy/upstream calls = %d/%d, want 1/1", policyCalls, upstreamCalls)
	}
	if !original.RecursionDesired {
		t.Fatal("request policy modified the caller's original DNS message")
	}
}

func TestEngineReturnsServerFailureWhenRequestPolicyFails(t *testing.T) {
	policy := requestPolicyFunc(func(*dns.Msg, netip.Addr) error {
		return errors.New("policy configuration failure")
	})
	engine, err := NewEngine(resolverFunc(func(context.Context, *dns.Msg) (*dns.Msg, error) {
		t.Fatal("upstream should not be called when request policy fails")
		return nil, nil
	}), slog.New(slog.NewTextHandler(io.Discard, nil)), policy)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	response := engine.ProcessFromClient(context.Background(), request, netip.MustParseAddr("198.51.100.1"))
	if response.Rcode != dns.RcodeServerFailure {
		t.Fatalf("response Rcode = %d, want SERVFAIL", response.Rcode)
	}
}

func TestClientIPFromRemoteAddr(t *testing.T) {
	for _, test := range []struct {
		name string
		addr net.Addr
		want string
	}{
		{name: "IPv4 UDP", addr: &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 53000}, want: "198.51.100.10"},
		{name: "IPv6 TCP", addr: &net.TCPAddr{IP: net.ParseIP("2001:db8::10"), Port: 53000}, want: "2001:db8::10"},
		{name: "nil", addr: nil, want: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := clientIPFromRemoteAddr(test.addr)
			if test.want == "" {
				if got.IsValid() {
					t.Fatalf("clientIPFromRemoteAddr() = %q, want invalid address", got)
				}
				return
			}
			if got.String() != test.want {
				t.Fatalf("clientIPFromRemoteAddr() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestEngineInjectsStaticECSIntoUpstreamQueryForMappedDomain(t *testing.T) {
	policy, err := ecspolicy.NewPolicy(
		"",
		map[string]ecspolicy.Profile{
			"TM-Unifi": {ECSIP: "159.1.1.1", SourceScope: 0},
		},
		map[string]ecspolicy.OptimizationProfile{
			"TM-Unifi-Optimized": {ECSProfile: "TM-Unifi", IPv4Prefix: 32, IPv6Prefix: 128},
		},
		[]ecspolicy.DomainRule{{
			Domain: "txrjy.com", Match: "suffix", Profile: "TM-Unifi-Optimized", ProfileType: "ecs_optimized_profile",
		}},
	)
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}

	clientIP := netip.MustParseAddr("198.51.100.123")
	upstreamCalls := 0
	engine, err := NewEngine(resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
		upstreamCalls++
		opt := query.IsEdns0()
		if opt == nil {
			t.Fatal("upstream query has no EDNS OPT record")
		}
		var subnet *dns.EDNS0_SUBNET
		for _, option := range opt.Option {
			if candidate, ok := option.(*dns.EDNS0_SUBNET); ok {
				subnet = candidate
			}
		}
		if subnet == nil {
			t.Fatal("upstream query has no ECS option for explicitly mapped domain")
		}
		if subnet.Family != 1 || subnet.SourceNetmask != 32 || subnet.SourceScope != 0 {
			t.Fatalf("ECS fields = family %d, source %d, scope %d; want 1, 32, 0", subnet.Family, subnet.SourceNetmask, subnet.SourceScope)
		}
		if !subnet.Address.Equal(net.ParseIP("159.1.1.1").To4()) {
			t.Fatalf("ECS address = %v, want 159.1.1.1", subnet.Address)
		}
		response := new(dns.Msg)
		response.SetReply(query)
		return response, nil
	}), slog.New(slog.NewTextHandler(io.Discard, nil)), policy)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("www.txrjy.com.", dns.TypeA)
	response := engine.ProcessFromClient(context.Background(), request, clientIP)
	if response.Rcode != dns.RcodeSuccess {
		t.Fatalf("response Rcode = %d, want NOERROR", response.Rcode)
	}
	if upstreamCalls != 1 {
		t.Fatalf("upstream calls = %d, want 1", upstreamCalls)
	}
	if request.IsEdns0() != nil {
		t.Fatal("ECS policy unexpectedly modified the original client request")
	}
}

func TestEngineLogsActualForwardedStaticECSInRequestMode(t *testing.T) {
	var logOutput bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logOutput, &slog.HandlerOptions{Level: slog.LevelDebug}))

	ecsPolicy, err := ecspolicy.NewPolicyWithOptions(
		"",
		map[string]ecspolicy.Profile{
			"TM-Unifi": {ECSIP: "159.1.1.1", SourceScope: 0},
		},
		nil,
		[]ecspolicy.DomainRule{{
			Domain: "google.com", Match: "exact", Profile: "TM-Unifi", ProfileType: "ecs_profile",
		}},
		ecspolicy.PolicyOptions{
			ClientSubnetMode:   ecspolicy.ModeRequest,
			TrustedClientCIDRs: []string{"127.0.0.1/32"},
		},
	)
	if err != nil {
		t.Fatalf("NewPolicyWithOptions() error = %v", err)
	}
	ednsPolicy, err := ednspolicy.NewPolicy(true, 1232, false)
	if err != nil {
		t.Fatalf("New EDNS policy: %v", err)
	}

	engine, err := NewEngine(resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
		opt := query.IsEdns0()
		if opt == nil || opt.UDPSize() != 1232 {
			t.Fatalf("upstream EDNS OPT = %#v, want UDP size 1232", opt)
		}
		var found bool
		for _, option := range opt.Option {
			if subnet, ok := option.(*dns.EDNS0_SUBNET); ok {
				found = true
				if subnet.Family != 1 || subnet.SourceNetmask != 32 || subnet.Address.String() != "159.1.1.1" {
					t.Fatalf("upstream ECS = %s/%d family %d, want 159.1.1.1/32 family 1", subnet.Address, subnet.SourceNetmask, subnet.Family)
				}
			}
		}
		if !found {
			t.Fatal("upstream request has no static ECS option for the mapped domain")
		}
		response := new(dns.Msg)
		response.SetReply(query)
		return response, nil
	}), logger, ednsPolicy, ecsPolicy)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("google.com.", dns.TypeA)
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 32,
		SourceScope:   0,
		Address:       net.ParseIP("1.2.3.4").To4(),
	})
	request.Extra = append(request.Extra, opt)

	response := engine.ProcessFromClient(context.Background(), request, netip.MustParseAddr("127.0.0.1"))
	if response.Rcode != dns.RcodeSuccess {
		t.Fatalf("response Rcode = %d, want NOERROR", response.Rcode)
	}
	if !strings.Contains(logOutput.String(), "subnet=159.1.1.1") {
		t.Fatalf("debug logs do not show the mapped static ECS subnet: %s", logOutput.String())
	}
}

func TestEngineDoesNotCreateECSOPTForUnmappedPeerDomain(t *testing.T) {
	ecsPolicy, err := ecspolicy.NewPolicyWithOptions(
		"", nil, nil, nil,
		ecspolicy.PolicyOptions{ClientSubnetMode: ecspolicy.ModePeer},
	)
	if err != nil {
		t.Fatalf("NewPolicyWithOptions() error = %v", err)
	}

	engine, err := NewEngine(resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
		if opt := query.IsEdns0(); opt != nil {
			t.Fatalf("unmapped domain unexpectedly received an EDNS OPT record: %#v", opt)
		}
		response := new(dns.Msg)
		response.SetReply(query)
		return response, nil
	}), slog.New(slog.NewTextHandler(io.Discard, nil)), ecsPolicy)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	response := engine.ProcessFromClient(context.Background(), request, netip.MustParseAddr("8.8.8.8"))
	if response.Rcode != dns.RcodeSuccess {
		t.Fatalf("response Rcode = %d, want NOERROR", response.Rcode)
	}
}

func TestEngineStripsClientECSForUnmappedDomainInRequestMode(t *testing.T) {
	ecsPolicy, err := ecspolicy.NewPolicyWithOptions(
		"", nil, nil, nil,
		ecspolicy.PolicyOptions{
			ClientSubnetMode:   ecspolicy.ModeRequest,
			TrustedClientCIDRs: []string{"127.0.0.1/32"},
		},
	)
	if err != nil {
		t.Fatalf("NewPolicyWithOptions() error = %v", err)
	}
	ednsPolicy, err := ednspolicy.NewPolicy(true, 1232, false)
	if err != nil {
		t.Fatalf("New EDNS policy: %v", err)
	}

	engine, err := NewEngine(resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
		opt := query.IsEdns0()
		if opt == nil || opt.UDPSize() != 1232 {
			t.Fatalf("upstream EDNS OPT = %#v, want UDP size 1232", opt)
		}
		for _, option := range opt.Option {
			if subnet, ok := option.(*dns.EDNS0_SUBNET); ok {
				t.Fatalf("unmapped domain unexpectedly forwarded ECS %s/%d", subnet.Address, subnet.SourceNetmask)
			}
		}
		response := new(dns.Msg)
		response.SetReply(query)
		return response, nil
	}), slog.New(slog.NewTextHandler(io.Discard, nil)), ednsPolicy, ecsPolicy)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("unmapped.example.", dns.TypeA)
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 32,
		SourceScope:   0,
		Address:       net.ParseIP("1.2.3.4").To4(),
	})
	request.Extra = append(request.Extra, opt)

	response := engine.ProcessFromClient(context.Background(), request, netip.MustParseAddr("127.0.0.1"))
	if response.Rcode != dns.RcodeSuccess {
		t.Fatalf("response Rcode = %d, want NOERROR", response.Rcode)
	}
}

func TestEngineDomainOverrideAnswersAWithoutUpstream(t *testing.T) {
	override, err := overridepolicy.New(map[string]string{
		"example.com": "192.0.2.10",
	})
	if err != nil {
		t.Fatalf("overridepolicy.New() error = %v", err)
	}
	upstreamCalls := 0
	engine, err := NewEngineWithPolicies(
		resolverFunc(func(context.Context, *dns.Msg) (*dns.Msg, error) {
			upstreamCalls++
			return nil, errors.New("upstream must not be called for an override")
		}),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		[]ResponsePolicy{override},
	)
	if err != nil {
		t.Fatalf("NewEngineWithPolicies() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("EXAMPLE.com.", dns.TypeA)
	request.Id = 4321
	response := engine.Process(context.Background(), request)
	if response.Rcode != dns.RcodeSuccess || response.Id != request.Id {
		t.Fatalf("override response = ID %d RCODE %s, want ID %d NOERROR", response.Id, dns.RcodeToString[response.Rcode], request.Id)
	}
	if len(response.Answer) != 1 {
		t.Fatalf("answer count = %d, want 1", len(response.Answer))
	}
	answer, ok := response.Answer[0].(*dns.A)
	if !ok || !answer.A.Equal(net.ParseIP("192.0.2.10")) {
		t.Fatalf("override answer = %#v, want A 192.0.2.10", response.Answer[0])
	}
	if upstreamCalls != 0 {
		t.Fatalf("upstream calls = %d, want 0", upstreamCalls)
	}
}

func TestEngineAAAAQueryDoesNotUseARecordOverride(t *testing.T) {
	override, err := overridepolicy.New(map[string]string{
		"example.com": "192.0.2.10",
	})
	if err != nil {
		t.Fatalf("overridepolicy.New() error = %v", err)
	}
	upstreamCalls := 0
	engine, err := NewEngineWithPolicies(
		resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
			upstreamCalls++
			if query.Question[0].Qtype != dns.TypeAAAA {
				t.Fatalf("upstream qtype = %d, want AAAA", query.Question[0].Qtype)
			}
			response := new(dns.Msg)
			response.SetReply(query)
			response.Answer = append(response.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.ParseIP("2001:db8::10"),
			})
			return response, nil
		}),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		[]ResponsePolicy{override},
	)
	if err != nil {
		t.Fatalf("NewEngineWithPolicies() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeAAAA)
	response := engine.Process(context.Background(), request)
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 1 {
		t.Fatalf("AAAA response RCODE=%s answers=%d, want NOERROR/1", dns.RcodeToString[response.Rcode], len(response.Answer))
	}
	if _, ok := response.Answer[0].(*dns.AAAA); !ok {
		t.Fatalf("AAAA query returned answer type %T, want *dns.AAAA", response.Answer[0])
	}
	if upstreamCalls != 1 {
		t.Fatalf("upstream calls = %d, want 1", upstreamCalls)
	}
}

func TestEngineIPv6FilterBlocksBlockedAAAAAddress(t *testing.T) {
	filter, err := ipv6filter.New(ipv6filter.Rules{IPv6: []string{"2001:db8:dead::/48"}})
	if err != nil {
		t.Fatalf("New IPv6 policy: %v", err)
	}
	upstreamCalls := 0
	engine, err := NewEngineWithPipeline(
		resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
			upstreamCalls++
			response := new(dns.Msg)
			response.SetReply(query)
			response.Answer = []dns.RR{
				&dns.AAAA{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8:dead::10")},
			}
			return response, nil
		}),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		nil,
		[]ResponseProcessor{filter},
	)
	if err != nil {
		t.Fatalf("NewEngineWithPipeline() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("host.example.", dns.TypeAAAA)
	response := engine.Process(context.Background(), request)
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("filtered response = RCODE %s, answers %v; want NOERROR and empty answer", dns.RcodeToString[response.Rcode], response.Answer)
	}
	if upstreamCalls != 1 {
		t.Fatalf("upstream calls = %d, want 1 (IPv6 rule needs no supporting A lookup)", upstreamCalls)
	}
}

func TestEngineIPv6FilterUsesInternalSupportingALookupWithoutRecursion(t *testing.T) {
	filter, err := ipv6filter.New(ipv6filter.Rules{IPv4: []string{"198.51.100.0/24"}})
	if err != nil {
		t.Fatalf("New IPv6 policy: %v", err)
	}
	var qtypes []uint16
	requestPolicyCalls := 0
	requestPolicy := requestPolicyFunc(func(query *dns.Msg, _ netip.Addr) error {
		requestPolicyCalls++
		query.SetEdns0(1232, false)
		return nil
	})
	upstream := resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
		qtype := query.Question[0].Qtype
		qtypes = append(qtypes, qtype)
		if query.IsEdns0() == nil {
			t.Fatal("request policy EDNS settings were not reused for upstream lookup")
		}
		response := new(dns.Msg)
		response.SetReply(query)
		switch qtype {
		case dns.TypeAAAA:
			response.Answer = []dns.RR{
				&dns.AAAA{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::10")},
			}
		case dns.TypeA:
			response.Answer = []dns.RR{
				&dns.A{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("198.51.100.8").To4()},
			}
		default:
			t.Fatalf("unexpected upstream query type %d", qtype)
		}
		return response, nil
	})
	engine, err := NewEngineWithPipeline(
		upstream,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		nil,
		[]ResponseProcessor{filter},
		requestPolicy,
	)
	if err != nil {
		t.Fatalf("NewEngineWithPipeline() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("host.example.", dns.TypeAAAA)
	response := engine.Process(context.Background(), request)
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("filtered response = RCODE %s, answers %v; want NOERROR and empty answer", dns.RcodeToString[response.Rcode], response.Answer)
	}
	if len(qtypes) != 2 || qtypes[0] != dns.TypeAAAA || qtypes[1] != dns.TypeA {
		t.Fatalf("upstream qtypes = %v, want one AAAA followed by one supporting A", qtypes)
	}
	if requestPolicyCalls != 1 {
		t.Fatalf("request policy calls = %d, want 1; internal lookup should reuse prepared request", requestPolicyCalls)
	}
}

func TestEngineIPv6FilterChecksSupportingACNAMEChain(t *testing.T) {
	filter, err := ipv6filter.New(ipv6filter.Rules{CNAME: []ipv6filter.DomainRule{{Domain: "blocked.example", Match: "suffix"}}})
	if err != nil {
		t.Fatalf("New IPv6 policy: %v", err)
	}
	upstreamCalls := 0
	engine, err := NewEngineWithPipeline(
		resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
			upstreamCalls++
			response := new(dns.Msg)
			response.SetReply(query)
			if query.Question[0].Qtype == dns.TypeAAAA {
				response.Answer = []dns.RR{
					&dns.AAAA{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::10")},
				}
			} else {
				response.Answer = []dns.RR{
					&dns.CNAME{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "alias.blocked.example."},
					&dns.A{Hdr: dns.RR_Header{Name: "alias.blocked.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("203.0.113.10").To4()},
				}
			}
			return response, nil
		}),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		nil,
		[]ResponseProcessor{filter},
	)
	if err != nil {
		t.Fatalf("NewEngineWithPipeline() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("host.example.", dns.TypeAAAA)
	response := engine.Process(context.Background(), request)
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("filtered response = RCODE %s, answers %v; want NOERROR and empty answer", dns.RcodeToString[response.Rcode], response.Answer)
	}
	if upstreamCalls != 2 {
		t.Fatalf("upstream calls = %d, want AAAA plus one internal A lookup", upstreamCalls)
	}
}

func TestEngineIPv6FilterDoesNotChangeOrdinaryAQueries(t *testing.T) {
	filter, err := ipv6filter.New(ipv6filter.Rules{IPv4: []string{"198.51.100.0/24"}})
	if err != nil {
		t.Fatalf("New IPv6 policy: %v", err)
	}
	upstreamCalls := 0
	engine, err := NewEngineWithPipeline(
		resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
			upstreamCalls++
			response := new(dns.Msg)
			response.SetReply(query)
			response.Answer = []dns.RR{
				&dns.A{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("198.51.100.8").To4()},
			}
			return response, nil
		}),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		nil,
		[]ResponseProcessor{filter},
	)
	if err != nil {
		t.Fatalf("NewEngineWithPipeline() error = %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion("host.example.", dns.TypeA)
	response := engine.Process(context.Background(), request)
	if len(response.Answer) != 1 || response.Answer[0].Header().Rrtype != dns.TypeA {
		t.Fatalf("A response = %v, want unchanged A answer", response.Answer)
	}
	if upstreamCalls != 1 {
		t.Fatalf("upstream calls = %d, want 1", upstreamCalls)
	}
}

func TestEngineIPv6FilterReturnsSERVFAILWhenSupportingALookupFails(t *testing.T) {
	filter, err := ipv6filter.New(ipv6filter.Rules{IPv4: []string{"198.51.100.0/24"}})
	if err != nil {
		t.Fatalf("New IPv6 policy: %v", err)
	}
	engine, err := NewEngineWithPipeline(
		resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
			response := new(dns.Msg)
			response.SetReply(query)
			if query.Question[0].Qtype == dns.TypeAAAA {
				response.Answer = []dns.RR{
					&dns.AAAA{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::10")},
				}
				return response, nil
			}
			return nil, errors.New("supporting A upstream unavailable")
		}),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		nil,
		[]ResponseProcessor{filter},
	)
	if err != nil {
		t.Fatalf("NewEngineWithPipeline() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("host.example.", dns.TypeAAAA)
	response := engine.Process(context.Background(), request)
	if response.Rcode != dns.RcodeServerFailure {
		t.Fatalf("response RCODE = %s, want SERVFAIL", dns.RcodeToString[response.Rcode])
	}
}

func TestEngineSupportingALookupUsesLocalAOverrideWithoutRecursion(t *testing.T) {
	filter, err := ipv6filter.New(ipv6filter.Rules{IPv4: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatalf("New IPv6 policy: %v", err)
	}
	overrides, err := overridepolicy.New(map[string]string{"host.example": "192.0.2.123"})
	if err != nil {
		t.Fatalf("New override policy: %v", err)
	}
	upstreamCalls := 0
	engine, err := NewEngineWithPipeline(
		resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
			upstreamCalls++
			response := new(dns.Msg)
			response.SetReply(query)
			response.Answer = []dns.RR{
				&dns.AAAA{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::10")},
			}
			return response, nil
		}),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		[]ResponsePolicy{overrides},
		[]ResponseProcessor{filter},
	)
	if err != nil {
		t.Fatalf("NewEngineWithPipeline() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("host.example.", dns.TypeAAAA)
	response := engine.Process(context.Background(), request)
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("response = RCODE %s, answers %v; want empty filtered AAAA", dns.RcodeToString[response.Rcode], response.Answer)
	}
	if upstreamCalls != 1 {
		t.Fatalf("upstream calls = %d, want 1; internal A override should be local", upstreamCalls)
	}
}

type supportingAProcessorProbe struct {
	mainCalls       int
	supportingCalls int
}

func (p *supportingAProcessorProbe) Apply(
	_ context.Context,
	_ *dns.Msg,
	response *dns.Msg,
	_ func(context.Context, string) (*dns.Msg, error),
) (*dns.Msg, error) {
	p.mainCalls++
	return response, nil
}

func (p *supportingAProcessorProbe) ApplySupportingA(_ context.Context, _ *dns.Msg, response *dns.Msg) (*dns.Msg, error) {
	p.supportingCalls++
	return response, nil
}

func TestEngineOnlyCallsExplicitSupportingAProcessorHookForInternalLookup(t *testing.T) {
	filter, err := ipv6filter.New(ipv6filter.Rules{IPv4: []string{"198.51.100.0/24"}})
	if err != nil {
		t.Fatalf("New IPv6 policy: %v", err)
	}
	probe := &supportingAProcessorProbe{}
	engine, err := NewEngineWithPipeline(
		resolverFunc(func(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
			response := new(dns.Msg)
			response.SetReply(query)
			if query.Question[0].Qtype == dns.TypeAAAA {
				response.Answer = []dns.RR{
					&dns.AAAA{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::10")},
				}
			} else {
				response.Answer = []dns.RR{
					&dns.A{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("203.0.113.10").To4()},
				}
			}
			return response, nil
		}),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		nil,
		[]ResponseProcessor{filter, probe},
	)
	if err != nil {
		t.Fatalf("NewEngineWithPipeline() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("host.example.", dns.TypeAAAA)
	response := engine.Process(context.Background(), request)
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 1 {
		t.Fatalf("response = RCODE %s, answers %v; want allowed AAAA answer", dns.RcodeToString[response.Rcode], response.Answer)
	}
	if probe.mainCalls != 1 || probe.supportingCalls != 1 {
		t.Fatalf("processor calls = main %d/supporting %d, want 1/1", probe.mainCalls, probe.supportingCalls)
	}
}

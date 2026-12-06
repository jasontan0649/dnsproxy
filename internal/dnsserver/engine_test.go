package dnsserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"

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

package dnsserver

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jasontan0649/dnsproxy/internal/resolver"
	"github.com/miekg/dns"
)

// Engine is the central DNS request processor. Phase 2 supports IN-class A
// and AAAA questions; policy stages will be added in later phases.
type Engine struct {
	upstream resolver.Resolver
	logger   *slog.Logger
}

func NewEngine(upstream resolver.Resolver, logger *slog.Logger) (*Engine, error) {
	if upstream == nil {
		return nil, fmt.Errorf("upstream resolver cannot be nil")
	}
	if logger == nil {
		return nil, fmt.Errorf("logger cannot be nil")
	}
	return &Engine{upstream: upstream, logger: logger}, nil
}

// Process validates and resolves one DNS request. It returns DNS protocol
// errors as DNS responses; only internal programming errors are logged.
func (e *Engine) Process(ctx context.Context, request *dns.Msg) *dns.Msg {
	if ctx == nil {
		return errorResponse(request, dns.RcodeFormatError)
	}
	if request == nil {
		return &dns.Msg{MsgHdr: dns.MsgHdr{Response: true, Rcode: dns.RcodeFormatError}}
	}
	if request.Response || request.Opcode != dns.OpcodeQuery {
		return errorResponse(request, dns.RcodeNotImplemented)
	}
	if len(request.Question) != 1 {
		return errorResponse(request, dns.RcodeFormatError)
	}

	question := request.Question[0]
	if !dns.IsFqdn(question.Name) {
		return errorResponse(request, dns.RcodeFormatError)
	}
	if _, valid := dns.IsDomainName(question.Name); !valid {
		return errorResponse(request, dns.RcodeFormatError)
	}
	if question.Qclass != dns.ClassINET {
		return errorResponse(request, dns.RcodeNotImplemented)
	}
	if question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA {
		return errorResponse(request, dns.RcodeNotImplemented)
	}

	response, err := e.upstream.Exchange(ctx, request.Copy())
	if err != nil {
		e.logger.Warn("upstream DNS resolution failed",
			"name", question.Name,
			"qtype", dns.TypeToString[question.Qtype],
			"error", err,
		)
		return errorResponse(request, dns.RcodeServerFailure)
	}
	if err := validateUpstreamResponse(request, response); err != nil {
		e.logger.Warn("upstream returned an invalid DNS response",
			"name", question.Name,
			"qtype", dns.TypeToString[question.Qtype],
			"error", err,
		)
		return errorResponse(request, dns.RcodeServerFailure)
	}

	return response
}

// ServeDNS adapts the engine to miekg/dns. DoH applies its own configured
// request timeout; later pipeline components will receive the same context.

func (e *Engine) ServeDNS(writer dns.ResponseWriter, request *dns.Msg) {
	started := time.Now()

	transport := "unknown"
	remote := "unknown"

	if writer != nil {
		if addr := writer.RemoteAddr(); addr != nil {
			transport = addr.Network()
			remote = addr.String()
		}
	}

	queryID := uint16(0)
	queryName := ""
	queryType := "UNKNOWN"
	questionCount := 0

	if request != nil {
		queryID = request.Id
		questionCount = len(request.Question)

		if questionCount > 0 {
			queryName = request.Question[0].Name
			queryType = dns.TypeToString[request.Question[0].Qtype]
		}
	}

	e.logger.Debug("DNS request received",
		"transport", transport,
		"remote", remote,
		"id", queryID,
		"name", queryName,
		"qtype", queryType,
		"questions", questionCount,
	)

	response := e.Process(context.Background(), request)

	if response == nil {
		e.logger.Error("DNS engine returned a nil response",
			"id", queryID,
			"name", queryName,
		)
		return
	}

	e.logger.Debug("DNS response prepared",
		"transport", transport,
		"id", response.Id,
		"rcode", dns.RcodeToString[response.Rcode],
		"answers", len(response.Answer),
		"elapsed", time.Since(started),
	)

	if writer == nil {
		e.logger.Error("DNS response writer is nil")
		return
	}

	if err := writer.WriteMsg(response); err != nil {
		e.logger.Warn("failed to write DNS response",
			"transport", transport,
			"remote", remote,
			"error", err,
		)
		return
	}

	e.logger.Debug("DNS response written",
		"transport", transport,
		"remote", remote,
		"id", response.Id,
		"elapsed", time.Since(started),
	)
}

func errorResponse(request *dns.Msg, rcode int) *dns.Msg {
	if request == nil {
		return &dns.Msg{MsgHdr: dns.MsgHdr{Response: true, Rcode: rcode}}
	}
	response := new(dns.Msg)
	response.SetRcode(request, rcode)
	return response
}

func validateUpstreamResponse(request, response *dns.Msg) error {
	if response == nil {
		return fmt.Errorf("upstream response is nil")
	}
	if !response.Response {
		return fmt.Errorf("upstream message does not have the response flag")
	}
	if response.Id != request.Id {
		return fmt.Errorf("upstream response ID does not match request")
	}
	if response.Opcode != request.Opcode {
		return fmt.Errorf("upstream response opcode does not match request")
	}
	if len(response.Question) != len(request.Question) {
		return fmt.Errorf("upstream response question count does not match request")
	}
	for i := range request.Question {
		want, got := request.Question[i], response.Question[i]
		if !strings.EqualFold(want.Name, got.Name) || want.Qtype != got.Qtype || want.Qclass != got.Qclass {
			return fmt.Errorf("upstream response question does not match request")
		}
	}
	return nil
}

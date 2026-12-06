package dnsserver

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/jasontan0649/dnsproxy/internal/resolver"
	"github.com/miekg/dns"
)

// Engine is the central DNS request processor. It validates A/AAAA queries,
// applies the configured request policy to an upstream copy, and resolves it.
// RequestPolicy modifies only the upstream copy of a validated DNS request.
// The transport peer address is supplied separately so client identity is not
// inferred from untrusted DNS payload fields.
type RequestPolicy interface {
	Apply(request *dns.Msg, clientIP netip.Addr) error
}

// ResponsePolicy may answer a validated DNS query locally. A policy returns
// matched=false when the request should continue through the normal upstream
// resolution path.
type ResponsePolicy interface {
	Resolve(request *dns.Msg) (*dns.Msg, bool, error)
}

type Engine struct {
	upstream         resolver.Resolver
	logger           *slog.Logger
	responsePolicies []ResponsePolicy
	requestPolicies  []RequestPolicy
}

func NewEngine(upstream resolver.Resolver, logger *slog.Logger, requestPolicies ...RequestPolicy) (*Engine, error) {
	return NewEngineWithPolicies(upstream, logger, nil, requestPolicies...)
}

// NewEngineWithPolicies constructs the DNS engine with local response
// policies and upstream request policies. Local response policies are checked
// first and can short-circuit upstream resolution.
func NewEngineWithPolicies(upstream resolver.Resolver, logger *slog.Logger, responsePolicies []ResponsePolicy, requestPolicies ...RequestPolicy) (*Engine, error) {
	if upstream == nil {
		return nil, fmt.Errorf("upstream resolver cannot be nil")
	}
	if logger == nil {
		return nil, fmt.Errorf("logger cannot be nil")
	}
	for index, responsePolicy := range responsePolicies {
		if responsePolicy == nil {
			return nil, fmt.Errorf("DNS response policy at index %d cannot be nil", index)
		}
	}
	for index, requestPolicy := range requestPolicies {
		if requestPolicy == nil {
			return nil, fmt.Errorf("DNS request policy at index %d cannot be nil", index)
		}
	}
	return &Engine{
		upstream:         upstream,
		logger:           logger,
		responsePolicies: append([]ResponsePolicy(nil), responsePolicies...),
		requestPolicies:  append([]RequestPolicy(nil), requestPolicies...),
	}, nil
}

// Process validates and resolves one DNS request. It returns DNS protocol
// errors as DNS responses; only internal programming errors are logged.
func (e *Engine) Process(ctx context.Context, request *dns.Msg) *dns.Msg {
	return e.ProcessFromClient(ctx, request, netip.Addr{})
}

// ProcessFromClient processes a DNS request using the address of the connected
// client. Policies receive this address and modify only a copy sent upstream.
func (e *Engine) ProcessFromClient(ctx context.Context, request *dns.Msg, clientIP netip.Addr) *dns.Msg {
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

	// Local response policies (such as domain overrides) run before request
	// policies and upstream resolution. This avoids sending locally answered
	// queries to upstream resolvers or attaching unnecessary ECS options.
	for index, responsePolicy := range e.responsePolicies {
		localResponse, matched, err := responsePolicy.Resolve(request)
		if err != nil {
			e.logger.Error("DNS response policy failed",
				"policy_index", index,
				"name", question.Name,
				"qtype", dns.TypeToString[question.Qtype],
				"error", err,
			)
			return errorResponse(request, dns.RcodeServerFailure)
		}
		if !matched {
			continue
		}
		if err := validateUpstreamResponse(request, localResponse); err != nil {
			e.logger.Error("DNS response policy returned an invalid response",
				"policy_index", index,
				"name", question.Name,
				"qtype", dns.TypeToString[question.Qtype],
				"error", err,
			)
			return errorResponse(request, dns.RcodeServerFailure)
		}
		return localResponse
	}

	upstreamRequest := request.Copy()
	for index, requestPolicy := range e.requestPolicies {
		if err := requestPolicy.Apply(upstreamRequest, clientIP); err != nil {
			e.logger.Error("DNS request policy failed",
				"policy_index", index,
				"name", question.Name,
				"qtype", dns.TypeToString[question.Qtype],
				"error", err,
			)
			return errorResponse(request, dns.RcodeServerFailure)
		}
	}

	e.logUpstreamEDNS(upstreamRequest, question)

	response, err := e.upstream.Exchange(ctx, upstreamRequest)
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

	var clientIP netip.Addr
	if writer != nil {
		clientIP = clientIPFromRemoteAddr(writer.RemoteAddr())
	}
	response := e.ProcessFromClient(context.Background(), request, clientIP)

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

func clientIPFromRemoteAddr(remote net.Addr) netip.Addr {
	if remote == nil {
		return netip.Addr{}
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		host = strings.Trim(remote.String(), "[]")
	}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	address = address.Unmap()
	if address.Is6() && address.Zone() != "" {
		address = address.WithZone("")
	}
	return address
}

// logUpstreamEDNS exposes the actual EDNS options sent to the configured
// upstream at DEBUG level. This is especially useful for verifying trusted
// request-mode ECS without relying on response-side EDNS echo behaviour.
func (e *Engine) logUpstreamEDNS(request *dns.Msg, question dns.Question) {
	if request == nil {
		return
	}
	opt := request.IsEdns0()
	if opt == nil {
		return
	}
	e.logger.Debug("upstream DNS EDNS settings",
		"name", question.Name,
		"qtype", dns.TypeToString[question.Qtype],
		"udp_payload_size", opt.UDPSize(),
		"dnssec_ok", opt.Hdr.Ttl&(1<<15) != 0,
		"option_count", len(opt.Option),
	)
	for _, option := range opt.Option {
		if subnet, ok := option.(*dns.EDNS0_SUBNET); ok {
			e.logger.Debug("upstream DNS ECS option",
				"name", question.Name,
				"family", subnet.Family,
				"source_prefix", subnet.SourceNetmask,
				"scope_prefix", subnet.SourceScope,
				"subnet", subnet.Address.String(),
			)
		}
	}
}

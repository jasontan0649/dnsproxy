package doh

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	dnsMessageMediaType = "application/dns-message"
	maxDNSMessageSize   = 65535
)

// GoogleDoH implements RFC 8484 DNS-over-HTTPS using Google's binary
// application/dns-message endpoint.
type GoogleDoH struct {
	endpoint string
	client   *http.Client
}

// NewGoogleDoH creates a reusable HTTP client for Google's DoH endpoint.
// The endpoint must use HTTPS.
func NewGoogleDoH(endpoint string, timeout time.Duration) (*GoogleDoH, error) {
	parsed, err := validateEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if parsed.Scheme != "https" {
		return nil, fmt.Errorf("DoH endpoint must use HTTPS")
	}
	if timeout <= 0 {
		return nil, fmt.Errorf("DoH timeout must be positive")
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: time.Second,
	}

	return &GoogleDoH{
		endpoint: parsed.String(),
		client: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			// Do not forward DNS queries to an unexpected redirect destination.
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// Exchange sends a DNS wire-format request using HTTP POST and returns the
// decoded DNS response. The caller's query object is left unchanged.
func (g *GoogleDoH) Exchange(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
	if g == nil || g.client == nil {
		return nil, fmt.Errorf("DoH resolver is not initialised")
	}
	if ctx == nil {
		return nil, fmt.Errorf("context cannot be nil")
	}
	if query == nil {
		return nil, fmt.Errorf("DNS query cannot be nil")
	}
	if query.Response {
		return nil, fmt.Errorf("DNS message is already marked as a response")
	}

	wire, err := query.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack DNS query: %w", err)
	}
	if len(wire) == 0 || len(wire) > maxDNSMessageSize {
		return nil, fmt.Errorf("DNS query size %d is outside the supported range", len(wire))
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, g.endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("create DoH request: %w", err)
	}
	request.Header.Set("Content-Type", dnsMessageMediaType)
	request.Header.Set("Accept", dnsMessageMediaType)

	response, err := g.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("send DoH request: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH endpoint returned HTTP status %s", response.Status)
	}

	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, dnsMessageMediaType) {
		return nil, fmt.Errorf("DoH endpoint returned an unexpected Content-Type %q", response.Header.Get("Content-Type"))
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxDNSMessageSize+1))
	if err != nil {
		return nil, fmt.Errorf("read DoH response: %w", err)
	}
	if len(body) < 12 || len(body) > maxDNSMessageSize {
		return nil, fmt.Errorf("DoH response size %d is outside the supported DNS message range", len(body))
	}

	message := new(dns.Msg)
	if err := message.Unpack(body); err != nil {
		return nil, fmt.Errorf("unpack DoH DNS response: %w", err)
	}
	if err := validateResponse(query, message); err != nil {
		return nil, err
	}

	return message, nil
}

// CloseIdleConnections releases pooled HTTP connections during application shutdown.
func (g *GoogleDoH) CloseIdleConnections() {
	if g != nil && g.client != nil {
		g.client.CloseIdleConnections()
	}
}

func validateResponse(query, response *dns.Msg) error {
	if response == nil {
		return fmt.Errorf("DoH endpoint returned an empty DNS response")
	}
	if !response.Response {
		return fmt.Errorf("DoH endpoint returned a DNS message without the response flag")
	}
	if response.Id != query.Id {
		return fmt.Errorf("DoH response ID %d does not match query ID %d", response.Id, query.Id)
	}
	if response.Opcode != query.Opcode {
		return fmt.Errorf("DoH response opcode %d does not match query opcode %d", response.Opcode, query.Opcode)
	}
	if len(response.Question) != len(query.Question) {
		return fmt.Errorf("DoH response question count does not match query")
	}
	for i := range query.Question {
		want, got := query.Question[i], response.Question[i]
		if !strings.EqualFold(want.Name, got.Name) || want.Qtype != got.Qtype || want.Qclass != got.Qclass {
			return fmt.Errorf("DoH response question does not match query")
		}
	}
	return nil
}

func validateEndpoint(endpoint string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, fmt.Errorf("DoH endpoint must be an absolute URL without credentials or a fragment")
	}
	if parsed.Scheme == "https" {
		return parsed, nil
	}
	if parsed.Scheme == "http" {
		host := parsed.Hostname()
		ip := net.ParseIP(host)
		if strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback()) {
			return parsed, nil
		}
	}
	return nil, fmt.Errorf("DoH endpoint must use HTTPS (HTTP is allowed only for loopback tests)")
}

package doh

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestGoogleDoHExchangeUsesRFC8484POST(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			t.Errorf("HTTP method = %q, want POST", request.Method)
		}
		if got := request.Header.Get("Content-Type"); got != dnsMessageMediaType {
			t.Errorf("Content-Type = %q, want %q", got, dnsMessageMediaType)
		}
		if got := request.Header.Get("Accept"); got != dnsMessageMediaType {
			t.Errorf("Accept = %q, want %q", got, dnsMessageMediaType)
		}

		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		query := new(dns.Msg)
		if err := query.Unpack(body); err != nil {
			t.Errorf("unpack request body: %v", err)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		response := new(dns.Msg)
		response.SetReply(query)
		response.Answer = append(response.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   []byte{192, 0, 2, 25},
		})
		wire, err := response.Pack()
		if err != nil {
			t.Errorf("pack test response: %v", err)
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		writer.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = writer.Write(wire)
	}))
	defer server.Close()

	client, err := newGoogleDoH(server.URL, 2*time.Second, server.Client())
	if err != nil {
		t.Fatalf("newGoogleDoH() error = %v", err)
	}

	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	response, err := client.Exchange(context.Background(), query)
	if err != nil {
		t.Fatalf("Exchange() error = %v", err)
	}
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 1 {
		t.Fatalf("response = %v, want one successful answer", response)
	}
	if got := response.Answer[0].(*dns.A).A.String(); got != "192.0.2.25" {
		t.Fatalf("answer IP = %q, want 192.0.2.25", got)
	}
}

func TestGoogleDoHRejectsNonSuccessHTTPStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()
	client, err := newGoogleDoH(server.URL, time.Second, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	if _, err := client.Exchange(context.Background(), query); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("Exchange() error = %v, want HTTP 429 error", err)
	}
}

func TestGoogleDoHRejectsWrongContentType(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"Status":0}`))
	}))
	defer server.Close()
	client, err := newGoogleDoH(server.URL, time.Second, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	if _, err := client.Exchange(context.Background(), query); err == nil || !strings.Contains(err.Error(), "Content-Type") {
		t.Fatalf("Exchange() error = %v, want content type error", err)
	}
}

func TestGoogleDoHRejectsMalformedDNSBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = writer.Write([]byte("not a DNS message"))
	}))
	defer server.Close()
	client, err := newGoogleDoH(server.URL, time.Second, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	if _, err := client.Exchange(context.Background(), query); err == nil {
		t.Fatal("Exchange() error = nil, want malformed DNS body error")
	}
}

func TestGoogleDoHRejectsResponseIDMismatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		query := new(dns.Msg)
		if err := query.Unpack(body); err != nil {
			t.Errorf("unpack query: %v", err)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		response := new(dns.Msg)
		response.SetReply(query)
		response.Id++
		wire, _ := response.Pack()
		writer.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = writer.Write(wire)
	}))
	defer server.Close()
	client, err := newGoogleDoH(server.URL, time.Second, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	if _, err := client.Exchange(context.Background(), query); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("Exchange() error = %v, want response ID mismatch", err)
	}
}

func TestGoogleDoHRejectsResponseWithWrongQuestion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		query := new(dns.Msg)
		if err := query.Unpack(body); err != nil {
			t.Errorf("unpack query: %v", err)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		response := new(dns.Msg)
		response.SetReply(query)
		response.Question[0].Name = "other.example."
		wire, _ := response.Pack()
		writer.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = writer.Write(wire)
	}))
	defer server.Close()
	client, err := newGoogleDoH(server.URL, time.Second, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	if _, err := client.Exchange(context.Background(), query); err == nil || !strings.Contains(err.Error(), "question") {
		t.Fatalf("Exchange() error = %v, want response question mismatch", err)
	}
}

func TestGoogleDoHRejectsOversizedBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = writer.Write(bytes.Repeat([]byte{0}, maxDNSMessageSize+1))
	}))
	defer server.Close()
	client, err := newGoogleDoH(server.URL, time.Second, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	if _, err := client.Exchange(context.Background(), query); err == nil || !strings.Contains(err.Error(), "size") {
		t.Fatalf("Exchange() error = %v, want size error", err)
	}
}

func TestNewGoogleDoHRequiresHTTPSAndPositiveTimeout(t *testing.T) {
	if _, err := NewGoogleDoH("http://dns.google/dns-query", time.Second); err == nil {
		t.Fatal("NewGoogleDoH() accepted a non-HTTPS endpoint")
	}
	if _, err := NewGoogleDoH("https://dns.google/dns-query", 0); err == nil {
		t.Fatal("NewGoogleDoH() accepted a non-positive timeout")
	}
}

func newGoogleDoH(endpoint string, timeout time.Duration, client *http.Client) (*GoogleDoH, error) {
	parsed, err := validateEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		return nil, fmt.Errorf("timeout must be positive")
	}
	if client == nil {
		return nil, fmt.Errorf("HTTP client cannot be nil")
	}
	return &GoogleDoH{endpoint: parsed.String(), client: client}, nil
}

// TestGoogleDoHLiveResolution is opt-in so ordinary unit tests remain deterministic
// and do not depend on external network availability.
func TestGoogleDoHLiveResolution(t *testing.T) {
	if os.Getenv("DNSPROXY_INTEGRATION") != "1" {
		t.Skip("set DNSPROXY_INTEGRATION=1 to query Google Public DNS")
	}

	client, err := NewGoogleDoH("https://dns.google/dns-query", 10*time.Second)
	if err != nil {
		t.Fatalf("NewGoogleDoH() error = %v", err)
	}
	defer client.CloseIdleConnections()

	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		query := new(dns.Msg)
		query.SetQuestion("example.com.", qtype)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		response, err := client.Exchange(ctx, query)
		cancel()
		if err != nil {
			t.Fatalf("Google DoH %s lookup failed: %v", dns.TypeToString[qtype], err)
		}
		if response.Rcode != dns.RcodeSuccess {
			t.Fatalf("Google DoH %s lookup Rcode = %s", dns.TypeToString[qtype], dns.RcodeToString[response.Rcode])
		}
		if len(response.Answer) == 0 {
			t.Fatalf("Google DoH %s lookup returned no answers", dns.TypeToString[qtype])
		}
	}
}

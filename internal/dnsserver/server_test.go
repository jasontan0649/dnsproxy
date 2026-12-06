package dnsserver

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type testDNSHandler struct{}

func (testDNSHandler) ServeDNS(writer dns.ResponseWriter, request *dns.Msg) {
	response := new(dns.Msg)
	response.SetReply(request)
	response.Answer = append(response.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
		A:   net.IPv4(192, 0, 2, 44).To4(),
	})
	_ = writer.WriteMsg(response)
}

func TestServerServesUDPAndTCPAndStopsOnCancellation(t *testing.T) {
	address := unusedTCPAddress(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewServer(ServerConfig{UDPAddress: address, TCPAddress: address}, testDNSHandler{}, logger)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.Run(ctx)
	}()

	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			client := &dns.Client{Net: network, Timeout: time.Second}
			query := new(dns.Msg)
			query.SetQuestion("example.com.", dns.TypeA)
			var response *dns.Msg
			var exchangeErr error
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				response, _, exchangeErr = client.Exchange(query, address)
				if exchangeErr == nil {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if exchangeErr != nil {
				t.Fatalf("DNS %s exchange failed: %v", network, exchangeErr)
			}
			if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 1 {
				t.Fatalf("DNS %s response = %v, want one successful answer", network, response)
			}
		})
	}

	cancel()
	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatalf("Server.Run() after cancellation = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Server.Run() did not stop after context cancellation")
	}
}

func TestNewServerRejectsMissingDependencies(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := NewServer(ServerConfig{}, testDNSHandler{}, logger); err == nil {
		t.Fatal("NewServer() accepted empty listener addresses")
	}
	if _, err := NewServer(ServerConfig{UDPAddress: "127.0.0.1:0", TCPAddress: "127.0.0.1:0"}, nil, logger); err == nil {
		t.Fatal("NewServer() accepted nil handler")
	}
	if _, err := NewServer(ServerConfig{UDPAddress: "127.0.0.1:0", TCPAddress: "127.0.0.1:0"}, testDNSHandler{}, nil); err == nil {
		t.Fatal("NewServer() accepted nil logger")
	}
}

func unusedTCPAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve ephemeral TCP port: %v", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

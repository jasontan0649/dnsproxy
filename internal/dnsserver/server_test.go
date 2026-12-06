package dnsserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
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

func TestServerServesUDPAndTCPAndDoTAndStopsOnCancellation(t *testing.T) {
	address := unusedTCPAddress(t)
	dotAddress := unusedTCPAddress(t)
	serverTLS, clientTLS := testTLSConfigs(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewServer(ServerConfig{
		UDPAddress:   address,
		TCPAddress:   address,
		DotAddress:   dotAddress,
		DoTTLSConfig: serverTLS,
	}, testDNSHandler{}, logger)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.Run(ctx)
	}()

	tests := []struct {
		name      string
		network   string
		address   string
		tlsConfig *tls.Config
	}{
		{name: "udp", network: "udp", address: address},
		{name: "tcp", network: "tcp", address: address},
		{name: "dot", network: "tcp-tls", address: dotAddress, tlsConfig: clientTLS},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			client := &dns.Client{Net: test.network, TLSConfig: test.tlsConfig, Timeout: time.Second}
			query := new(dns.Msg)
			query.SetQuestion("example.com.", dns.TypeA)
			var response *dns.Msg
			var exchangeErr error
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				response, _, exchangeErr = client.Exchange(query, test.address)
				if exchangeErr == nil {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if exchangeErr != nil {
				t.Fatalf("DNS %s exchange failed: %v", test.name, exchangeErr)
			}
			if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 1 {
				t.Fatalf("DNS %s response = %v, want one successful answer", test.name, response)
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

func TestNewServerRequiresTLSConfigForDoT(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, err := NewServer(ServerConfig{
		UDPAddress: "127.0.0.1:0",
		TCPAddress: "127.0.0.1:0",
		DotAddress: "127.0.0.1:0",
	}, testDNSHandler{}, logger)
	if err == nil {
		t.Fatal("NewServer() accepted a DoT listener without TLS configuration")
	}
}

func TestNewServerRequiresDotAddressWhenTLSConfigProvided(t *testing.T) {
	serverTLS, _ := testTLSConfigs(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, err := NewServer(ServerConfig{
		UDPAddress:   "127.0.0.1:0",
		TCPAddress:   "127.0.0.1:0",
		DoTTLSConfig: serverTLS,
	}, testDNSHandler{}, logger)
	if err == nil {
		t.Fatal("NewServer() accepted TLS configuration without a DoT listener")
	}
}

func TestNewServerEnforcesMinimumTLSVersion(t *testing.T) {
	serverTLS, _ := testTLSConfigs(t)
	serverTLS.MinVersion = tls.VersionTLS10
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewServer(ServerConfig{
		UDPAddress:   "127.0.0.1:0",
		TCPAddress:   "127.0.0.1:0",
		DotAddress:   "127.0.0.1:0",
		DoTTLSConfig: serverTLS,
	}, testDNSHandler{}, logger)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}
	if server.config.DoTTLSConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("minimum TLS version = %d, want TLS 1.2", server.config.DoTTLSConfig.MinVersion)
	}
	if serverTLS.MinVersion != tls.VersionTLS10 {
		t.Fatal("NewServer() modified the caller's TLS configuration")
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

func testTLSConfigs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test TLS private key: %v", err)
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate test certificate serial number: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create test TLS certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		t.Fatalf("parse test TLS certificate: %v", err)
	}
	certificate := tls.Certificate{
		Certificate: [][]byte{certificateDER},
		PrivateKey:  privateKey,
		Leaf:        leaf,
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
	}
	clientTLS := &tls.Config{
		RootCAs:    roots,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS12,
	}
	return serverTLS, clientTLS
}

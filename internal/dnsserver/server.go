package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	listenerReadTimeout  = 5 * time.Second
	listenerWriteTimeout = 5 * time.Second
	listenerIdleTimeout  = 30 * time.Second
	shutdownTimeout      = 10 * time.Second
)

// ServerConfig describes the independent UDP and TCP listener addresses.
type ServerConfig struct {
	UDPAddress string
	TCPAddress string
}

// Server owns the UDP and TCP DNS transports. The request handler is shared by
// both transports, so query processing is transport-independent.
type Server struct {
	config  ServerConfig
	handler dns.Handler
	logger  *slog.Logger
}

func NewServer(config ServerConfig, handler dns.Handler, logger *slog.Logger) (*Server, error) {
	if config.UDPAddress == "" {
		return nil, fmt.Errorf("UDP listen address cannot be empty")
	}
	if config.TCPAddress == "" {
		return nil, fmt.Errorf("TCP listen address cannot be empty")
	}
	if handler == nil {
		return nil, fmt.Errorf("DNS handler cannot be nil")
	}
	if logger == nil {
		return nil, fmt.Errorf("logger cannot be nil")
	}
	return &Server{config: config, handler: handler, logger: logger}, nil
}

// Run binds both transports before reporting startup, then serves until the
// context is cancelled or either listener exits unexpectedly.
func (s *Server) Run(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("context cannot be nil")
	}
	if ctx.Err() != nil {
		return nil
	}

	packetConn, err := net.ListenPacket("udp", s.config.UDPAddress)
	if err != nil {
		return fmt.Errorf("bind UDP DNS listener at %q: %w", s.config.UDPAddress, err)
	}

	tcpListener, err := net.Listen("tcp", s.config.TCPAddress)
	if err != nil {
		_ = packetConn.Close()
		return fmt.Errorf("bind TCP DNS listener at %q: %w", s.config.TCPAddress, err)
	}

	started := make(chan string, 2)
	udpServer := &dns.Server{
		PacketConn:   packetConn,
		Handler:      s.handler,
		ReadTimeout:  listenerReadTimeout,
		WriteTimeout: listenerWriteTimeout,
		UDPSize:      dns.DefaultMsgSize,
		MsgInvalidFunc: func(_ []byte, err error) {
			s.logger.Warn("discarded malformed DNS packet", "transport", "udp", "error", err)
		},
		NotifyStartedFunc: func() { started <- "udp" },
	}
	tcpServer := &dns.Server{
		Listener:     tcpListener,
		Net:          "tcp",
		Handler:      s.handler,
		ReadTimeout:  listenerReadTimeout,
		WriteTimeout: listenerWriteTimeout,
		IdleTimeout:  func() time.Duration { return listenerIdleTimeout },
		MsgInvalidFunc: func(_ []byte, err error) {
			s.logger.Warn("discarded malformed DNS packet", "transport", "tcp", "error", err)
		},
		NotifyStartedFunc: func() { started <- "tcp" },
	}

	type serveResult struct {
		transport string
		err       error
	}
	results := make(chan serveResult, 2)
	var wg sync.WaitGroup
	start := func(transport string, server *dns.Server) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- serveResult{transport: transport, err: server.ActivateAndServe()}
		}()
	}
	start("udp", udpServer)
	start("tcp", tcpServer)

	stop := func(cause error) error {
		shutdownErr := shutdownServers(udpServer, tcpServer, &wg)
		return errors.Join(cause, shutdownErr)
	}

	// Do not announce startup until both ActivateAndServe calls have reached
	// their started callbacks. This also makes listener startup failures
	// deterministic for the application lifecycle and integration tests.
	ready := 0
	for ready < 2 {
		select {
		case transport := <-started:
			s.logger.Info("DNS listener started",
				"transport", transport,
				"address", listenerAddress(transport, packetConn, tcpListener),
			)
			ready++
		case result := <-results:
			if result.err == nil {
				return stop(fmt.Errorf("%s DNS listener stopped before startup completed", result.transport))
			}
			return stop(fmt.Errorf("%s DNS listener failed during startup: %w", result.transport, result.err))
		case <-ctx.Done():
			return stop(nil)
		}
	}

	select {
	case <-ctx.Done():
		return stop(nil)
	case result := <-results:
		if result.err == nil {
			return stop(fmt.Errorf("%s DNS listener stopped unexpectedly", result.transport))
		}
		return stop(fmt.Errorf("%s DNS listener stopped: %w", result.transport, result.err))
	}
}

func listenerAddress(transport string, packetConn net.PacketConn, tcpListener net.Listener) string {
	if transport == "udp" {
		return packetConn.LocalAddr().String()
	}
	return tcpListener.Addr().String()
}

func shutdownServers(udpServer, tcpServer *dns.Server, wg *sync.WaitGroup) error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	var shutdownWG sync.WaitGroup
	shutdownWG.Add(2)
	var udpErr, tcpErr error
	go func() {
		defer shutdownWG.Done()
		udpErr = udpServer.ShutdownContext(ctx)
	}()
	go func() {
		defer shutdownWG.Done()
		tcpErr = tcpServer.ShutdownContext(ctx)
	}()
	shutdownWG.Wait()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		return errors.Join(udpErr, tcpErr, fmt.Errorf("DNS listeners did not stop before shutdown deadline: %w", ctx.Err()))
	}

	return errors.Join(udpErr, tcpErr)
}

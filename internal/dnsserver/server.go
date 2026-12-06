package dnsserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	listenerReadTimeout  = 5 * time.Second
	listenerWriteTimeout = 5 * time.Second
	listenerIdleTimeout  = 30 * time.Second
	shutdownTimeout      = 10 * time.Second
)

// ServerConfig describes the inbound DNS transports. DoT is optional; when
// DotAddress is empty, only UDP and TCP listeners are started.
type ServerConfig struct {
	UDPAddress   string
	TCPAddress   string
	DotAddress   string
	DoTTLSConfig *tls.Config
}

// Server owns the UDP, TCP, and optional DoT transports. All transports share
// the same DNS handler so request processing remains transport-independent.
type Server struct {
	config  ServerConfig
	handler dns.Handler
	logger  *slog.Logger
}

type managedDNSServer struct {
	transport string
	address   string
	server    *dns.Server
	closer    io.Closer
	started   *atomic.Bool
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
	if config.DotAddress != "" {
		if config.DoTTLSConfig == nil {
			return nil, fmt.Errorf("DoT TLS configuration cannot be nil when the DoT listener is enabled")
		}
		if len(config.DoTTLSConfig.Certificates) == 0 && config.DoTTLSConfig.GetCertificate == nil {
			return nil, fmt.Errorf("DoT TLS configuration must provide at least one certificate or GetCertificate callback")
		}
		// Keep a private copy so callers cannot mutate TLS settings after the
		// server has been constructed. Do not permit TLS versions below 1.2.
		tlsConfig := config.DoTTLSConfig.Clone()
		if tlsConfig.MinVersion == 0 || tlsConfig.MinVersion < tls.VersionTLS12 {
			tlsConfig.MinVersion = tls.VersionTLS12
		}
		config.DoTTLSConfig = tlsConfig
	} else if config.DoTTLSConfig != nil {
		return nil, fmt.Errorf("DoT TLS configuration was supplied without enabling the DoT listener")
	}

	return &Server{config: config, handler: handler, logger: logger}, nil
}

// Run binds all configured transports before reporting startup, then serves
// until the context is cancelled or any listener exits unexpectedly.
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

	var dotListener net.Listener
	if s.config.DotAddress != "" {
		dotTCPListener, listenErr := net.Listen("tcp", s.config.DotAddress)
		if listenErr != nil {
			_ = packetConn.Close()
			_ = tcpListener.Close()
			return fmt.Errorf("bind DoT DNS listener at %q: %w", s.config.DotAddress, listenErr)
		}
		dotListener = tls.NewListener(dotTCPListener, s.config.DoTTLSConfig)
	}

	started := make(chan string, 3)
	udpStarted := &atomic.Bool{}
	tcpStarted := &atomic.Bool{}
	udpServer := &dns.Server{
		PacketConn:   packetConn,
		Handler:      s.handler,
		ReadTimeout:  listenerReadTimeout,
		WriteTimeout: listenerWriteTimeout,
		UDPSize:      dns.DefaultMsgSize,
		MsgInvalidFunc: func(_ []byte, err error) {
			s.logger.Warn("discarded malformed DNS packet", "transport", "udp", "error", err)
		},
		NotifyStartedFunc: func() {
			udpStarted.Store(true)
			started <- "udp"
		},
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
		NotifyStartedFunc: func() {
			tcpStarted.Store(true)
			started <- "tcp"
		},
	}

	servers := []managedDNSServer{
		{transport: "udp", address: packetConn.LocalAddr().String(), server: udpServer, closer: packetConn, started: udpStarted},
		{transport: "tcp", address: tcpListener.Addr().String(), server: tcpServer, closer: tcpListener, started: tcpStarted},
	}
	if dotListener != nil {
		dotStarted := &atomic.Bool{}
		dotServer := &dns.Server{
			// The listener performs the TLS handshake before DNS's TCP framing
			// handler receives the connection.
			Listener:     dotListener,
			Net:          "tcp",
			Handler:      s.handler,
			ReadTimeout:  listenerReadTimeout,
			WriteTimeout: listenerWriteTimeout,
			IdleTimeout:  func() time.Duration { return listenerIdleTimeout },
			MsgInvalidFunc: func(_ []byte, err error) {
				s.logger.Warn("discarded malformed DNS packet", "transport", "dot", "error", err)
			},
			NotifyStartedFunc: func() {
				dotStarted.Store(true)
				started <- "dot"
			},
		}
		servers = append(servers, managedDNSServer{
			transport: "dot",
			address:   dotListener.Addr().String(),
			server:    dotServer,
			closer:    dotListener,
			started:   dotStarted,
		})
	}

	type serveResult struct {
		transport string
		err       error
	}
	results := make(chan serveResult, len(servers))
	var wg sync.WaitGroup
	for _, managed := range servers {
		managed := managed
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- serveResult{transport: managed.transport, err: managed.server.ActivateAndServe()}
		}()
	}

	stop := func(cause error) error {
		shutdownErr := shutdownServers(servers, &wg)
		return errors.Join(cause, shutdownErr)
	}

	// Do not announce startup until every configured listener has entered its
	// serving state. This keeps startup logs and failures deterministic.
	ready := 0
	for ready < len(servers) {
		select {
		case transport := <-started:
			for _, managed := range servers {
				if managed.transport == transport {
					s.logger.Info("DNS listener started", "transport", transport, "address", managed.address)
					break
				}
			}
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

func shutdownServers(servers []managedDNSServer, wg *sync.WaitGroup) error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	var shutdownWG sync.WaitGroup
	var errorsMu sync.Mutex
	var shutdownErrors []error
	for _, managed := range servers {
		managed := managed
		if managed.started == nil || !managed.started.Load() {
			continue
		}
		shutdownWG.Add(1)
		go func() {
			defer shutdownWG.Done()
			if err := managed.server.ShutdownContext(ctx); err != nil {
				errorsMu.Lock()
				shutdownErrors = append(shutdownErrors, fmt.Errorf("shutdown %s listener: %w", managed.transport, err))
				errorsMu.Unlock()
			}
		}()
	}
	shutdownWG.Wait()

	// Also close every pre-bound socket. This covers cancellation or startup
	// failure racing with ActivateAndServe before miekg/dns marks a server
	// started; closing an already-shutdown socket is harmless.
	for _, managed := range servers {
		if managed.closer != nil {
			if err := managed.closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errorsMu.Lock()
				shutdownErrors = append(shutdownErrors, fmt.Errorf("close %s listener: %w", managed.transport, err))
				errorsMu.Unlock()
			}
		}
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return errors.Join(shutdownErrors...)
	case <-ctx.Done():
		return errors.Join(append(shutdownErrors, fmt.Errorf("DNS listeners did not stop before shutdown deadline: %w", ctx.Err()))...)
	}
}

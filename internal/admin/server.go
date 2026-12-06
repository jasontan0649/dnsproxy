package admin

import (
	"context"
	"crypto/subtle"
	"embed"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jasontan0649/dnsproxy/internal/config"
)

const (
	readHeaderTimeout = 5 * time.Second
	idleTimeout       = 60 * time.Second
	shutdownTimeout   = 10 * time.Second
)

type BuildInfo struct {
	Version   string
	Commit    string
	BuildTime string
}

type LogReader interface {
	Recent(limit int) []string
}

type ServerOptions struct {
	ListenAddress string
	TokenFile     string
	ConfigPath    string
	Config        RuntimeConfig
	PolicyConfig  config.Config
	Build         BuildInfo
	Logger        *slog.Logger
	Logs          LogReader
}

// RuntimeConfig is the intentionally read-only subset of application settings
// exposed through the administration API. Secrets and filesystem paths are not
// returned to browser clients.
type RuntimeConfig struct {
	Name                 string
	Environment          string
	UDPAddress           string
	TCPAddress           string
	DoTEnabled           bool
	DoTAddress           string
	UpstreamURL          string
	EDNSEnabled          bool
	ECSEnabled           bool
	OverridesEnabled     bool
	IPv6FilterEnabled    bool
	CloudflareEnabled    bool
	CloudflareAllDomains bool
}

type Server struct {
	listenAddress string
	token         []byte
	logger        *slog.Logger
	handler       http.Handler
	startedAt     time.Time
	runtime       RuntimeConfig
	build         BuildInfo
	store         *policyStore
	logs          LogReader
}

//go:embed web/*
var webAssets embed.FS

func NewServer(options ServerOptions) (*Server, error) {
	if options.Logger == nil {
		return nil, fmt.Errorf("admin logger cannot be nil")
	}
	if err := validateLoopbackAddress(options.ListenAddress); err != nil {
		return nil, err
	}
	if strings.TrimSpace(options.TokenFile) == "" {
		return nil, fmt.Errorf("admin token file cannot be empty")
	}
	token, err := readTokenFile(options.TokenFile)
	if err != nil {
		return nil, err
	}

	store, err := newPolicyStore(options.PolicyConfig, options.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("initialize admin policy store: %w", err)
	}
	server := &Server{
		listenAddress: options.ListenAddress,
		token:         append([]byte(nil), token...),
		logger:        options.Logger,
		startedAt:     time.Now(),
		runtime:       options.Config,
		build:         options.Build,
		store:         store,
		logs:          options.Logs,
	}
	server.handler = server.routes()
	return server, nil
}

// ValidateTokenFile verifies that the configured bearer-token file exists and
// contains a sufficiently long secret. It is also used by --check-config.
func ValidateTokenFile(path string) error {
	_, err := readTokenFile(path)
	return err
}

func readTokenFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("admin token file cannot be empty")
	}
	token, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read admin token file %q: %w", path, err)
	}
	token = []byte(strings.TrimSpace(string(token)))
	if len(token) < 32 {
		return nil, fmt.Errorf("admin token must contain at least 32 characters")
	}
	return token, nil
}

func validateLoopbackAddress(address string) error {
	host, portText, err := net.SplitHostPort(address)
	if err != nil || strings.TrimSpace(portText) == "" {
		return fmt.Errorf("admin listen address must be a valid host:port address")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("admin listen port must be between 1 and 65535")
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("admin server must bind to a literal loopback IP address; use a trusted overlay-network reverse proxy for remote access")
	}
	return nil
}

// Run binds the loopback HTTP listener and serves until cancellation or an
// unexpected HTTP server failure. The HTTP server never exposes a public bind.
func (s *Server) Run(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("context cannot be nil")
	}
	if ctx.Err() != nil {
		return nil
	}
	listener, err := net.Listen("tcp", s.listenAddress)
	if err != nil {
		return fmt.Errorf("bind admin listener at %q: %w", s.listenAddress, err)
	}
	httpServer := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    16 << 10,
	}
	s.logger.Info("administration server started", "address", listener.Addr().String(), "authentication", "bearer-token")

	serveResult := make(chan error, 1)
	go func() {
		serveResult <- httpServer.Serve(listener)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			_ = httpServer.Close()
			return fmt.Errorf("shutdown admin HTTP server: %w", err)
		}
		if err := <-serveResult; err != nil && err != http.ErrServerClosed {
			return fmt.Errorf("admin HTTP server stopped: %w", err)
		}
		s.logger.Info("administration server stopped")
		return nil
	case err := <-serveResult:
		if err == http.ErrServerClosed {
			return nil
		}
		return fmt.Errorf("admin HTTP server stopped unexpectedly: %w", err)
	}
}

// Handler is exposed for focused HTTP tests; production startup uses Run.
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.serveIndex)
	mux.HandleFunc("/assets/app.js", s.serveJS)
	mux.HandleFunc("/assets/app.css", s.serveCSS)
	mux.Handle("/api/v1/", s.authenticate(http.HandlerFunc(s.serveAPI)))
	// Reject dot-segment paths before ServeMux can clean and redirect them.
	// This ensures unknown/traversal-like API identifiers receive 404 rather
	// than a canonicalization redirect to a different path.
	return securityHeaders(rejectDotSegments(mux))
}

func rejectDotSegments(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasDotPathSegment(r.URL.Path) || hasDotPathSegment(r.URL.EscapedPath()) {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func hasDotPathSegment(requestPath string) bool {
	for _, segment := range strings.Split(requestPath, "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil || decoded == "." || decoded == ".." {
			return true
		}
	}
	return false
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.SplitN(r.Header.Get("Authorization"), " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			writeError(w, http.StatusUnauthorized, "authentication_required", "A bearer token is required.")
			return
		}
		provided := []byte(strings.TrimSpace(parts[1]))
		if len(provided) != len(s.token) || subtle.ConstantTimeCompare(provided, s.token) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid_token", "The supplied bearer token is invalid.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	contents, err := webAssets.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "administration frontend unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(contents)
}

func (s *Server) serveJS(w http.ResponseWriter, r *http.Request) {
	s.serveAsset(w, r, "web/app.js", "text/javascript; charset=utf-8")
}
func (s *Server) serveCSS(w http.ResponseWriter, r *http.Request) {
	s.serveAsset(w, r, "web/app.css", "text/css; charset=utf-8")
}

func (s *Server) serveAsset(w http.ResponseWriter, r *http.Request, asset, contentType string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	contents, err := webAssets.ReadFile(asset)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(contents)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

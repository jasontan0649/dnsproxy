package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jasontan0649/dnsproxy/internal/config"
	"github.com/jasontan0649/dnsproxy/internal/logging"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef"

func newTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	root := t.TempDir()
	configPath := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(configPath, []byte("app:\n  name: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.DNS.Policies.Overrides.File = filepath.Join(root, "overrides.json")
	if err := os.WriteFile(cfg.DNS.Policies.Overrides.File, []byte(`{"overrides":{"example.com":"192.0.2.10"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(root, "admin.token")
	if err := os.WriteFile(tokenPath, []byte(testToken), 0o600); err != nil {
		t.Fatal(err)
	}
	logger, err := logging.New("debug", "text", os.Stdout)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(ServerOptions{
		ListenAddress: "127.0.0.1:8081",
		TokenFile:     tokenPath,
		ConfigPath:    configPath,
		PolicyConfig:  cfg,
		Config: RuntimeConfig{
			Name: "DNS Proxy test", Environment: "test", UDPAddress: "127.0.0.1:5353",
			TCPAddress: "127.0.0.1:5353", UpstreamURL: "https://dns.google/dns-query",
		},
		Build:  BuildInfo{Version: "test-version", Commit: "test-commit"},
		Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	return server, cfg.DNS.Policies.Overrides.File
}

func authorizedRequest(method, target string, body string) *http.Request {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+testToken)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	return request
}

func TestServerRequiresBearerTokenForAPI(t *testing.T) {
	server, _ := newTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
}

func TestServerServesFrontendWithoutAPIAuthentication(t *testing.T) {
	server, _ := newTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)

	body := response.Body.String()
	if response.Code != http.StatusOK ||
		!strings.Contains(body, `<title>DNS Proxy 2.0 — Administration</title>`) ||
		!strings.Contains(body, `id="auth-panel"`) {
		t.Fatalf("frontend response status=%d body=%q", response.Code, body)
	}

	if response.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("Content-Security-Policy header missing")
	}
}

func TestServerReturnsAuthenticatedStatus(t *testing.T) {
	server, _ := newTestServer(t)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, authorizedRequest(http.MethodGet, "/api/v1/status", ""))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
	var result statusResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Application.Version != "test-version" || result.DNS.UpstreamURL != "https://dns.google/dns-query" {
		t.Fatalf("unexpected status response: %+v", result)
	}
}

func TestServerValidatesAndPersistsPolicyUpdate(t *testing.T) {
	server, policyPath := newTestServer(t)
	body := `{"content":"{\"overrides\":{\"example.com\":\"192.0.2.77\"}}"}`
	request := authorizedRequest(http.MethodPut, "/api/v1/policies/overrides", body)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
	written, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(written), "192.0.2.77") {
		t.Fatalf("policy file was not updated: %s", written)
	}
	if !strings.Contains(response.Body.String(), `"restart_required":true`) {
		t.Fatalf("response should declare restart requirement: %s", response.Body.String())
	}
}

func TestServerRejectsInvalidPolicyWithoutReplacingFile(t *testing.T) {
	server, policyPath := newTestServer(t)
	before, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"content":"{not-json"}`
	request := authorizedRequest(http.MethodPut, "/api/v1/policies/overrides", body)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want %d body=%s", response.Code, http.StatusUnprocessableEntity, response.Body.String())
	}
	after, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("invalid update changed the persisted policy: before=%s after=%s", before, after)
	}
}

func TestServerRejectsCrossOriginPolicyUpdate(t *testing.T) {
	server, _ := newTestServer(t)
	request := authorizedRequest(http.MethodPut, "/api/v1/policies/overrides", `{"content":"{}"}`)
	request.Header.Set("Origin", "https://attacker.example")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestServerAcceptsSameOriginThroughLoopbackReverseProxy(t *testing.T) {
	server, _ := newTestServer(t)
	request := authorizedRequest(http.MethodPut, "/api/v1/policies/overrides", `{"content":"{\"overrides\":{\"example.com\":\"192.0.2.77\"}}"}`)
	request.Header.Set("Origin", "https://dnsproxy.example.ts.net")
	request.Header.Set("X-Forwarded-Host", "dnsproxy.example.ts.net")
	request.RemoteAddr = "127.0.0.1:45678"
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
}

func TestServerReturnsRecentLogsOnlyWithAuthentication(t *testing.T) {
	server, _ := newTestServer(t)
	buffer := logging.NewRingBuffer(5)
	_, _ = buffer.Write([]byte("one\ntwo\nthree\n"))
	server.logs = buffer
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, authorizedRequest(http.MethodGet, "/api/v1/logs?limit=2", ""))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"lines":["two","three"]`) {
		t.Fatalf("unexpected logs response: %s", response.Body.String())
	}
}

func TestServerRejectsUnknownPolicyIdentifier(t *testing.T) {
	server, _ := newTestServer(t)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, authorizedRequest(http.MethodGet, "/api/v1/policies/../../secret", ""))
	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", response.Code)
	}
}

func TestServerRejectsEncodedDotSegmentsBeforeServeMuxCanonicalization(t *testing.T) {
	server, _ := newTestServer(t)
	request := authorizedRequest(http.MethodGet, "/api/v1/policies/%2e%2e/%2e%2e/secret", "")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNotFound)
	}
}

func TestNewServerRejectsNonLoopbackAddress(t *testing.T) {
	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte(testToken), 0o600); err != nil {
		t.Fatal(err)
	}
	logger, _ := logging.New("info", "text", os.Stdout)
	_, err := NewServer(ServerOptions{ListenAddress: "0.0.0.0:8080", TokenFile: tokenPath, ConfigPath: filepath.Join(root, "config.yaml"), Config: configRuntimeForTest(), Logger: logger})
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("NewServer() error = %v, want loopback bind rejection", err)
	}
}

func TestNewServerRejectsShortToken(t *testing.T) {
	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	logger, _ := logging.New("info", "text", os.Stdout)
	_, err := NewServer(ServerOptions{ListenAddress: "127.0.0.1:8080", TokenFile: tokenPath, ConfigPath: filepath.Join(root, "config.yaml"), Config: configRuntimeForTest(), Logger: logger})
	if err == nil || !strings.Contains(err.Error(), "at least 32") {
		t.Fatalf("NewServer() error = %v, want minimum token length error", err)
	}
}

func configRuntimeForTest() RuntimeConfig {
	return RuntimeConfig{UDPAddress: "127.0.0.1:5353", TCPAddress: "127.0.0.1:5353", UpstreamURL: "https://dns.google/dns-query"}
}

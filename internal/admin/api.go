package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type policyDocumentResponse struct {
	ID              string `json:"id"`
	Format          string `json:"format"`
	Content         string `json:"content"`
	RestartRequired bool   `json:"restart_required"`
}

type savePolicyRequest struct {
	Content string `json:"content"`
}

type statusResponse struct {
	Application applicationStatus `json:"application"`
	DNS         dnsStatus         `json:"dns"`
	Policies    policyStatus      `json:"policies"`
	Admin       adminStatus       `json:"admin"`
}

type applicationStatus struct {
	Name        string `json:"name"`
	Environment string `json:"environment"`
	Version     string `json:"version"`
	Commit      string `json:"commit"`
	BuildTime   string `json:"build_time"`
	Uptime      string `json:"uptime"`
}

type dnsStatus struct {
	UDPAddress  string `json:"udp_address"`
	TCPAddress  string `json:"tcp_address"`
	DoTEnabled  bool   `json:"dot_enabled"`
	DoTAddress  string `json:"dot_address,omitempty"`
	UpstreamURL string `json:"upstream_url"`
}

type policyStatus struct {
	EDNS                 bool `json:"edns"`
	ECS                  bool `json:"ecs"`
	Overrides            bool `json:"overrides"`
	IPv6Filter           bool `json:"ipv6_filter"`
	CloudflarePreferred  bool `json:"cloudflare_preferred"`
	CloudflareAllDomains bool `json:"cloudflare_all_domains"`
}

type adminStatus struct {
	Enabled bool   `json:"enabled"`
	Address string `json:"address"`
}

func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/v1/logs" {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		limit := 100
		if raw := r.URL.Query().Get("limit"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 1 || parsed > 200 {
				writeError(w, http.StatusBadRequest, "invalid_limit", "Log limit must be between 1 and 200.")
				return
			}
			limit = parsed
		}
		var lines []string
		if s.logs != nil {
			lines = s.logs.Recent(limit)
		}
		s.writeJSON(w, http.StatusOK, map[string]any{"lines": lines, "limit": limit})
		return
	}
	if r.URL.Path == "/api/v1/status" {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		s.writeJSON(w, http.StatusOK, statusResponse{
			Application: applicationStatus{
				Name: s.runtime.Name, Environment: s.runtime.Environment,
				Version: s.build.Version, Commit: s.build.Commit, BuildTime: s.build.BuildTime,
				Uptime: time.Since(s.startedAt).Round(time.Second).String(),
			},
			DNS: dnsStatus{
				UDPAddress: s.runtime.UDPAddress, TCPAddress: s.runtime.TCPAddress,
				DoTEnabled: s.runtime.DoTEnabled, DoTAddress: s.runtime.DoTAddress,
				UpstreamURL: s.runtime.UpstreamURL,
			},
			Policies: policyStatus{
				EDNS: s.runtime.EDNSEnabled, ECS: s.runtime.ECSEnabled,
				Overrides: s.runtime.OverridesEnabled, IPv6Filter: s.runtime.IPv6FilterEnabled,
				CloudflarePreferred:  s.runtime.CloudflareEnabled,
				CloudflareAllDomains: s.runtime.CloudflareAllDomains,
			},
			Admin: adminStatus{Enabled: true, Address: s.listenAddress},
		})
		return
	}

	if r.URL.Path == "/api/v1/policies" {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		s.writeJSON(w, http.StatusOK, map[string]any{"policies": s.store.list(), "restart_required_after_save": true})
		return
	}

	const prefix = "/api/v1/policies/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		writeError(w, http.StatusNotFound, "not_found", "The requested API endpoint does not exist.")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, prefix)
	if id == "" || strings.Contains(id, "/") || strings.Contains(id, "..") {
		writeError(w, http.StatusNotFound, "not_found", "The requested policy does not exist.")
		return
	}

	switch r.Method {
	case http.MethodGet:
		doc, contents, err := s.store.read(id)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeError(w, http.StatusNotFound, "policy_not_found", "The requested policy document does not exist.")
			} else {
				writeError(w, http.StatusInternalServerError, "policy_read_failed", "The policy document could not be read.")
			}
			return
		}
		s.writeJSON(w, http.StatusOK, policyDocumentResponse{ID: doc.ID, Format: doc.Format, Content: string(contents), RestartRequired: true})
	case http.MethodPut:
		if !sameOriginOrNoOrigin(r) {
			writeError(w, http.StatusForbidden, "origin_rejected", "Cross-origin policy updates are not permitted.")
			return
		}
		if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
			writeError(w, http.StatusUnsupportedMediaType, "content_type_required", "Use application/json.")
			return
		}
		var request savePolicyRequest
		decoder := json.NewDecoder(io.LimitReader(r.Body, maxPolicyBytes+4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "The request body must contain a JSON content string.")
			return
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			writeError(w, http.StatusBadRequest, "invalid_request", "The request must contain exactly one JSON document.")
			return
		}
		if err := s.store.write(id, []byte(request.Content)); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeError(w, http.StatusNotFound, "policy_not_found", "The requested policy document does not exist.")
				return
			}
			if strings.Contains(err.Error(), "exceeds") {
				writeError(w, http.StatusRequestEntityTooLarge, "policy_too_large", err.Error())
				return
			}
			writeError(w, http.StatusUnprocessableEntity, "policy_validation_failed", err.Error())
			return
		}
		s.logger.Info("admin policy document saved", "policy", id, "restart_required", true)
		s.writeJSON(w, http.StatusOK, map[string]any{"saved": true, "policy": id, "restart_required": true})
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPut)
	}
}

func sameOriginOrNoOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		// Non-browser tools with an explicit bearer token may omit Origin.
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return false
	}
	expectedHost := r.Host
	if isLoopbackRemote(r.RemoteAddr) {
		if forwardedHost := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); forwardedHost != "" {
			expectedHost = forwardedHost
		}
	}
	return strings.EqualFold(parsed.Host, expectedHost)
}

func isLoopbackRemote(remoteAddress string) bool {
	host, _, err := net.SplitHostPort(remoteAddress)
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		s.logger.Error("write admin API response", "error", err)
	}
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(apiError{Code: code, Message: message})
}

func methodNotAllowed(w http.ResponseWriter, allowed ...string) {
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", fmt.Sprintf("Allowed methods: %s.", strings.Join(allowed, ", ")))
}

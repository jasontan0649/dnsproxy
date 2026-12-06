package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Validate checks the configuration contract implemented by the application.
func Validate(cfg Config) error {
	if strings.TrimSpace(cfg.App.Name) == "" {
		return fmt.Errorf("app.name cannot be empty")
	}

	switch strings.ToLower(strings.TrimSpace(cfg.App.Environment)) {
	case "development", "test", "production":
	default:
		return fmt.Errorf("app.environment must be development, test, or production")
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Logging.Level)) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("logging.level must be debug, info, warn, or error")
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Logging.Format)) {
	case "text", "json":
	default:
		return fmt.Errorf("logging.format must be text or json")
	}

	if strings.ContainsRune(cfg.Paths.DataDir, '\x00') {
		return fmt.Errorf("paths.data_dir contains a NUL character")
	}

	if err := validateListenAddress("dns.listen.udp", cfg.DNS.Listen.UDP); err != nil {
		return err
	}
	if err := validateListenAddress("dns.listen.tcp", cfg.DNS.Listen.TCP); err != nil {
		return err
	}

	upstreamURL, err := url.Parse(strings.TrimSpace(cfg.DNS.Upstream.URL))
	if err != nil || upstreamURL.Scheme != "https" || upstreamURL.Host == "" || upstreamURL.User != nil || upstreamURL.Fragment != "" {
		return fmt.Errorf("dns.upstream.url must be an absolute HTTPS URL without user information or a fragment")
	}

	timeout, err := time.ParseDuration(strings.TrimSpace(cfg.DNS.Upstream.Timeout))
	if err != nil || timeout <= 0 {
		return fmt.Errorf("dns.upstream.timeout must be a positive Go duration such as 5s or 1500ms")
	}

	return nil
}

func validateListenAddress(field, address string) error {
	if strings.TrimSpace(address) == "" {
		return fmt.Errorf("%s cannot be empty", field)
	}

	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%s must be a host:port address: %w", field, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("%s port must be a number from 0 to 65535", field)
	}
	return nil
}

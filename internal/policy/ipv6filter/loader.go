package ipv6filter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// Load reads and strictly validates one IPv6 filtering rules document.
func Load(path string) (*Policy, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("IPv6 filtering file path cannot be empty")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read IPv6 filtering file %q: %w", path, err)
	}

	var rules Rules
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&rules); err != nil {
		return nil, fmt.Errorf("decode IPv6 filtering file %q: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("IPv6 filtering file %q must contain exactly one JSON document", path)
		}
		return nil, fmt.Errorf("read trailing content in IPv6 filtering file %q: %w", path, err)
	}

	policy, err := New(rules)
	if err != nil {
		return nil, fmt.Errorf("validate IPv6 filtering rules in %q: %w", path, err)
	}
	return policy, nil
}

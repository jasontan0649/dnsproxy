package override

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

type document struct {
	Overrides map[string]string `json:"overrides"`
}

// Load reads and strictly validates one JSON override document.
func Load(path string) (*Policy, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("domain override file path cannot be empty")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read domain override file %q: %w", path, err)
	}

	var decoded document
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return nil, fmt.Errorf("decode domain override file %q: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("domain override file %q must contain exactly one JSON document", path)
		}
		return nil, fmt.Errorf("read trailing content in domain override file %q: %w", path, err)
	}
	if decoded.Overrides == nil {
		return nil, fmt.Errorf("domain override file %q must contain an overrides object", path)
	}

	policy, err := New(decoded.Overrides)
	if err != nil {
		return nil, fmt.Errorf("validate domain overrides in %q: %w", path, err)
	}
	return policy, nil
}

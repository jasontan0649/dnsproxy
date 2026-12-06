package logging

import (
	"bytes"
	"strings"
	"testing"
)

func TestNewTextLogger(t *testing.T) {
	var output bytes.Buffer
	logger, err := New("info", "text", &output)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	logger.Info("service ready", "port", 853)
	if !strings.Contains(output.String(), "service ready") || !strings.Contains(output.String(), "port=853") {
		t.Fatalf("unexpected log output: %q", output.String())
	}
}

func TestNewJSONLogger(t *testing.T) {
	var output bytes.Buffer
	logger, err := New("debug", "json", &output)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	logger.Debug("debug event")
	if !strings.Contains(output.String(), `"msg":"debug event"`) {
		t.Fatalf("unexpected JSON log output: %q", output.String())
	}
}

func TestNewRejectsInvalidSettings(t *testing.T) {
	if _, err := New("verbose", "text", &bytes.Buffer{}); err == nil {
		t.Fatal("New() error = nil, want invalid-level error")
	}
	if _, err := New("info", "xml", &bytes.Buffer{}); err == nil {
		t.Fatal("New() error = nil, want invalid-format error")
	}
	if _, err := New("info", "text", nil); err == nil {
		t.Fatal("New() error = nil, want nil-writer error")
	}
}

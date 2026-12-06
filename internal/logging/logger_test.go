package logging

import (
	"bytes"
	"reflect"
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

func TestRingBufferRetainsNewestEntriesInOrder(t *testing.T) {
	buffer := NewRingBuffer(3)
	for _, line := range []string{"one\n", "two\n", "three\n", "four\n"} {
		if _, err := buffer.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	got := buffer.Recent(10)
	want := []string{"two", "three", "four"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Recent() = %#v, want %#v", got, want)
	}
}

func TestRingBufferRecentLimit(t *testing.T) {
	buffer := NewRingBuffer(5)
	_, _ = buffer.Write([]byte("one\ntwo\nthree\n"))
	got := buffer.Recent(2)
	want := []string{"two", "three"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Recent(2) = %#v, want %#v", got, want)
	}
}

package logging

import (
	"bytes"
	"strings"
	"sync"
)

// RingBuffer is a bounded, concurrency-safe log sink for authenticated local
// diagnostics. It stores formatted log lines, not structured secrets or tokens.
type RingBuffer struct {
	mu       sync.RWMutex
	capacity int
	lines    []string
}

func NewRingBuffer(capacity int) *RingBuffer {
	if capacity < 1 {
		capacity = 1
	}
	return &RingBuffer{capacity: capacity, lines: make([]string, 0, capacity)}
}

func (b *RingBuffer) Write(p []byte) (int, error) {
	originalLength := len(p)
	if originalLength == 0 {
		return 0, nil
	}
	for _, line := range bytes.Split(p, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		value := strings.TrimSpace(string(line))
		if value == "" {
			continue
		}
		if len(value) > 4096 {
			value = value[:4096] + "…"
		}
		b.mu.Lock()
		if len(b.lines) == b.capacity {
			copy(b.lines, b.lines[1:])
			b.lines[len(b.lines)-1] = value
		} else {
			b.lines = append(b.lines, value)
		}
		b.mu.Unlock()
	}
	return originalLength, nil
}

// Recent returns up to limit newest entries in chronological order.
func (b *RingBuffer) Recent(limit int) []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if limit <= 0 || limit > len(b.lines) {
		limit = len(b.lines)
	}
	start := len(b.lines) - limit
	result := make([]string, limit)
	copy(result, b.lines[start:])
	return result
}

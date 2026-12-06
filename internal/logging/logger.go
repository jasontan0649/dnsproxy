package logging

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// New constructs an independent structured logger. The caller owns the output
// writer and may inject stdout, stderr, or a file writer.
func New(level, format string, output io.Writer) (*slog.Logger, error) {
	if output == nil {
		return nil, fmt.Errorf("logger output writer cannot be nil")
	}

	var slogLevel slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		slogLevel = slog.LevelDebug
	case "info":
		slogLevel = slog.LevelInfo
	case "warn":
		slogLevel = slog.LevelWarn
	case "error":
		slogLevel = slog.LevelError
	default:
		return nil, fmt.Errorf("unsupported log level %q", level)
	}

	opts := &slog.HandlerOptions{Level: slogLevel}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "text":
		return slog.New(slog.NewTextHandler(output, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(output, opts)), nil
	default:
		return nil, fmt.Errorf("unsupported log format %q", format)
	}
}

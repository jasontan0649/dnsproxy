//go:build linux

package platform

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// NotifyContext cancels on an interrupt or SIGTERM (used by systemd).
func NotifyContext(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}

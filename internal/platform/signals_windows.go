//go:build windows

package platform

import (
	"context"
	"os"
	"os/signal"
)

// NotifyContext cancels on a console interrupt. Windows Service control will
// be integrated separately if native service support is added in a later phase.
func NotifyContext(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt)
}

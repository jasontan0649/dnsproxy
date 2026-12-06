// Package resolver defines the upstream DNS resolution boundary.
package resolver

import (
	"context"

	"github.com/miekg/dns"
)

// Resolver exchanges one DNS query message with an upstream resolver.
// Implementations must not mutate the supplied query.
type Resolver interface {
	Exchange(ctx context.Context, query *dns.Msg) (*dns.Msg, error)
}

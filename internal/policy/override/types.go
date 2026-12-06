package override

import "net/netip"

// DefaultTTL is the TTL assigned to locally synthesized A records.
const DefaultTTL uint32 = 300

// Policy is an immutable exact-domain A-record override catalogue.
// The map is built and validated once during application startup, then safely
// shared by concurrent DNS requests.
type Policy struct {
	addresses map[string]netip.Addr
}

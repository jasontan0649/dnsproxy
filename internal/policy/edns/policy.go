// Package edns contains the independent EDNS(0) request policy.
package edns

import (
	"fmt"
	"net/netip"

	"github.com/miekg/dns"
)

const dnssecOKFlag uint32 = 1 << 15

// Policy configures the OPT pseudo-record on requests sent to the upstream.
// It preserves all existing EDNS options while normalizing the advertised UDP
// payload size and DNSSEC OK bit.
type Policy struct {
	enabled        bool
	udpPayloadSize uint16
	dnssecOK       bool
}

// NewPolicy validates and constructs an EDNS policy. The advertised payload
// size is constrained to 512..4096 bytes to avoid unsafe oversized UDP
// expectations while still supporting the recommended 1232-byte setting.
func NewPolicy(enabled bool, udpPayloadSize uint16, dnssecOK bool) (*Policy, error) {
	if enabled && (udpPayloadSize < 512 || udpPayloadSize > 4096) {
		return nil, fmt.Errorf("EDNS UDP payload size must be between 512 and 4096")
	}
	return &Policy{
		enabled:        enabled,
		udpPayloadSize: udpPayloadSize,
		dnssecOK:       dnssecOK,
	}, nil
}

// Apply ensures that an enabled EDNS policy has one OPT record and applies its
// configured UDP payload size and DO bit. Existing options (including ECS,
// cookies, and padding) are preserved. Disabled policy leaves the query as-is;
// the ECS policy independently strips or adds ECS according to its mode.
func (p *Policy) Apply(request *dns.Msg, _ netip.Addr) error {
	if p == nil {
		return fmt.Errorf("EDNS policy is nil")
	}
	if request == nil {
		return fmt.Errorf("DNS request is nil")
	}
	if !p.enabled {
		return nil
	}

	var opt *dns.OPT
	for _, record := range request.Extra {
		candidate, ok := record.(*dns.OPT)
		if !ok {
			continue
		}
		if opt == nil {
			opt = candidate
			continue
		}
		// DNS permits one OPT pseudo-record. If a malformed client sends more
		// than one, merge the options and keep a single OPT record.
		opt.Option = append(opt.Option, candidate.Option...)
	}

	if opt == nil {
		opt = &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		request.Extra = append(request.Extra, opt)
	} else {
		filtered := make([]dns.RR, 0, len(request.Extra))
		keptOPT := false
		for _, record := range request.Extra {
			if _, ok := record.(*dns.OPT); ok {
				if !keptOPT {
					filtered = append(filtered, opt)
					keptOPT = true
				}
				continue
			}
			filtered = append(filtered, record)
		}
		request.Extra = filtered
	}

	opt.SetUDPSize(p.udpPayloadSize)
	if p.dnssecOK {
		opt.Hdr.Ttl |= dnssecOKFlag
	} else {
		opt.Hdr.Ttl &^= dnssecOKFlag
	}
	return nil
}
